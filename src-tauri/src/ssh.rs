//! Native SSH transport: pinned host keys, password/key authentication, shared session handles and
//! bounded remote command execution. Raw handles never leave the backend; the renderer sees opaque ids.
use crate::error::{AppError, AppResult, lock_err};
use crate::hostkeys::{HostIdentity, KeyVerdict, KnownHosts, fingerprint};
use crate::storage::{new_id, now_secs};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

pub type DisconnectCallback = Arc<dyn Fn() + Send + Sync>;
pub type SshHandle = russh::client::Handle<ClientHandler>;

pub struct ClientHandler {
    host: String,
    port: u16,
    known: Arc<KnownHosts>,
    verdict: Arc<Mutex<Option<KeyVerdict>>>,
    on_disconnect: Option<DisconnectCallback>,
}

fn identity_of(key: &russh::keys::PublicKeyOrCertificate) -> Option<HostIdentity> {
    let public = key.public_key();
    let raw = public.to_bytes().ok()?;
    Some(HostIdentity { algorithm: public.algorithm().as_str().to_string(), fingerprint_sha256: fingerprint(&raw) })
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let verdict = match identity_of(key) {
            Some(observed) => self.known.verify(&self.host, self.port, observed),
            None => KeyVerdict::StoreError("Server public key could not be encoded.".into()),
        };
        let accepted = verdict == KeyVerdict::Verified;
        if let Ok(mut slot) = self.verdict.lock() {
            *slot = Some(verdict);
        }
        Ok(accepted)
    }

    async fn disconnected(&mut self, reason: russh::client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        if let Some(cb) = &self.on_disconnect {
            cb();
        }
        match reason {
            russh::client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            russh::client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

#[derive(Clone)]
pub enum SshAuth {
    Password(String),
    PrivateKey { path: String, passphrase: Option<String> },
}

#[derive(Debug, Clone)]
pub struct ConnectTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
}

fn client_config() -> Arc<russh::client::Config> {
    // No inactivity timeout: idle terminals must stay open. Keepalives detect dead peers instead.
    Arc::new(russh::client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        ..Default::default()
    })
}

fn map_handshake_error(err: russh::Error, verdict: Option<KeyVerdict>) -> AppError {
    match verdict {
        Some(KeyVerdict::Unknown(pending)) => AppError::new(
            "host_key_unknown",
            "First connection to this host: review the SHA-256 fingerprint and trust it explicitly before authenticating.",
        )
        .with_details(serde_json::to_value(pending).unwrap_or_default()),
        Some(KeyVerdict::Mismatch { expected, observed }) => AppError::new(
            "host_key_mismatch",
            "HOST KEY MISMATCH: the server presented a different key than the pinned one. The connection was refused. \
             This can indicate a man-in-the-middle attack or a reinstalled server.",
        )
        .with_details(serde_json::json!({ "expected": expected, "observed": observed })),
        Some(KeyVerdict::StoreError(m)) => AppError::new("known_hosts_error", format!("Host-key store error: {m}")),
        _ => match err {
            russh::Error::NoCommonAlgo { .. } | russh::Error::UnknownAlgo | russh::Error::KexInit | russh::Error::Kex => AppError::new(
                "algorithm_negotiation",
                "The server offers no SSH algorithms that meet ServerPilot's security baseline. Legacy algorithms are not enabled automatically; \
                 update the server's OpenSSH configuration.",
            ),
            russh::Error::IO(e) => AppError::new("network", format!("Network error: {}", e.kind())),
            russh::Error::ConnectionTimeout | russh::Error::Elapsed(_) => AppError::new("timeout", "Connection timed out."),
            _ => AppError::new("handshake_failed", "SSH handshake failed."),
        },
    }
}

/// Connects, verifies the pinned host key during the handshake (before credentials are sent) and authenticates.
pub async fn connect(
    target: &ConnectTarget,
    auth: SshAuth,
    known: Arc<KnownHosts>,
    on_disconnect: Option<DisconnectCallback>,
) -> AppResult<SshHandle> {
    let verdict = Arc::new(Mutex::new(None));
    let handler = ClientHandler {
        host: target.host.clone(),
        port: target.port,
        known,
        verdict: verdict.clone(),
        on_disconnect,
    };
    let connecting = russh::client::connect(client_config(), (target.host.clone(), target.port), handler);
    let mut session = match tokio::time::timeout(Duration::from_secs(20), connecting).await {
        Err(_) => return Err(AppError::new("timeout", "Connection timed out after 20 seconds.")),
        Ok(Err(e)) => {
            let v = verdict.lock().ok().and_then(|mut s| s.take());
            return Err(map_handshake_error(e, v));
        }
        Ok(Ok(s)) => s,
    };
    // Defence in depth: never authenticate unless the handshake recorded a verified pin.
    if verdict.lock().map_err(lock_err)?.as_ref() != Some(&KeyVerdict::Verified) {
        return Err(AppError::new("host_key_unverified", "Host key was not verified; authentication aborted."));
    }
    let auth_result = tokio::time::timeout(Duration::from_secs(30), async {
        match auth {
            SshAuth::Password(password) => session.authenticate_password(target.username.clone(), password).await,
            SshAuth::PrivateKey { path, passphrase } => {
                let key = russh::keys::load_secret_key(&path, passphrase.as_deref())
                    .map_err(|_| russh::Error::CouldNotReadKey)?;
                // Prefer SHA-2 RSA signatures; never fall back to SHA-1 silently.
                let hash = session.best_supported_rsa_hash().await.ok().flatten().flatten().or(Some(russh::keys::HashAlg::Sha256));
                session
                    .authenticate_publickey(target.username.clone(), russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                    .await
            }
        }
    })
    .await;
    match auth_result {
        Err(_) => Err(AppError::new("timeout", "Authentication timed out.")),
        Ok(Err(russh::Error::CouldNotReadKey)) => Err(AppError::new(
            "key_unreadable",
            "The private key could not be read. Check the file path and passphrase.",
        )),
        Ok(Err(_)) => Err(AppError::new("auth_failed", "SSH authentication failed.")),
        Ok(Ok(r)) if r.success() => Ok(session),
        Ok(Ok(_)) => Err(AppError::new("auth_rejected", "The server rejected the credentials.")),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub truncated: bool,
}

/// Raw (byte-exact) output of a remote command. Used where byte offsets matter (incremental log reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawOutput {
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub truncated: bool,
}

/// Runs one remote command with bounded output and a timeout. `command` must be built only from
/// constant templates and `sh_quote`d arguments. Optional stdin is streamed and then closed.
pub async fn exec(handle: &SshHandle, command: &str, stdin: Option<&[u8]>, timeout: Duration, max_bytes: usize) -> AppResult<ExecOutput> {
    let raw = exec_bytes(handle, command, stdin, timeout, max_bytes).await?;
    Ok(ExecOutput { stdout: String::from_utf8_lossy(&raw.stdout).into_owned(), stderr: raw.stderr, exit_code: raw.exit_code, truncated: raw.truncated })
}

/// Like [`exec`] but returns stdout as raw bytes (no lossy UTF-8 conversion).
pub async fn exec_bytes(handle: &SshHandle, command: &str, stdin: Option<&[u8]>, timeout: Duration, max_bytes: usize) -> AppResult<RawOutput> {
    let run = async {
        let mut channel = handle
            .channel_open_session()
            .await
            .map_err(|_| AppError::new("channel_failed", "Unable to open SSH session channel."))?;
        channel.exec(true, command).await.map_err(|_| AppError::new("exec_failed", "Remote command could not be started."))?;
        if let Some(input) = stdin {
            channel.data(input).await.map_err(|_| AppError::new("exec_failed", "Unable to send input to remote command."))?;
        }
        channel.eof().await.ok();
        let (mut out, mut err, mut exit, mut truncated) = (Vec::new(), Vec::new(), None, false);
        while let Some(message) = channel.wait().await {
            match message {
                russh::ChannelMsg::Data { data } => {
                    if out.len() < max_bytes {
                        let take = data.len().min(max_bytes - out.len());
                        out.extend_from_slice(&data[..take]);
                        if take < data.len() {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                russh::ChannelMsg::ExtendedData { data, .. } => {
                    if err.len() < 64 * 1024 {
                        err.extend_from_slice(&data[..data.len().min(64 * 1024 - err.len())]);
                    }
                }
                russh::ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
                _ => {}
            }
        }
        Ok(RawOutput { stdout: out, stderr: String::from_utf8_lossy(&err).into_owned(), exit_code: exit, truncated })
    };
    tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| AppError::new("timeout", format!("Remote command timed out after {}s.", timeout.as_secs())))?
}

/// POSIX single-quote escaping. Rejects NUL and newlines so a value can never span commands.
pub fn sh_quote(value: &str) -> AppResult<String> {
    if value.contains('\0') || value.contains('\n') || value.contains('\r') {
        return Err(AppError::invalid("Value contains control characters that are not allowed."));
    }
    Ok(format!("'{}'", value.replace('\'', "'\\''")))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub session_id: String,
    pub profile_id: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub environment: String,
    pub connected_at: u64,
}

pub struct Session {
    pub info: SessionInfo,
    pub handle: Arc<SshHandle>,
    pub sftp: tokio::sync::Mutex<Option<Arc<russh_sftp::client::SftpSession>>>,
}

impl Session {
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

#[derive(Default)]
pub struct SessionManager {
    sessions: Mutex<BTreeMap<String, Arc<Session>>>,
}

impl SessionManager {
    pub fn new_session_id() -> String {
        new_id("ssh")
    }
    pub fn insert(&self, session_id: String, profile_id: &str, environment: &str, target: &ConnectTarget, handle: SshHandle) -> AppResult<SessionInfo> {
        let info = SessionInfo {
            session_id: session_id.clone(),
            profile_id: profile_id.into(),
            host: target.host.clone(),
            port: target.port,
            username: target.username.clone(),
            environment: environment.into(),
            connected_at: now_secs(),
        };
        let session = Arc::new(Session { info: info.clone(), handle: Arc::new(handle), sftp: tokio::sync::Mutex::new(None) });
        self.sessions.lock().map_err(lock_err)?.insert(session_id, session);
        Ok(info)
    }
    pub fn get(&self, session_id: &str) -> AppResult<Arc<Session>> {
        let session = self
            .sessions
            .lock()
            .map_err(lock_err)?
            .get(session_id)
            .cloned()
            .ok_or_else(|| AppError::new("session_not_found", "SSH session not found. Connect again."))?;
        if session.is_closed() {
            self.remove(session_id);
            return Err(AppError::new("session_closed", "The SSH connection was lost. Reconnect to continue."));
        }
        Ok(session)
    }
    pub fn remove(&self, session_id: &str) -> Option<Arc<Session>> {
        self.sessions.lock().ok()?.remove(session_id)
    }
    pub fn list(&self) -> Vec<SessionInfo> {
        let Ok(mut map) = self.sessions.lock() else { return vec![] };
        map.retain(|_, s| !s.is_closed());
        map.values().map(|s| s.info.clone()).collect()
    }
    pub fn all_ids(&self) -> Vec<String> {
        self.sessions.lock().map(|m| m.keys().cloned().collect()).unwrap_or_default()
    }
    /// The open (not closed) session for a server profile, if any.
    pub fn for_profile(&self, profile_id: &str) -> Option<Arc<Session>> {
        let m = self.sessions.lock().ok()?;
        m.values().find(|s| s.info.profile_id == profile_id && !s.is_closed()).cloned()
    }
}

pub async fn disconnect(session: &Session) {
    // Bounded: a dead peer must never block disconnect or application shutdown.
    if let Some(sftp) = session.sftp.lock().await.take() {
        let _ = tokio::time::timeout(Duration::from_secs(3), sftp.close()).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(5), session.handle.disconnect(russh::Disconnect::ByApplication, "", "en")).await;
}

#[cfg(test)]
mod tests {
    use super::sh_quote;
    #[test]
    fn quoting_neutralises_shell_metacharacters() {
        assert_eq!(sh_quote("a b").unwrap(), "'a b'");
        assert_eq!(sh_quote("it's").unwrap(), "'it'\\''s'");
        assert_eq!(sh_quote("$(rm -rf /);`x`").unwrap(), "'$(rm -rf /);`x`'");
        assert!(sh_quote("a\nb").is_err());
        assert!(sh_quote("a\0b").is_err());
    }
}
