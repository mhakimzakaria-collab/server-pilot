//! Strict SSH host-key pinning. Unknown keys require explicit approval; mismatches are always rejected.
use crate::error::{AppError, AppResult, lock_err};
use crate::storage::{read_json, write_json};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostIdentity {
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PinnedHost {
    pub host_id: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingTrust {
    pub request_id: String,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyVerdict {
    Verified,
    Unknown(PendingTrust),
    Mismatch { expected: HostIdentity, observed: HostIdentity },
    StoreError(String),
}

struct PendingRecord {
    request: PendingTrust,
    identity: HostIdentity,
    expires: Instant,
}

pub struct KnownHosts {
    path: PathBuf,
    pending: Mutex<BTreeMap<String, PendingRecord>>,
    file_lock: Mutex<()>,
}

pub fn host_id(host: &str, port: u16) -> String {
    format!("{}:{}", host.trim().to_ascii_lowercase(), port)
}

pub fn fingerprint(raw_public_key: &[u8]) -> String {
    format!("SHA256:{}", data_encoding::BASE64_NOPAD.encode(&Sha256::digest(raw_public_key)))
}

impl KnownHosts {
    pub fn new(path: PathBuf) -> Self {
        Self { path, pending: Mutex::new(BTreeMap::new()), file_lock: Mutex::new(()) }
    }

    fn load(&self) -> AppResult<BTreeMap<String, HostIdentity>> {
        read_json(&self.path)
    }

    pub fn list(&self) -> AppResult<Vec<PinnedHost>> {
        Ok(self
            .load()?
            .into_iter()
            .map(|(host_id, id)| PinnedHost { host_id, algorithm: id.algorithm, fingerprint_sha256: id.fingerprint_sha256 })
            .collect())
    }

    /// Called from the SSH handshake before any authentication material is sent.
    pub fn verify(&self, host: &str, port: u16, observed: HostIdentity) -> KeyVerdict {
        let known = match self.load() {
            Ok(k) => k,
            Err(e) => return KeyVerdict::StoreError(e.message),
        };
        match known.get(&host_id(host, port)) {
            Some(saved) if saved == &observed => KeyVerdict::Verified,
            Some(saved) => KeyVerdict::Mismatch { expected: saved.clone(), observed },
            None => {
                let request_id = crate::storage::new_id("trust");
                let request = PendingTrust {
                    request_id: request_id.clone(),
                    host: host.trim().to_ascii_lowercase(),
                    port,
                    algorithm: observed.algorithm.clone(),
                    fingerprint_sha256: observed.fingerprint_sha256.clone(),
                };
                if let Ok(mut pending) = self.pending.lock() {
                    pending.retain(|_, r| r.expires > Instant::now() && !(r.request.host == request.host && r.request.port == port));
                    pending.insert(
                        request_id,
                        PendingRecord { request: request.clone(), identity: observed, expires: Instant::now() + Duration::from_secs(300) },
                    );
                }
                KeyVerdict::Unknown(request)
            }
        }
    }

    pub fn pending_for(&self, host: &str, port: u16) -> AppResult<Option<PendingTrust>> {
        let mut records = self.pending.lock().map_err(lock_err)?;
        records.retain(|_, r| r.expires > Instant::now());
        let host = host.trim().to_ascii_lowercase();
        Ok(records.values().find(|r| r.request.host == host && r.request.port == port).map(|r| r.request.clone()))
    }

    /// Pins the identity captured by the backend during the handshake. The renderer only supplies the opaque id.
    pub fn approve(&self, request_id: &str) -> AppResult<PinnedHost> {
        let record = self
            .pending
            .lock()
            .map_err(lock_err)?
            .remove(request_id)
            .ok_or_else(|| AppError::not_found("Trust request was not found or has expired."))?;
        if record.expires <= Instant::now() {
            return Err(AppError::new("expired", "Trust request expired. Connect again to review the fingerprint."));
        }
        let _guard = self.file_lock.lock().map_err(lock_err)?;
        let mut known = self.load()?;
        let key = host_id(&record.request.host, record.request.port);
        if known.contains_key(&key) {
            return Err(AppError::new("already_pinned", "Host already has a pinned identity; silent replacement is rejected."));
        }
        known.insert(key.clone(), record.identity.clone());
        write_json(&self.path, &known)?;
        Ok(PinnedHost { host_id: key, algorithm: record.identity.algorithm, fingerprint_sha256: record.identity.fingerprint_sha256 })
    }

    pub fn cancel(&self, request_id: &str) {
        if let Ok(mut records) = self.pending.lock() {
            records.remove(request_id);
        }
    }

    /// Explicit, audited removal of a pinned key (key rotation). Requires the caller to restate the
    /// currently pinned fingerprint so a stale UI cannot remove a different key.
    pub fn forget(&self, host: &str, port: u16, expected_fingerprint: &str) -> AppResult<()> {
        let _guard = self.file_lock.lock().map_err(lock_err)?;
        let mut known = self.load()?;
        let key = host_id(host, port);
        match known.get(&key) {
            Some(saved) if saved.fingerprint_sha256 == expected_fingerprint => {
                known.remove(&key);
                write_json(&self.path, &known)
            }
            Some(_) => Err(AppError::new("fingerprint_changed", "The pinned fingerprint differs from the one confirmed.")),
            None => Err(AppError::not_found("No pinned key for this host.")),
        }
    }

    /// Test/support helper: pin directly (used only by tests to simulate a prior pin).
    #[cfg(test)]
    pub fn pin_for_test(&self, host: &str, port: u16, identity: HostIdentity) {
        let mut known = self.load().unwrap();
        known.insert(host_id(host, port), identity);
        write_json(&self.path, &known).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(fp: &str) -> HostIdentity {
        HostIdentity { algorithm: "ssh-ed25519".into(), fingerprint_sha256: fp.into() }
    }
    #[test]
    fn host_identity_is_port_specific_and_case_insensitive() {
        assert_eq!(host_id("Example.COM", 22), "example.com:22");
        assert_ne!(host_id("example.com", 22), host_id("example.com", 2222));
    }
    #[test]
    fn unknown_then_approve_then_verified() {
        let dir = tempfile::tempdir().unwrap();
        let kh = KnownHosts::new(dir.path().join("kh.json"));
        let KeyVerdict::Unknown(req) = kh.verify("Host", 22, id("A")) else { panic!("expected unknown") };
        assert_eq!(kh.pending_for("host", 22).unwrap().unwrap().request_id, req.request_id);
        kh.approve(&req.request_id).unwrap();
        assert_eq!(kh.verify("host", 22, id("A")), KeyVerdict::Verified);
        assert!(matches!(kh.verify("host", 22, id("B")), KeyVerdict::Mismatch { .. }));
        // Mismatch must not create an approvable pending request.
        assert!(kh.pending_for("host", 22).unwrap().is_none());
    }
    #[test]
    fn approval_cannot_replace_existing_pin() {
        let dir = tempfile::tempdir().unwrap();
        let kh = KnownHosts::new(dir.path().join("kh.json"));
        let KeyVerdict::Unknown(r1) = kh.verify("h", 22, id("A")) else { panic!() };
        kh.pin_for_test("h", 22, id("B"));
        assert_eq!(kh.approve(&r1.request_id).unwrap_err().code, "already_pinned");
        assert!(matches!(kh.verify("h", 22, id("A")), KeyVerdict::Mismatch { .. }));
    }
    #[test]
    fn cancel_and_unknown_request_ids_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let kh = KnownHosts::new(dir.path().join("kh.json"));
        let KeyVerdict::Unknown(r) = kh.verify("h", 22, id("A")) else { panic!() };
        kh.cancel(&r.request_id);
        assert!(kh.approve(&r.request_id).is_err());
        assert!(kh.approve("forged").is_err());
    }
    #[test]
    fn forget_requires_matching_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let kh = KnownHosts::new(dir.path().join("kh.json"));
        kh.pin_for_test("h", 22, id("A"));
        assert!(kh.forget("h", 22, "B").is_err());
        kh.forget("h", 22, "A").unwrap();
        assert!(matches!(kh.verify("h", 22, id("A")), KeyVerdict::Unknown(_)));
    }
}
