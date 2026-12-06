//! Backend-owned interactive PTY channels. Each terminal is a separate channel on a shared session.
use crate::error::{AppError, AppResult, lock_err};
use crate::ssh::Session;
use crate::storage::new_id;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::mpsc;

pub type Emit = Arc<dyn Fn(&str, serde_json::Value) + Send + Sync>;

pub enum TerminalAction {
    Input(Vec<u8>),
    Resize(u32, u32),
    Close,
}

struct TerminalEntry {
    session_id: String,
    tx: mpsc::Sender<TerminalAction>,
}

#[derive(Default)]
pub struct TerminalManager {
    terminals: Arc<Mutex<BTreeMap<String, TerminalEntry>>>,
}

/// Incremental UTF-8 decoder: multi-byte characters split across SSH packets are held until complete.
#[derive(Default)]
pub struct Utf8Stream {
    pending: Vec<u8>,
}
impl Utf8Stream {
    pub fn push(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(s) => {
                    out.push_str(s);
                    self.pending.clear();
                    return out;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    out.push_str(std::str::from_utf8(&self.pending[..valid]).unwrap_or_default());
                    match e.error_len() {
                        None => {
                            // Incomplete sequence at the end: keep it for the next packet.
                            self.pending.drain(..valid);
                            return out;
                        }
                        Some(bad) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..valid + bad);
                        }
                    }
                }
            }
        }
    }
}

impl TerminalManager {
    pub async fn open(&self, session: Arc<Session>, columns: u32, rows: u32, emit: Emit) -> AppResult<String> {
        let mut channel = session
            .handle
            .channel_open_session()
            .await
            .map_err(|_| AppError::new("channel_failed", "Unable to open SSH terminal channel."))?;
        channel
            .request_pty(true, "xterm-256color", columns.clamp(20, 500), rows.clamp(5, 300), 0, 0, &[])
            .await
            .map_err(|_| AppError::new("pty_failed", "PTY allocation failed."))?;
        channel.request_shell(true).await.map_err(|_| AppError::new("shell_failed", "Remote shell startup failed."))?;
        let terminal_id = new_id("term");
        let (tx, mut rx) = mpsc::channel::<TerminalAction>(256);
        self.terminals
            .lock()
            .map_err(lock_err)?
            .insert(terminal_id.clone(), TerminalEntry { session_id: session.info.session_id.clone(), tx });
        let event_id = terminal_id.clone();
        let registry = self.terminals.clone();
        crate::rt::spawn(async move {
            let mut decoder = Utf8Stream::default();
            let mut exit_status: Option<u32> = None;
            loop {
                tokio::select! {
                    action = rx.recv() => match action {
                        Some(TerminalAction::Input(bytes)) => { if channel.data(&bytes[..]).await.is_err() { break; } }
                        Some(TerminalAction::Resize(c, r)) => { let _ = channel.window_change(c, r, 0, 0).await; }
                        Some(TerminalAction::Close) | None => { let _ = channel.eof().await; let _ = channel.close().await; break; }
                    },
                    message = channel.wait() => match message {
                        Some(russh::ChannelMsg::Data { data }) | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                            let text = decoder.push(&data);
                            if !text.is_empty() { emit("ssh-terminal-output", serde_json::json!({"terminalId": event_id, "data": text})); }
                        }
                        Some(russh::ChannelMsg::ExitStatus { exit_status: s }) => exit_status = Some(s),
                        Some(russh::ChannelMsg::Close) | None => break,
                        _ => {}
                    },
                }
            }
            if let Ok(mut map) = registry.lock() {
                map.remove(&event_id);
            }
            emit("ssh-terminal-closed", serde_json::json!({"terminalId": event_id, "exitStatus": exit_status}));
        });
        Ok(terminal_id)
    }

    fn sender(&self, terminal_id: &str) -> AppResult<mpsc::Sender<TerminalAction>> {
        self.terminals
            .lock()
            .map_err(lock_err)?
            .get(terminal_id)
            .map(|e| e.tx.clone())
            .ok_or_else(|| AppError::new("terminal_not_found", "SSH terminal not found."))
    }
    pub async fn write(&self, terminal_id: &str, data: Vec<u8>) -> AppResult<()> {
        if data.len() > 1024 * 1024 {
            return Err(AppError::invalid("Input chunk too large."));
        }
        self.sender(terminal_id)?.send(TerminalAction::Input(data)).await.map_err(|_| AppError::new("terminal_closed", "SSH terminal is closed."))
    }
    pub async fn resize(&self, terminal_id: &str, columns: u32, rows: u32) -> AppResult<()> {
        self.sender(terminal_id)?
            .send(TerminalAction::Resize(columns.clamp(20, 500), rows.clamp(5, 300)))
            .await
            .map_err(|_| AppError::new("terminal_closed", "SSH terminal is closed."))
    }
    pub async fn close(&self, terminal_id: &str) -> AppResult<()> {
        let tx = self.sender(terminal_id)?;
        let _ = tx.send(TerminalAction::Close).await;
        Ok(())
    }
    /// Closes every terminal attached to a session (used on disconnect).
    pub async fn close_for_session(&self, session_id: &str) {
        let senders: Vec<_> = self
            .terminals
            .lock()
            .map(|m| m.values().filter(|e| e.session_id == session_id).map(|e| e.tx.clone()).collect())
            .unwrap_or_default();
        for tx in senders {
            let _ = tx.send(TerminalAction::Close).await;
        }
    }
    pub fn count(&self) -> usize {
        self.terminals.lock().map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::Utf8Stream;
    #[test]
    fn utf8_split_across_packets_is_preserved() {
        let bytes = "é✓".as_bytes();
        let mut d = Utf8Stream::default();
        let mut out = String::new();
        for b in bytes {
            out.push_str(&d.push(&[*b]));
        }
        assert_eq!(out, "é✓");
        assert_eq!(d.push(&[0xff, b'a']), "\u{FFFD}a");
    }
}
