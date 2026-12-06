//! Remote command execution used by the Web Monitor. Production uses the existing SSH session; tests use a
//! local POSIX shell (Git Bash on Windows) so the exact same command templates run against real coreutils.
use crate::error::{AppError, AppResult};
use crate::ssh::{RawOutput, Session};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait Remote: Send + Sync {
    /// Runs a command built only from fixed templates and `sh_quote`d values.
    fn run<'a>(&'a self, command: &'a str, timeout: Duration, max_bytes: usize) -> BoxFuture<'a, AppResult<RawOutput>>;
    fn is_closed(&self) -> bool {
        false
    }
}

/// SSH-backed remote. With `sudo`, the command is wrapped as `sudo -n -- sh -c '<cmd>'` (or `-S` with the
/// stored sudo password when the user explicitly allowed it). Without it, commands run as the SSH user.
pub struct SshRemote {
    pub session: Arc<Session>,
    pub sudo: bool,
    pub sudo_password: Option<String>,
}

impl SshRemote {
    fn wrap(&self, command: &str) -> AppResult<String> {
        if !self.sudo {
            return Ok(command.to_string());
        }
        let q = crate::ssh::sh_quote(command)?;
        Ok(if self.sudo_password.is_some() { format!("sudo -S -p '' -- sh -c {q}") } else { format!("sudo -n -- sh -c {q}") })
    }
}

impl Remote for SshRemote {
    fn run<'a>(&'a self, command: &'a str, timeout: Duration, max_bytes: usize) -> BoxFuture<'a, AppResult<RawOutput>> {
        Box::pin(async move {
            if self.session.is_closed() {
                return Err(AppError::new("disconnected", "The SSH session is closed."));
            }
            let full = self.wrap(command)?;
            let stdin = self.sudo_password.as_ref().filter(|_| self.sudo).map(|p| format!("{p}\n").into_bytes());
            crate::ssh::exec_bytes(&self.session.handle, &full, stdin.as_deref(), timeout, max_bytes).await
        })
    }
    fn is_closed(&self) -> bool {
        self.session.is_closed()
    }
}

/// Local POSIX shell (tests only). Runs `bash -c <command>` with a timeout and bounded output.
#[cfg(test)]
pub struct LocalShell {
    pub bash: std::path::PathBuf,
}

#[cfg(test)]
impl LocalShell {
    pub fn find() -> Option<LocalShell> {
        let candidates = [r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe", "/bin/bash", "/usr/bin/bash"];
        candidates.iter().map(std::path::PathBuf::from).find(|p| p.exists()).map(|bash| LocalShell { bash })
    }
}

#[cfg(test)]
impl Remote for LocalShell {
    fn run<'a>(&'a self, command: &'a str, timeout: Duration, max_bytes: usize) -> BoxFuture<'a, AppResult<RawOutput>> {
        Box::pin(async move {
            let mut cmd = tokio::process::Command::new(&self.bash);
            cmd.arg("-c").arg(command).kill_on_drop(true);
            let out = tokio::time::timeout(timeout, cmd.output())
                .await
                .map_err(|_| AppError::new("timeout", "Local command timed out."))?
                .map_err(|e| AppError::internal(format!("bash: {e}")))?;
            let truncated = out.stdout.len() > max_bytes;
            let mut stdout = out.stdout;
            stdout.truncate(max_bytes);
            Ok(RawOutput { stdout, stderr: String::from_utf8_lossy(&out.stderr).into_owned(), exit_code: out.status.code().map(|c| c as u32), truncated })
        })
    }
}
