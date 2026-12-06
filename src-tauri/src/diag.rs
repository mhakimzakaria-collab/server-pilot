//! Persistent, redacted diagnostic logging.
//!
//! * `<data>/logs/serverpilot.log`, rotated at 2 MiB, 5 generations kept; files older than 14 days are deleted.
//! * Every message passes through `redact()`; callers must never pass credentials or SSH payloads.
//! * A panic hook records panic message + location + backtrace. A hook cannot rescue a process from a
//!   non-unwinding panic or a native fault — it only makes the cause visible. To tell outcomes apart on the next
//!   start, a `session.lock` marker is written at startup and removed on clean exit:
//!     - lock absent                      -> previous session ended cleanly
//!     - lock present + `last-panic.txt`  -> previous session ended after a Rust panic
//!     - lock present, no panic marker    -> previous session terminated unexpectedly (native crash, kill, power loss)
use crate::redact::redact;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_BYTES: u64 = 2 * 1024 * 1024;
const GENERATIONS: u32 = 5;
const RETENTION_SECS: u64 = 14 * 86_400;

struct Logger {
    dir: PathBuf,
    lock: Mutex<()>,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PreviousSession {
    /// "clean", "panic", "unexpected_termination" or "first_run".
    pub outcome: String,
    pub detail: Option<String>,
}

static PREVIOUS: OnceLock<PreviousSession> = OnceLock::new();

pub fn log_dir() -> Option<PathBuf> {
    LOGGER.get().map(|l| l.dir.clone())
}

fn now() -> String {
    crate::metrics::iso_utc(crate::storage::now_secs())
}

/// Initialises logging in `<data_dir>/logs`, evaluates how the previous session ended and installs the panic hook.
pub fn init(data_dir: &Path) {
    let dir = data_dir.join("logs");
    let _ = fs::create_dir_all(&dir);
    prune(&dir, crate::storage::now_secs());
    let lock = dir.join("session.lock");
    let panic_marker = dir.join("last-panic.txt");
    let previous = if lock.exists() {
        match fs::read_to_string(&panic_marker) {
            Ok(p) => PreviousSession { outcome: "panic".into(), detail: Some(p.lines().take(3).collect::<Vec<_>>().join(" | ")) },
            Err(_) => PreviousSession {
                outcome: "unexpected_termination".into(),
                detail: Some("The previous session ended without a clean shutdown and without a recorded Rust panic (native crash, forced kill or power loss). See Windows Event Viewer > Application for a matching error.".into()),
            },
        }
    } else if dir.join("serverpilot.log").exists() {
        PreviousSession { outcome: "clean".into(), detail: None }
    } else {
        PreviousSession { outcome: "first_run".into(), detail: None }
    };
    let _ = fs::remove_file(&panic_marker);
    let _ = fs::write(&lock, now());
    let _ = LOGGER.set(Logger { dir, lock: Mutex::new(()) });
    let _ = PREVIOUS.set(previous.clone());
    install_panic_hook();
    info("app", &format!("start version={} commit={} built={} channel={} os={} arch={}", crate::build_info::VERSION, crate::build_info::GIT_COMMIT, crate::build_info::BUILD_TIMESTAMP, crate::build_info::CHANNEL, std::env::consts::OS, std::env::consts::ARCH));
    if previous.outcome == "panic" || previous.outcome == "unexpected_termination" {
        warn("app", &format!("previous session outcome: {} {}", previous.outcome, previous.detail.clone().unwrap_or_default()));
    }
}

pub fn previous_session() -> PreviousSession {
    PREVIOUS.get().cloned().unwrap_or(PreviousSession { outcome: "unknown".into(), detail: None })
}

/// Marks a clean shutdown (removes the session lock).
pub fn shutdown() {
    info("app", "clean shutdown");
    if let Some(l) = LOGGER.get() {
        let _ = fs::remove_file(l.dir.join("session.lock"));
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_else(|| "unknown".into());
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".into());
        let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let msg = format!("PANIC thread={thread} at {location}: {payload}\n{}", bt.lines().take(60).collect::<Vec<_>>().join("\n"));
        write_line("PANIC", "panic", &msg);
        if let Some(l) = LOGGER.get() {
            let _ = fs::write(l.dir.join("last-panic.txt"), redact(&format!("{} {}", now(), msg)));
        }
        previous(info);
    }));
}

fn rotate(dir: &Path) {
    let file = dir.join("serverpilot.log");
    if fs::metadata(&file).map(|m| m.len() < MAX_BYTES).unwrap_or(true) {
        return;
    }
    let _ = fs::remove_file(dir.join(format!("serverpilot.log.{GENERATIONS}")));
    for i in (1..GENERATIONS).rev() {
        let _ = fs::rename(dir.join(format!("serverpilot.log.{i}")), dir.join(format!("serverpilot.log.{}", i + 1)));
    }
    let _ = fs::rename(&file, dir.join("serverpilot.log.1"));
}

/// Deletes rotated logs older than the retention window.
pub fn prune(dir: &Path, now_secs: u64) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("serverpilot.log.") {
            continue;
        }
        let age = entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| now_secs.saturating_sub(d.as_secs()));
        if age.is_some_and(|a| a > RETENTION_SECS) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn write_line(level: &str, category: &str, message: &str) {
    let Some(l) = LOGGER.get() else { return };
    let Ok(_g) = l.lock.lock() else { return };
    rotate(&l.dir);
    let line = format!("{} {level:<5} [{category}] {}\n", now(), redact(message).replace('\r', ""));
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(l.dir.join("serverpilot.log")) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn info(category: &str, message: &str) {
    write_line("INFO", category, message);
}
pub fn warn(category: &str, message: &str) {
    write_line("WARN", category, message);
}
pub fn error(category: &str, message: &str) {
    write_line("ERROR", category, message);
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogFile {
    pub name: String,
    pub size: u64,
}

pub fn files() -> Vec<LogFile> {
    let Some(dir) = log_dir() else { return vec![] };
    let mut out: Vec<LogFile> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("serverpilot.log") || e.file_name() == "last-panic.txt")
        .map(|e| LogFile { name: e.file_name().to_string_lossy().into_owned(), size: e.metadata().map(|m| m.len()).unwrap_or(0) })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Builds a redacted plain-text diagnostic bundle: build info, previous-session outcome, environment summary
/// and the recent log tail. Profiles, credentials, hosts' data and audit details are not included.
pub fn bundle(extra: &[(&str, String)]) -> String {
    let mut out = String::new();
    out.push_str("ServerPilot Studio diagnostic bundle\n====================================\n");
    out.push_str(&format!("generated: {}\n", now()));
    out.push_str(&format!("version: {}\ncommit: {}\nbuilt: {}\nchannel: {}\nos: {} {}\n", crate::build_info::VERSION, crate::build_info::GIT_COMMIT, crate::build_info::BUILD_TIMESTAMP, crate::build_info::CHANNEL, std::env::consts::OS, std::env::consts::ARCH));
    let prev = previous_session();
    out.push_str(&format!("previous session: {} {}\n", prev.outcome, prev.detail.unwrap_or_default()));
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\n"));
    }
    if let Some(dir) = log_dir() {
        for name in ["last-panic.txt", "serverpilot.log.1", "serverpilot.log"] {
            if let Ok(text) = fs::read_to_string(dir.join(name)) {
                let lines: Vec<&str> = text.lines().collect();
                let tail = &lines[lines.len().saturating_sub(2000)..];
                out.push_str(&format!("\n--- {name} (last {} lines) ---\n", tail.len()));
                out.push_str(&redact(&tail.join("\n")));
                out.push('\n');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The only test that calls init(): installs the hook in this test process and checks that a panic is
    /// recorded (redacted) in the log and the panic marker, which the next start reports as "panic".
    #[test]
    fn panic_is_recorded_redacted() {
        let dir = tempfile::tempdir().unwrap();
        init(dir.path());
        let _ = std::thread::Builder::new().name("panicker".into()).spawn(|| panic!("boom while connecting password=hunter2")).unwrap().join();
        let marker = fs::read_to_string(dir.path().join("logs/last-panic.txt")).unwrap();
        assert!(marker.contains("boom while connecting") && marker.contains("panicker"));
        assert!(!marker.contains("hunter2"), "panic text must be redacted");
        let log = fs::read_to_string(dir.path().join("logs/serverpilot.log")).unwrap();
        assert!(log.contains("PANIC") && log.contains("start version=") && !log.contains("hunter2"));
        assert!(dir.path().join("logs/session.lock").exists(), "lock stays until clean shutdown");
    }

    #[test]
    fn rotation_and_retention() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        fs::write(d.join("serverpilot.log"), vec![b'x'; (MAX_BYTES + 1) as usize]).unwrap();
        rotate(d);
        assert!(d.join("serverpilot.log.1").exists() && !d.join("serverpilot.log").exists());
        fs::write(d.join("serverpilot.log"), vec![b'y'; (MAX_BYTES + 1) as usize]).unwrap();
        rotate(d);
        assert!(d.join("serverpilot.log.2").exists());
        // Retention: everything rotated counts as "old" when now is far in the future.
        prune(d, crate::storage::now_secs() + RETENTION_SECS + 10);
        assert!(!d.join("serverpilot.log.1").exists() && !d.join("serverpilot.log.2").exists());
    }
}
