//! Log parsing for display and CSV export. Timestamps and severities are taken verbatim from the line only
//! when present in a recognised format — never inferred or invented. Continuation lines (stack traces etc.)
//! are grouped into the preceding timestamped entry.
use crate::error::{AppError, AppResult};
use crate::ssh::{SshHandle, sh_quote};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogLine {
    /// 1-based line number in the source file when known.
    pub n: Option<u64>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub line: Option<u64>,
    pub timestamp: Option<String>,
    pub severity: Option<String>,
    pub message: String,
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

fn digits(s: &str, n: usize) -> bool {
    s.len() >= n && s.as_bytes()[..n].iter().all(u8::is_ascii_digit)
}

/// Returns the timestamp text exactly as it appears at the start of the line (or in an Apache bracket).
pub fn extract_timestamp(line: &str) -> Option<String> {
    let l = line.trim_start_matches('[');
    // ISO 8601: 2026-11-15 10:00:01 / 2026-11-15T10:00:01(.123)(+00:00|Z)
    if l.len() >= 19 && digits(l, 4) && l.get(4..5) == Some("-") && l.get(5..).is_some_and(|x| digits(x, 2)) && l.get(7..8) == Some("-") && l.get(8..).is_some_and(|x| digits(x, 2)) && matches!(l.get(10..11), Some(" " | "T")) && l.get(11..).is_some_and(|x| digits(x, 2)) && l.get(13..14) == Some(":") && l.get(14..).is_some_and(|x| digits(x, 2)) && l.get(16..17) == Some(":") && l.get(17..).is_some_and(|x| digits(x, 2)) {
        let end = l.get(19..)?.find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | ',' | '+' | '-' | ':' | 'Z'))).map(|i| 19 + i).unwrap_or(l.len());
        return Some(l[..end].trim_end_matches([',', '-', '+', ':']).to_string());
    }
    // syslog: "Nov 15 10:00:01"
    if l.len() >= 15 && l.get(..3).is_some_and(|m| MONTHS.contains(&m)) && l.get(3..4) == Some(" ") {
        let rest = l.get(4..)?;
        let (day, rest) = rest.trim_start().split_once(' ')?;
        if day.len() <= 2 && day.chars().all(|c| c.is_ascii_digit()) && rest.len() >= 8 && digits(rest, 2) && rest.get(2..3) == Some(":") && rest.get(3..).is_some_and(|x| digits(x, 2)) && rest.get(5..6) == Some(":") && rest.get(6..).is_some_and(|x| digits(x, 2)) {
            let start = line.find(l.get(..3)?)?;
            let full = &line[start..];
            let len = full.find(rest.get(..8)?).map(|i| i + 8)?;
            return Some(full[..len].to_string());
        }
    }
    // Apache error_log: "[Sun Nov 15 10:00:01.123456 2026]"
    if line.starts_with('[') && l.len() >= 24 && l.get(..3).is_some_and(|m| DAYS.contains(&m)) {
        if let Some(close) = line.find(']') {
            let inner = &line[1..close];
            if inner.split_whitespace().count() >= 5 {
                return Some(inner.to_string());
            }
        }
    }
    // Apache/Nginx access: '... [15/Nov/2026:10:00:01 +0000] ...'
    if let Some(open) = line.find('[') {
        let after = &line[open + 1..];
        if after.len() >= 20 && digits(after, 2) && after.get(2..3) == Some("/") && after.get(3..6).is_some_and(|m| MONTHS.contains(&m)) && after.get(6..7) == Some("/") && after.get(7..).is_some_and(|x| digits(x, 4)) {
            if let Some(close) = after.find(']') {
                return Some(after[..close].to_string());
            }
        }
    }
    None
}

/// Severity only from explicit markers: Apache `[error]`/`[core:warn]`, `level=error`, or a standalone
/// upper-case level token near the start of the line.
pub fn extract_severity(line: &str) -> Option<String> {
    const LEVELS: [&str; 10] = ["emerg", "alert", "crit", "error", "warn", "notice", "info", "debug", "fatal", "critical"];
    let lower = line.to_ascii_lowercase();
    for lvl in LEVELS {
        if lower.contains(&format!("[{lvl}]")) || lower.contains(&format!(":{lvl}]")) || lower.contains(&format!("level={lvl}")) || lower.contains(&format!("level=\"{lvl}\"")) {
            return Some(lvl.to_string());
        }
    }
    if lower.contains("[warning]") || lower.contains("level=warning") {
        return Some("warn".into());
    }
    let head: String = line.chars().take(120).collect();
    for tok in head.split(|c: char| !c.is_ascii_alphabetic()) {
        match tok {
            "ERROR" => return Some("error".into()),
            "WARN" | "WARNING" => return Some("warn".into()),
            "FATAL" => return Some("fatal".into()),
            "CRITICAL" | "CRIT" => return Some("crit".into()),
            "INFO" => return Some("info".into()),
            "DEBUG" => return Some("debug".into()),
            "NOTICE" => return Some("notice".into()),
            _ => {}
        }
    }
    None
}

/// Groups lines into entries. Lines without a timestamp following a timestamped line are continuations.
pub fn group_entries(lines: &[LogLine], multiline: bool) -> Vec<LogEntry> {
    let mut out: Vec<LogEntry> = Vec::new();
    for l in lines {
        let ts = extract_timestamp(&l.text);
        if multiline && ts.is_none() {
            if let Some(prev) = out.last_mut() {
                if prev.timestamp.is_some() {
                    prev.message.push('\n');
                    prev.message.push_str(&l.text);
                    continue;
                }
            }
        }
        out.push(LogEntry { line: l.n, severity: extract_severity(&l.text), timestamp: ts, message: l.text.clone() });
    }
    out
}

/// Splits "N:text" lines produced by `grep -n` / `awk '{print NR":"$0}'`.
pub fn split_numbered(raw: &str) -> LogLine {
    match raw.split_once(':') {
        Some((n, rest)) if !n.is_empty() && n.len() <= 12 && n.chars().all(|c| c.is_ascii_digit()) => LogLine { n: n.parse().ok(), text: rest.to_string() },
        _ => LogLine { n: None, text: raw.to_string() },
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExportScope {
    pub path: String,
    /// "search": full server-side grep result; "tail": the last `lines` lines of the file.
    pub mode: String,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub ignore_case: bool,
    #[serde(default)]
    pub lines: u64,
    #[serde(default)]
    pub unit: Option<String>,
}

pub const MAX_EXPORT_LINES: u64 = 2_000_000;

/// Command producing numbered lines ("N:text") for a full server-side export (journal output is unnumbered).
pub fn export_command(s: &ExportScope) -> AppResult<String> {
    if s.path == "journal" {
        let unit = match s.unit.as_deref().filter(|u| !u.is_empty()) {
            Some(u) if crate::admin::valid_service_name(u) => format!(" -u {}", sh_quote(u)?),
            Some(_) => return Err(AppError::invalid("Invalid unit name.")),
            None => String::new(),
        };
        let base = format!("LC_ALL=C journalctl --no-pager -o short-iso{unit}");
        return Ok(match (s.mode.as_str(), s.search.as_deref().filter(|x| !x.is_empty())) {
            ("search", Some(q)) => format!("{base} 2>&1 | grep {}-F -e {}", if s.ignore_case { "-i " } else { "" }, sh_quote(q)?),
            _ => format!("{base} -n {} 2>&1", s.lines.clamp(1, MAX_EXPORT_LINES)),
        });
    }
    if !s.path.starts_with('/') || s.path.contains('\0') {
        return Err(AppError::invalid("Log path must be absolute."));
    }
    let p = sh_quote(&s.path)?;
    match s.mode.as_str() {
        "search" => {
            let q = s.search.as_deref().filter(|x| !x.is_empty()).ok_or_else(|| AppError::invalid("A search term is required for a search export."))?;
            Ok(format!("LC_ALL=C grep -n {}-F -e {} -- {p}", if s.ignore_case { "-i " } else { "" }, sh_quote(q)?))
        }
        "tail" => {
            let n = s.lines.clamp(1, MAX_EXPORT_LINES);
            Ok(format!("LC_ALL=C t=$(wc -l < {p}) && awk -v s=$((t-{n})) 'NR>s {{print NR\":\"$0}}' {p}"))
        }
        _ => Err(AppError::invalid("Unknown export scope.")),
    }
}

/// Streams a remote command's stdout line by line (bounded), without buffering the whole output.
pub async fn stream_lines(handle: &SshHandle, cmd: &str, timeout: Duration, max_lines: u64, mut on_line: impl FnMut(&str) -> AppResult<()>) -> AppResult<(u64, bool, String)> {
    let run = async {
        let mut channel = handle.channel_open_session().await.map_err(|_| AppError::new("channel_failed", "Unable to open SSH channel."))?;
        channel.exec(true, cmd).await.map_err(|_| AppError::new("exec_failed", "Remote command could not be started."))?;
        channel.eof().await.ok();
        let mut pending: Vec<u8> = Vec::new();
        let mut count = 0u64;
        let mut truncated = false;
        let mut stderr = String::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                russh::ChannelMsg::Data { data } => {
                    if truncated {
                        continue;
                    }
                    pending.extend_from_slice(&data);
                    while let Some(pos) = pending.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = pending.drain(..=pos).collect();
                        let text = String::from_utf8_lossy(&line[..line.len() - 1]);
                        on_line(text.trim_end_matches('\r'))?;
                        count += 1;
                        if count >= max_lines {
                            truncated = true;
                            let _ = channel.close().await;
                            break;
                        }
                    }
                }
                russh::ChannelMsg::ExtendedData { data, .. } => {
                    if stderr.len() < 4096 {
                        stderr.push_str(&String::from_utf8_lossy(&data));
                    }
                }
                _ => {}
            }
        }
        if !truncated && !pending.is_empty() {
            on_line(String::from_utf8_lossy(&pending).trim_end_matches('\r'))?;
            count += 1;
        }
        Ok::<_, AppError>((count, truncated, stderr))
    };
    tokio::time::timeout(timeout, run).await.map_err(|_| AppError::new("timeout", "Export timed out."))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timestamps_are_extracted_verbatim_or_not_at_all() {
        assert_eq!(extract_timestamp("2026-11-15 10:00:01 line").as_deref(), Some("2026-11-15 10:00:01"));
        assert_eq!(extract_timestamp("2026-11-15T10:00:01.123+00:00 msg").as_deref(), Some("2026-11-15T10:00:01.123+00:00"));
        assert_eq!(extract_timestamp("Nov 15 10:00:01 web sshd[1]: x").as_deref(), Some("Nov 15 10:00:01"));
        assert_eq!(extract_timestamp("Nov  5 10:00:01 web sshd[1]: x").as_deref(), Some("Nov  5 10:00:01"));
        assert_eq!(extract_timestamp("[Sun Nov 15 10:00:01.123456 2026] [core:error] [pid 1] x").as_deref(), Some("Sun Nov 15 10:00:01.123456 2026"));
        assert_eq!(extract_timestamp("10.0.0.1 - - [15/Nov/2026:10:00:01 +0000] \"GET / HTTP/1.1\" 200").as_deref(), Some("15/Nov/2026:10:00:01 +0000"));
        assert_eq!(extract_timestamp("plain message without time"), None);
        assert_eq!(extract_timestamp("    at com.example.Foo(Foo.java:10)"), None);
        // Non-ASCII content must never panic on slicing.
        for odd in ["2026é11-15 10:00:01", "Nové 15 x", "[Søn Nov 15 10:00:01 2026]", "[15/Nøv/2026:10:00:01 +0000]", "ü", "１２３４-５６"] {
            let _ = extract_timestamp(odd);
            let _ = extract_severity(odd);
        }
    }
    #[test]
    fn severity_only_from_explicit_markers() {
        assert_eq!(extract_severity("[Sun Nov 15 2026] [core:error] [pid 1] AH00124").as_deref(), Some("error"));
        assert_eq!(extract_severity("2026-11-15 10:00:01 ERROR Something failed").as_deref(), Some("error"));
        assert_eq!(extract_severity("ts=1 level=warn msg=x").as_deref(), Some("warn"));
        assert_eq!(extract_severity("connection error from client"), None, "lower-case prose is not a level marker");
        assert_eq!(extract_severity("Nov 15 10:00:01 web CRON[1]: (root) CMD (x)"), None);
    }
    #[test]
    fn multiline_entries_group_continuations() {
        let lines = vec![
            LogLine { n: Some(10), text: "2026-11-15 10:00:01 ERROR boom".into() },
            LogLine { n: Some(11), text: "    at a.b(C.java:1)".into() },
            LogLine { n: Some(12), text: "2026-11-15 10:00:02 INFO ok".into() },
        ];
        let e = group_entries(&lines, true);
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].line, e[0].message.as_str(), e[0].severity.as_deref()), (Some(10), "2026-11-15 10:00:01 ERROR boom\n    at a.b(C.java:1)", Some("error")));
        assert_eq!(group_entries(&lines, false).len(), 3);
    }
    #[test]
    fn numbered_lines_and_commands() {
        assert_eq!(split_numbered("42:hello:world"), LogLine { n: Some(42), text: "hello:world".into() });
        assert_eq!(split_numbered("Nov 15 10:00:01 x"), LogLine { n: None, text: "Nov 15 10:00:01 x".into() });
        let s = ExportScope { path: "/var/log/a b".into(), mode: "search".into(), search: Some("x'y".into()), ignore_case: true, lines: 0, unit: None };
        assert_eq!(export_command(&s).unwrap(), "LC_ALL=C grep -n -i -F -e 'x'\\''y' -- '/var/log/a b'");
        let t = ExportScope { mode: "tail".into(), lines: 500, search: None, ..s.clone() };
        assert_eq!(export_command(&t).unwrap(), "LC_ALL=C t=$(wc -l < '/var/log/a b') && awk -v s=$((t-500)) 'NR>s {print NR\":\"$0}' '/var/log/a b'");
        assert!(export_command(&ExportScope { path: "rel".into(), ..t }).is_err());
    }
}
