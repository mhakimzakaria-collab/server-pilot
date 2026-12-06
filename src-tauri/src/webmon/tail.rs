//! Bounded, incremental, rotation-aware log reading over SSH.
//!
//! Each poll runs one fixed command template that prints `STAT <inode> <size> <mtime>` and, only when the
//! file identity is unchanged and has grown, up to `max_bytes` from the stored byte offset
//! (`tail -c +N | head -c M`). Only complete lines are consumed; a partial last line is re-read next cycle.
//!
//! * Rename rotation (inode changed): the old file is located by inode in the same directory
//!   (`find -inum`) and its unread remainder is read once (bounded), then reading restarts at offset 0 of
//!   the new file.
//! * copytruncate (same inode, size < offset): reading restarts at 0; lines written between the last read
//!   and the truncation are only in the copy and are not re-read (counted as a possible gap).
//! * Backlog larger than `max_backlog_bytes`: skip ahead to a bounded tail and record a gap.
//! Whole files are never read; every command has a timeout and an output cap.
use super::remote::Remote;
use crate::error::AppResult;
use crate::ssh::sh_quote;
use crate::storage::now_secs;
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    Pending,
    Ok,
    Lagging,
    Missing,
    PermissionDenied,
    Error,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceState {
    pub source_id: String,
    pub label: String,
    pub path: String,
    pub role: String,
    pub status: SourceStatus,
    pub inode: Option<String>,
    pub size: u64,
    pub offset: u64,
    pub mtime: i64,
    pub last_read_at: Option<u64>,
    pub last_error: Option<String>,
    pub last_error_at: Option<u64>,
    pub last_parse_error: Option<String>,
    pub bytes_ingested: u64,
    pub records_parsed: u64,
    pub records_rejected: u64,
    pub rotations: u32,
    pub truncations: u32,
    pub skipped_bytes: u64,
    pub backlog_bytes: u64,
    pub last_record_ts: Option<i64>,
    #[serde(skip)]
    pub started: bool,
    #[serde(skip)]
    pub skip_partial: bool,
}

impl SourceState {
    pub fn new(source_id: &str, label: &str, path: &str, role: &str) -> Self {
        SourceState {
            source_id: source_id.into(),
            label: label.into(),
            path: path.into(),
            role: role.into(),
            status: SourceStatus::Pending,
            inode: None,
            size: 0,
            offset: 0,
            mtime: 0,
            last_read_at: None,
            last_error: None,
            last_error_at: None,
            last_parse_error: None,
            bytes_ingested: 0,
            records_parsed: 0,
            records_rejected: 0,
            rotations: 0,
            truncations: 0,
            skipped_bytes: 0,
            backlog_bytes: 0,
            last_record_ts: None,
            started: false,
            skip_partial: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceEvent {
    Started { offset: u64, size: u64 },
    Rotated { recovered_bytes: u64, old_file_found: bool },
    Truncated { lost_unknown: bool },
    Skipped { bytes: u64 },
    OverlongLine { bytes: u64 },
}

#[derive(Debug, Default)]
pub struct ReadResult {
    pub lines: Vec<String>,
    pub events: Vec<SourceEvent>,
    pub more_pending: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct ReadLimits {
    pub initial_tail_bytes: u64,
    pub max_bytes: u64,
    pub max_records: u64,
    pub max_backlog: u64,
    pub timeout: Duration,
}

pub fn read_command(path: &str, inode: &str, offset: u64, max: u64) -> AppResult<String> {
    let q = sh_quote(path)?;
    let inode = if inode.chars().all(|c| c.is_ascii_digit()) { inode } else { "" };
    Ok(format!(
        "P={q}; S=$(LC_ALL=C stat -L -c '%i %s %Y' \"$P\" 2>&1) || {{ printf 'ERR %s\\n' \"$S\"; exit 0; }}; \
         [ -r \"$P\" ] || {{ printf 'NOREAD %s\\n' \"$S\"; exit 0; }}; printf 'STAT %s\\n' \"$S\"; set -- $S; \
         if [ \"$1\" = '{inode}' ] && [ \"$2\" -gt {offset} ]; then tail -c +{start} \"$P\" | head -c {max}; fi",
        start = offset + 1
    ))
}

pub fn range_command(path: &str, offset: u64, max: u64) -> AppResult<String> {
    Ok(format!("tail -c +{} {} | head -c {max}", offset + 1, sh_quote(path)?))
}

pub fn find_inode_command(dir: &str, inode: &str) -> AppResult<Option<String>> {
    if inode.is_empty() || !inode.chars().all(|c| c.is_ascii_digit()) {
        return Ok(None);
    }
    Ok(Some(format!("find {} -maxdepth 1 -inum {inode} 2>/dev/null | head -n 1", sh_quote(dir)?)))
}

#[derive(Debug, PartialEq)]
enum Header {
    Stat { inode: String, size: u64, mtime: i64 },
    Err(String),
    NoRead(String),
}

fn parse_header(out: &[u8]) -> (Option<Header>, &[u8]) {
    let nl = out.iter().position(|&b| b == b'\n').unwrap_or(out.len());
    let head = String::from_utf8_lossy(&out[..nl]).into_owned();
    let rest = if nl < out.len() { &out[nl + 1..] } else { &[][..] };
    let h = if let Some(s) = head.strip_prefix("STAT ") {
        let f: Vec<&str> = s.split_whitespace().collect();
        match (f.first(), f.get(1).and_then(|v| v.parse().ok()), f.get(2).and_then(|v| v.parse().ok())) {
            (Some(i), Some(size), Some(mtime)) => Some(Header::Stat { inode: (*i).to_string(), size, mtime }),
            _ => None,
        }
    } else if let Some(e) = head.strip_prefix("ERR ") {
        Some(Header::Err(e.to_string()))
    } else {
        head.strip_prefix("NOREAD").map(|e| Header::NoRead(e.trim().to_string()))
    };
    (h, rest)
}

/// Splits complete lines from `data`, honouring the record limit. Returns (lines, consumed bytes).
fn take_lines(data: &[u8], max_records: u64, out: &mut Vec<String>) -> u64 {
    let mut consumed = 0usize;
    let mut count = 0u64;
    while consumed < data.len() && count < max_records {
        match data[consumed..].iter().position(|&b| b == b'\n') {
            Some(nl) => {
                let line = &data[consumed..consumed + nl];
                out.push(String::from_utf8_lossy(line).trim_end_matches('\r').to_string());
                consumed += nl + 1;
                count += 1;
            }
            None => break,
        }
    }
    consumed as u64
}

fn fail(state: &mut SourceState, status: SourceStatus, msg: String) {
    state.status = status;
    state.last_error = Some(msg.chars().take(300).collect());
    state.last_error_at = Some(now_secs());
}

/// One bounded poll of a log source. Updates `state` and returns complete lines in file order.
pub async fn poll(remote: &dyn Remote, state: &mut SourceState, lim: ReadLimits) -> AppResult<ReadResult> {
    let mut result = ReadResult::default();
    let cap = lim.max_bytes as usize + 4096;
    for _round in 0..4 {
        let inode = state.inode.clone().unwrap_or_default();
        let cmd = read_command(&state.path, if state.started { &inode } else { "" }, state.offset, lim.max_bytes)?;
        let out = remote.run(&cmd, lim.timeout, cap).await?;
        let (header, data) = parse_header(&out.stdout);
        match header {
            None => {
                let detail = if out.stderr.trim().is_empty() { "unexpected output from stat (is GNU/BusyBox stat available?)".to_string() } else { out.stderr.trim().to_string() };
                fail(state, SourceStatus::Error, detail);
                return Ok(result);
            }
            Some(Header::Err(e)) => {
                let l = e.to_ascii_lowercase();
                let status = if l.contains("no such file") {
                    SourceStatus::Missing
                } else if l.contains("permission denied") {
                    SourceStatus::PermissionDenied
                } else {
                    SourceStatus::Error
                };
                let msg = match status {
                    SourceStatus::Missing => format!("{} does not exist (wrong path, or not created yet).", state.path),
                    SourceStatus::PermissionDenied => format!("Permission denied while accessing {} — this is NOT an empty log. Grant read access (e.g. adm group) or enable sudo for this monitor.", state.path),
                    _ => e,
                };
                fail(state, status, msg);
                return Ok(result);
            }
            Some(Header::NoRead(_)) => {
                fail(state, SourceStatus::PermissionDenied, format!("{} exists but is not readable by the SSH user — this is NOT an empty log. Grant read access or enable sudo for this monitor.", state.path));
                return Ok(result);
            }
            Some(Header::Stat { inode: new_inode, size, mtime }) => {
                state.mtime = mtime;
                if !state.started {
                    state.started = true;
                    state.inode = Some(new_inode);
                    state.offset = size.saturating_sub(lim.initial_tail_bytes);
                    state.skip_partial = state.offset > 0;
                    state.size = size;
                    result.events.push(SourceEvent::Started { offset: state.offset, size });
                    continue;
                }
                if Some(&new_inode) != state.inode.as_ref() {
                    // Rename-based rotation: finish the old file if it is still in the same directory.
                    let mut recovered = 0;
                    let mut found = false;
                    let dir = state.path.rsplit_once('/').map(|(d, _)| if d.is_empty() { "/" } else { d }).unwrap_or("/").to_string();
                    if let Some(find) = find_inode_command(&dir, &inode)? {
                        if let Ok(f) = remote.run(&find, lim.timeout, 4096).await {
                            let old = String::from_utf8_lossy(&f.stdout).trim().to_string();
                            if crate::webmon::config::valid_remote_path(&old) {
                                found = true;
                                let r = remote.run(&range_command(&old, state.offset, lim.max_bytes)?, lim.timeout, cap).await?;
                                let consumed = take_lines(&r.stdout, lim.max_records, &mut result.lines);
                                recovered = consumed;
                                state.bytes_ingested += consumed;
                            }
                        }
                    }
                    state.rotations += 1;
                    state.inode = Some(new_inode);
                    state.offset = 0;
                    state.skip_partial = false;
                    result.events.push(SourceEvent::Rotated { recovered_bytes: recovered, old_file_found: found });
                    continue;
                }
                if size < state.offset {
                    state.truncations += 1;
                    state.offset = 0;
                    state.skip_partial = false;
                    result.events.push(SourceEvent::Truncated { lost_unknown: true });
                    continue;
                }
                if size - state.offset > lim.max_backlog {
                    let target = size.saturating_sub(lim.initial_tail_bytes);
                    let skipped = target - state.offset;
                    state.skipped_bytes += skipped;
                    state.offset = target;
                    state.skip_partial = true;
                    result.events.push(SourceEvent::Skipped { bytes: skipped });
                    continue;
                }
                state.size = size;
                let mut data = data;
                if state.skip_partial && !data.is_empty() {
                    match data.iter().position(|&b| b == b'\n') {
                        Some(nl) => {
                            state.offset += nl as u64 + 1;
                            state.skipped_bytes += nl as u64 + 1;
                            data = &data[nl + 1..];
                            state.skip_partial = false;
                        }
                        None => {
                            state.offset += data.len() as u64;
                            state.skipped_bytes += data.len() as u64;
                            data = &[];
                        }
                    }
                }
                let consumed = take_lines(data, lim.max_records.saturating_sub(result.lines.len() as u64), &mut result.lines);
                if consumed == 0 && data.len() as u64 >= lim.max_bytes {
                    // A single line longer than the per-cycle cap: skip it rather than stall forever.
                    state.offset += data.len() as u64;
                    state.records_rejected += 1;
                    state.skip_partial = true;
                    result.events.push(SourceEvent::OverlongLine { bytes: data.len() as u64 });
                } else {
                    state.offset += consumed;
                }
                state.bytes_ingested += consumed;
                state.backlog_bytes = size.saturating_sub(state.offset);
                state.last_read_at = Some(now_secs());
                state.status = if state.backlog_bytes > lim.max_bytes { SourceStatus::Lagging } else { SourceStatus::Ok };
                state.last_error = None;
                result.more_pending = state.backlog_bytes > 0 && consumed > 0;
                return Ok(result);
            }
        }
    }
    state.last_read_at = Some(now_secs());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::remote::LocalShell;
    use std::io::Write;

    fn lim() -> ReadLimits {
        ReadLimits { initial_tail_bytes: 64, max_bytes: 256, max_records: 1000, max_backlog: 4096, timeout: Duration::from_secs(20) }
    }

    fn msys(p: &std::path::Path) -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        if s.len() > 2 && s.as_bytes()[1] == b':' { format!("/{}{}", s[..1].to_ascii_lowercase(), &s[2..]) } else { s }
    }

    #[test]
    fn header_parsing_and_line_splitting() {
        let (h, rest) = parse_header(b"STAT 123 456 789\nabc\ndef");
        assert_eq!(h, Some(Header::Stat { inode: "123".into(), size: 456, mtime: 789 }));
        let mut lines = vec![];
        assert_eq!(take_lines(rest, 100, &mut lines), 4);
        assert_eq!(lines, vec!["abc"]);
        let (h, _) = parse_header(b"ERR stat: cannot stat '/x': No such file or directory\n");
        assert!(matches!(h, Some(Header::Err(_))));
        let mut lines = vec![];
        assert_eq!(take_lines(b"a\r\nb\nc\n", 2, &mut lines), 5, "record limit stops consumption");
        assert_eq!(lines, vec!["a", "b"]);
        let cmd = read_command("/var/log/it's", "12", 10, 100).unwrap();
        assert!(cmd.contains(r"P='/var/log/it'\''s'"), "path is single-quoted: {cmd}");
        assert!(read_command("/var/log/x\nrm -rf /", "", 0, 1).is_err());
        assert!(find_inode_command("/var/log", "12; reboot").unwrap().is_none());
    }

    struct Fixed(&'static str);
    impl Remote for Fixed {
        fn run<'a>(&'a self, _c: &'a str, _t: Duration, _m: usize) -> crate::webmon::remote::BoxFuture<'a, AppResult<crate::ssh::RawOutput>> {
            Box::pin(async move { Ok(crate::ssh::RawOutput { stdout: self.0.as_bytes().to_vec(), stderr: String::new(), exit_code: Some(0), truncated: false }) })
        }
    }

    #[tokio::test]
    async fn permission_errors_are_explicit_not_empty() {
        let mut st = SourceState::new("s", "ssl_access_log", "/var/log/httpd/ssl_access_log", "primary");
        let r = poll(&Fixed("ERR stat: cannot stat '/var/log/httpd/ssl_access_log': Permission denied
"), &mut st, lim()).await.unwrap();
        assert!(r.lines.is_empty());
        assert_eq!(st.status, SourceStatus::PermissionDenied);
        assert!(st.last_error.as_ref().unwrap().contains("NOT an empty log"));
        let mut st = SourceState::new("s", "access_log", "/var/log/httpd/access_log", "primary");
        poll(&Fixed("NOREAD 123 1300000 1800000000
"), &mut st, lim()).await.unwrap();
        assert_eq!(st.status, SourceStatus::PermissionDenied);
        let mut st = SourceState::new("s", "x", "/x", "primary");
        poll(&Fixed("sh: stat: command not found
"), &mut st, lim()).await.unwrap();
        assert_eq!(st.status, SourceStatus::Error);
    }

    /// Runs the exact SSH command templates against real coreutils (Git Bash) on real files:
    /// initial bounded tail, incremental reads, partial lines, rename rotation with old-file recovery,
    /// copytruncate, missing files and backlog skipping.
    #[tokio::test]
    async fn real_shell_incremental_rotation_truncation() {
        let Some(shell) = LocalShell::find() else {
            eprintln!("SKIPPED: no POSIX bash found");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("access_log");
        let path = msys(&file);
        let mut st = SourceState::new("s1", "access", &path, "primary");

        // Missing file is reported as Missing, not empty.
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert!(r.lines.is_empty());
        assert_eq!(st.status, SourceStatus::Missing);

        // Existing 200-byte history: only a bounded tail (64 B) is read, first partial line dropped.
        let mut f = std::fs::File::create(&file).unwrap();
        for i in 0..20 {
            writeln!(f, "old line {i:04}").unwrap(); // 14 bytes each
        }
        f.flush().unwrap();
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert!(matches!(r.events[0], SourceEvent::Started { .. }));
        assert_eq!(st.status, SourceStatus::Ok, "{:?}", st.last_error);
        assert!(r.lines.len() <= 5 && !r.lines.is_empty(), "bounded tail: {:?}", r.lines);
        assert_eq!(r.lines.last().unwrap(), "old line 0019");
        assert!(r.lines.iter().all(|l| l.starts_with("old line ")), "no partial first line");
        assert_eq!(st.offset, 280);

        // Incremental append including a partial line.
        write!(f, "new 1\nnew 2\npart").unwrap();
        f.flush().unwrap();
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert_eq!(r.lines, vec!["new 1", "new 2"]);
        writeln!(f, "ial").unwrap();
        f.flush().unwrap();
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert_eq!(r.lines, vec!["partial"]);
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert!(r.lines.is_empty(), "no duplicate reads");

        // Rename rotation: unread tail of the old file is recovered, then the new file is read from 0.
        writeln!(f, "before rotate").unwrap();
        drop(f);
        std::fs::rename(&file, dir.path().join("access_log-20261116")).unwrap();
        let mut f = std::fs::File::create(&file).unwrap();
        writeln!(f, "after rotate").unwrap();
        f.flush().unwrap();
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert!(r.events.iter().any(|e| matches!(e, SourceEvent::Rotated { old_file_found: true, .. })), "{:?}", r.events);
        assert_eq!(r.lines, vec!["before rotate", "after rotate"]);
        assert_eq!(st.rotations, 1);

        // copytruncate: same inode, size shrinks.
        writeln!(f, "more").unwrap();
        f.flush().unwrap();
        poll(&shell, &mut st, lim()).await.unwrap();
        f.set_len(0).unwrap();
        drop(f);
        let mut f = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
        writeln!(f, "x").unwrap();
        f.flush().unwrap();
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert!(r.events.iter().any(|e| matches!(e, SourceEvent::Truncated { .. })));
        assert_eq!(r.lines, vec!["x"]);

        // Large burst beyond max_backlog: skip ahead with a recorded gap; per-cycle cap respected.
        for i in 0..1000 {
            writeln!(f, "burst {i:05}").unwrap();
        }
        f.flush().unwrap();
        let r = poll(&shell, &mut st, lim()).await.unwrap();
        assert!(r.events.iter().any(|e| matches!(e, SourceEvent::Skipped { .. })));
        assert!(st.skipped_bytes > 0);
        assert!(r.lines.iter().map(|l| l.len() + 1).sum::<usize>() <= 256);
        assert_eq!(r.lines.last().unwrap(), "burst 00999");
    }
}
