//! Owner-aware crontab management.
//!
//! * Current SSH user: `crontab -l` / `crontab -`.
//! * Another user (including root): `sudo -n|-S -p '' -- crontab -u <validated user> -l`. No root shell is
//!   ever opened. The sudo password (when needed) comes from Windows Credential Manager inside the backend
//!   and is written only to sudo's stdin.
//! * Results are classified from exit status + stderr: an empty stdout is never treated as "empty crontab"
//!   unless crontab itself says "no crontab for <user>".
//! * Writes: optimistic concurrency (content hash), local backup, and for other owners the new content is
//!   uploaded to a 0600 temp file over SFTP and installed with `sudo crontab -u <user> <file>`.
use crate::admin::{CronEdit, CronLine, apply_cron_edit, hash_content, parse_crontab};
use crate::error::{AppError, AppResult};
use crate::ssh::{ExecOutput, Session, SshHandle, exec, sh_quote};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(45);
const MAX_CRONTAB: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SudoMode {
    /// No privilege escalation (only valid for the current SSH user).
    None,
    /// `sudo -n`: works only with NOPASSWD rules; never prompts.
    Nopasswd,
    /// `sudo -S`: password read from Windows Credential Manager by the backend.
    Password,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CronContext {
    /// `None` = the SSH login user's own crontab.
    pub owner: Option<String>,
    pub sudo: SudoMode,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CronView {
    pub ssh_user: String,
    pub owner: String,
    pub mechanism: String,
    pub lines: Vec<CronLine>,
    pub content_hash: String,
    pub available: bool,
    pub empty: bool,
    pub line_count: usize,
    pub job_count: usize,
}

pub fn valid_username(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c == '_')
        && name.len() <= 32
        && name.chars().enumerate().all(|(i, c)| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.') || (c == '$' && i == name.len() - 1))
}

fn mechanism(ctx: &CronContext, ssh_user: &str) -> String {
    match (&ctx.owner, ctx.sudo) {
        (None, _) => format!("crontab -l as {ssh_user}"),
        (Some(o), SudoMode::Nopasswd) => format!("sudo -n crontab -u {o}"),
        (Some(o), SudoMode::Password) => format!("sudo -S crontab -u {o} (password from Credential Manager)"),
        (Some(o), SudoMode::None) => format!("crontab -u {o} (no sudo)"),
    }
}

/// Normalises the context: an explicit owner equal to the SSH user is the "current user" case.
pub fn normalise(ctx: &CronContext, ssh_user: &str) -> AppResult<CronContext> {
    match &ctx.owner {
        None => Ok(CronContext { owner: None, sudo: SudoMode::None }),
        Some(o) if o == ssh_user => Ok(CronContext { owner: None, sudo: SudoMode::None }),
        Some(o) if valid_username(o) => Ok(ctx.clone()),
        Some(_) => Err(AppError::invalid("Invalid Linux user name.")),
    }
}

/// Builds the command for `crontab` with the given trailing arguments (already quoted).
pub fn crontab_command(ctx: &CronContext, args: &str) -> AppResult<String> {
    Ok(match (&ctx.owner, ctx.sudo) {
        (None, _) => format!("LC_ALL=C crontab {args}"),
        (Some(o), SudoMode::None) => format!("LC_ALL=C crontab -u {} {args}", sh_quote(o)?),
        (Some(o), SudoMode::Nopasswd) => format!("LC_ALL=C sudo -n -- crontab -u {} {args}", sh_quote(o)?),
        (Some(o), SudoMode::Password) => format!("LC_ALL=C sudo -S -p '' -- crontab -u {} {args}", sh_quote(o)?),
    })
}

/// Maps a failed crontab/sudo invocation to an actionable error.
pub fn classify_failure(out: &ExecOutput, owner: &str) -> AppError {
    let text = format!("{}\n{}", out.stderr, out.stdout);
    let lower = text.to_ascii_lowercase();
    let first = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").chars().take(300).collect::<String>();
    if (lower.contains("sudo:") && lower.contains("not found")) || (out.exit_code == Some(127) && lower.contains("sudo")) {
        AppError::new("sudo_missing", "sudo is not installed on this server, so other users' crontabs cannot be read.")
    } else if lower.contains("a password is required") || lower.contains("a terminal is required") {
        AppError::new("sudo_password_required", "sudo requires a password for this command. Choose 'sudo with password' and store the sudo password for this profile (or use the stored SSH password).")
    } else if lower.contains("incorrect password") || lower.contains("sorry, try again") || lower.contains("password attempts") {
        AppError::new("sudo_auth_failed", "sudo rejected the password. Update the sudo password stored for this profile.")
    } else if lower.contains("not in the sudoers") || lower.contains("not allowed to execute") || lower.contains("may not run sudo") || lower.contains("is not allowed to run sudo") {
        AppError::new("sudo_denied", format!("The SSH user is not permitted to run crontab for {owner} via sudo. Ask an administrator to add a sudoers rule for /usr/bin/crontab."))
    } else if lower.contains("must be privileged") || lower.contains("permission denied") || lower.contains("not allowed to use this program") {
        AppError::new("permission_denied", format!("Permission denied reading the crontab of {owner}: {first}"))
    } else if lower.contains("crontab: command not found") || lower.contains("crontab: not found") {
        AppError::new("cron_unavailable", "crontab is not installed on this server.")
    } else if lower.contains("unknown user") || lower.contains("does not exist") || lower.contains("user ") && lower.contains("unknown") {
        AppError::new("unknown_user", format!("The user {owner} does not exist on this server."))
    } else {
        AppError::new("cron_error", format!("crontab failed (exit {}): {first}", out.exit_code.map(|c| c.to_string()).unwrap_or("?".into())))
    }
}

async fn run(handle: &SshHandle, ctx: &CronContext, args: &str, sudo_password: Option<&str>, extra_stdin: Option<&[u8]>) -> AppResult<ExecOutput> {
    let cmd = crontab_command(ctx, args)?;
    let mut stdin = Vec::new();
    if ctx.owner.is_some() && ctx.sudo == SudoMode::Password {
        let pw = sudo_password.ok_or_else(|| AppError::new("sudo_password_missing", "No sudo password is stored for this profile. Add it in the profile editor (stored in Windows Credential Manager)."))?;
        stdin.extend_from_slice(pw.as_bytes());
        stdin.push(b'\n');
    }
    if let Some(extra) = extra_stdin {
        stdin.extend_from_slice(extra);
    }
    exec(handle, &cmd, if stdin.is_empty() { None } else { Some(&stdin) }, TIMEOUT, MAX_CRONTAB).await
}

/// Reads a crontab. Returns (content, available).
pub async fn read(handle: &SshHandle, ctx: &CronContext, sudo_password: Option<&str>) -> AppResult<(String, bool)> {
    let owner = ctx.owner.clone().unwrap_or_else(|| "the SSH user".into());
    let out = run(handle, ctx, "-l", sudo_password, None).await?;
    if out.truncated {
        return Err(AppError::new("too_large", "The crontab exceeds 8 MiB and was not loaded."));
    }
    if out.exit_code == Some(0) {
        return Ok((out.stdout, true));
    }
    let combined = format!("{}{}", out.stderr, out.stdout).to_ascii_lowercase();
    if combined.contains("no crontab for") {
        return Ok((String::new(), true));
    }
    Err(classify_failure(&out, &owner))
}

pub fn view(content: &str, ssh_user: &str, ctx: &CronContext, available: bool) -> CronView {
    let lines = parse_crontab(content);
    CronView {
        ssh_user: ssh_user.into(),
        owner: ctx.owner.clone().unwrap_or_else(|| ssh_user.into()),
        mechanism: mechanism(ctx, ssh_user),
        job_count: lines.iter().filter(|l| l.kind == "job" || l.kind == "disabled_job").count(),
        line_count: lines.len(),
        empty: content.trim().is_empty(),
        content_hash: hash_content(content),
        available,
        lines,
    }
}

/// Local backup under `<data>/cron-backups/<host>_<port>/<owner>/<timestamp>.crontab`.
pub fn backup_dir(data_dir: &Path, host: &str, port: u16, owner: &str) -> PathBuf {
    let safe = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect::<String>();
    data_dir.join("cron-backups").join(format!("{}_{}", safe(host), port)).join(safe(owner))
}

pub fn write_backup(dir: &Path, content: &str) -> AppResult<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|e| AppError::new("backup_failed", format!("Cannot create backup folder: {e}")))?;
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let path = dir.join(format!("{ts}.crontab"));
    crate::storage::atomic_write(&path, content.as_bytes()).map_err(|e| AppError::new("backup_failed", e.message))?;
    Ok(path)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BackupEntry {
    pub id: String,
    pub created_ms: u64,
    pub size: u64,
    pub lines: usize,
}

pub fn list_backups(dir: &Path) -> Vec<BackupEntry> {
    let mut out: Vec<BackupEntry> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let ms: u64 = name.strip_suffix(".crontab")?.parse().ok()?;
            let content = std::fs::read_to_string(e.path()).ok()?;
            Some(BackupEntry { id: name, created_ms: ms, size: content.len() as u64, lines: content.lines().count() })
        })
        .collect();
    out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms));
    out
}

pub fn read_backup(dir: &Path, id: &str) -> AppResult<String> {
    if !id.ends_with(".crontab") || id.contains(['/', '\\']) || id.starts_with('.') {
        return Err(AppError::invalid("Invalid backup id."));
    }
    std::fs::read_to_string(dir.join(id)).map_err(|_| AppError::not_found("Backup not found."))
}

/// Installs `content` as the crontab of `ctx`. Caller must have checked the hash and made a backup.
async fn install(session: &Session, ctx: &CronContext, content: &str, sudo_password: Option<&str>) -> AppResult<()> {
    if ctx.owner.is_none() {
        let out = run(&session.handle, ctx, "-", None, Some(content.as_bytes())).await?;
        if out.exit_code != Some(0) {
            return Err(AppError::new("cron_rejected", format!("crontab rejected the update: {}{}", out.stdout.trim(), out.stderr.trim())));
        }
        return Ok(());
    }
    // Other owner: stage the file privately in the SSH user's home over SFTP, install it with sudo, remove it.
    let sftp = crate::sftp::sftp_for(session).await?;
    let home = crate::sftp::home(&sftp).await?;
    let staging_dir = crate::sftp::remote_join(&home, ".serverpilot");
    if crate::sftp::stat(&sftp, &staging_dir).await?.is_none() {
        sftp.create_dir(staging_dir.clone()).await.map_err(|e| AppError::new("sftp_error", format!("Cannot create staging folder: {e}")))?;
    }
    // Private staging only: the folder must not be readable by other local users.
    crate::sftp::chmod(&sftp, &staging_dir, 0o700).await.map_err(|e| AppError::new("sftp_error", format!("Cannot secure staging folder: {}", e.message)))?;
    let staged = crate::sftp::remote_join(&staging_dir, &format!("crontab-{}.tmp", &crate::storage::new_id("c")[2..14]));
    {
        use russh_sftp::protocol::{FileAttributes, OpenFlags};
        use tokio::io::AsyncWriteExt;
        let attrs = FileAttributes { permissions: Some(0o600), ..FileAttributes::empty() };
        let mut f = sftp
            .open_with_flags_and_attributes(staged.clone(), OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE, attrs)
            .await
            .map_err(|e| AppError::new("sftp_error", format!("Cannot stage crontab: {e}")))?;
        f.write_all(content.as_bytes()).await.map_err(|e| AppError::new("sftp_error", format!("Cannot stage crontab: {e}")))?;
        f.shutdown().await.map_err(|e| AppError::new("sftp_error", format!("Cannot stage crontab: {e}")))?;
    }
    let result = run(&session.handle, ctx, &sh_quote(&staged)?, sudo_password, None).await;
    let _ = sftp.remove_file(staged).await;
    let out = result?;
    if out.exit_code != Some(0) {
        return Err(classify_failure(&out, ctx.owner.as_deref().unwrap_or("")));
    }
    Ok(())
}

pub struct WriteResult {
    pub backup: PathBuf,
    pub content: String,
}

/// Optimistic-concurrency replace: re-reads, checks the hash, backs up locally, installs, re-reads.
pub async fn replace(
    session: &Session,
    ctx: &CronContext,
    expected_hash: &str,
    new_content: impl FnOnce(&str) -> AppResult<String>,
    sudo_password: Option<&str>,
    backup_dir: &Path,
) -> AppResult<WriteResult> {
    let (current, available) = read(&session.handle, ctx, sudo_password).await?;
    if !available {
        return Err(AppError::new("cron_unavailable", "crontab is not available on this server."));
    }
    if hash_content(&current) != expected_hash {
        return Err(AppError::new("conflict", "The crontab was modified outside ServerPilot since it was loaded. Reload and review before changing it."));
    }
    let updated = new_content(&current)?;
    if updated.len() > MAX_CRONTAB {
        return Err(AppError::invalid("The new crontab is too large."));
    }
    let backup = write_backup(backup_dir, &current)?;
    install(session, ctx, &updated, sudo_password).await?;
    let (after, _) = read(&session.handle, ctx, sudo_password).await?;
    Ok(WriteResult { backup, content: after })
}

pub async fn edit(session: &Session, ctx: &CronContext, expected_hash: &str, edit: &CronEdit, sudo_password: Option<&str>, backup_dir: &Path) -> AppResult<WriteResult> {
    replace(session, ctx, expected_hash, |current| apply_cron_edit(current, edit), sudo_password, backup_dir).await
}

// ------------------------------------------------------------------------------------------------
// System cron (read-only): /etc/crontab, /etc/cron.d/*, /etc/cron.{hourly,daily,weekly,monthly}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SystemCronFile {
    pub path: String,
    pub readable: bool,
    pub error: Option<String>,
    pub lines: Vec<CronLine>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SystemCron {
    pub files: Vec<SystemCronFile>,
    /// Scripts in /etc/cron.hourly etc. (run by run-parts / anacron).
    pub periodic: Vec<(String, Vec<String>)>,
}

/// System crontab lines carry a user field between the schedule and the command.
pub fn parse_system_crontab(content: &str) -> Vec<CronLine> {
    parse_crontab(content)
        .into_iter()
        .map(|mut l| {
            if l.kind == "job" || l.kind == "disabled_job" {
                if let Some((user, rest)) = l.command.split_once(char::is_whitespace) {
                    l.user = Some(user.to_string());
                    l.command = rest.trim().to_string();
                }
            }
            l
        })
        .collect()
}

const SYSTEM_SCRIPT: &str = r#"LC_ALL=C
for f in /etc/crontab /etc/cron.d/*; do
  [ -f "$f" ] || continue
  echo "@@file $f"
  if [ -r "$f" ]; then cat -- "$f"; else echo "@@unreadable"; fi
done
for d in hourly daily weekly monthly; do
  [ -d "/etc/cron.$d" ] || continue
  echo "@@dir /etc/cron.$d"
  ls -1 "/etc/cron.$d" 2>/dev/null
done
echo "@@end""#;

pub async fn system(handle: &SshHandle) -> AppResult<SystemCron> {
    let out = exec(handle, SYSTEM_SCRIPT, None, TIMEOUT, MAX_CRONTAB).await?;
    let mut files: Vec<SystemCronFile> = Vec::new();
    let mut periodic: Vec<(String, Vec<String>)> = Vec::new();
    let mut current: Option<(String, Vec<String>, bool)> = None;
    let mut in_dir: Option<(String, Vec<String>)> = None;
    let flush = |cur: &mut Option<(String, Vec<String>, bool)>, files: &mut Vec<SystemCronFile>| {
        if let Some((path, body, readable)) = cur.take() {
            files.push(SystemCronFile {
                lines: if readable { parse_system_crontab(&body.join("\n")) } else { vec![] },
                error: (!readable).then(|| "Permission denied (file is not readable by the SSH user).".to_string()),
                readable,
                path,
            });
        }
    };
    for line in out.stdout.lines() {
        if let Some(p) = line.strip_prefix("@@file ") {
            flush(&mut current, &mut files);
            if let Some(d) = in_dir.take() { periodic.push(d); }
            current = Some((p.to_string(), vec![], true));
        } else if line == "@@unreadable" {
            if let Some(c) = current.as_mut() { c.2 = false; }
        } else if let Some(d) = line.strip_prefix("@@dir ") {
            flush(&mut current, &mut files);
            if let Some(d) = in_dir.take() { periodic.push(d); }
            in_dir = Some((d.to_string(), vec![]));
        } else if line == "@@end" {
            flush(&mut current, &mut files);
            if let Some(d) = in_dir.take() { periodic.push(d); }
        } else if let Some(c) = current.as_mut() {
            c.1.push(line.to_string());
        } else if let Some(d) = in_dir.as_mut() {
            if !line.trim().is_empty() { d.1.push(line.to_string()); }
        }
    }
    Ok(SystemCron { files, periodic })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn out(code: u32, stderr: &str) -> ExecOutput {
        ExecOutput { stdout: String::new(), stderr: stderr.into(), exit_code: Some(code), truncated: false }
    }
    #[test]
    fn usernames_and_commands() {
        assert!(valid_username("root") && valid_username("www-data") && valid_username("_apt") && valid_username("svc$"));
        assert!(!valid_username("Root") && !valid_username("a b") && !valid_username("-u") && !valid_username("x;id") && !valid_username(""));
        let ctx = CronContext { owner: Some("root".into()), sudo: SudoMode::Nopasswd };
        assert_eq!(crontab_command(&ctx, "-l").unwrap(), "LC_ALL=C sudo -n -- crontab -u 'root' -l");
        let ctx = CronContext { owner: Some("root".into()), sudo: SudoMode::Password };
        assert_eq!(crontab_command(&ctx, "-l").unwrap(), "LC_ALL=C sudo -S -p '' -- crontab -u 'root' -l");
        assert_eq!(crontab_command(&CronContext { owner: None, sudo: SudoMode::Password }, "-l").unwrap(), "LC_ALL=C crontab -l");
        assert!(normalise(&CronContext { owner: Some("bad user".into()), sudo: SudoMode::Nopasswd }, "deploy").is_err());
        assert_eq!(normalise(&CronContext { owner: Some("deploy".into()), sudo: SudoMode::Nopasswd }, "deploy").unwrap().owner, None);
    }
    #[test]
    fn failures_are_classified_not_treated_as_empty() {
        assert_eq!(classify_failure(&out(1, "sudo: a password is required\n"), "root").code, "sudo_password_required");
        assert_eq!(classify_failure(&out(1, "Sorry, try again.\nsudo: 3 incorrect password attempts\n"), "root").code, "sudo_auth_failed");
        assert_eq!(classify_failure(&out(1, "spnosudo is not in the sudoers file.  This incident will be reported.\n"), "root").code, "sudo_denied");
        assert_eq!(classify_failure(&out(1, "Sorry, user deploy is not allowed to execute '/usr/bin/crontab -u root -l' as root on web.\n"), "root").code, "sudo_denied");
        assert_eq!(classify_failure(&out(127, "sh: sudo: not found\n"), "root").code, "sudo_missing");
        assert_eq!(classify_failure(&out(1, "must be privileged to use -u\n"), "root").code, "permission_denied");
        assert_eq!(classify_failure(&out(1, "something odd\n"), "root").code, "cron_error");
    }
    #[test]
    fn system_crontab_lines_carry_user() {
        let lines = parse_system_crontab("SHELL=/bin/bash\n# comment\n01 * * * * root run-parts /etc/cron.hourly\n");
        assert_eq!(lines[2].user.as_deref(), Some("root"));
        assert_eq!(lines[2].command, "run-parts /etc/cron.hourly");
        assert_eq!(lines[0].kind, "env");
    }
    #[test]
    fn local_backups_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let b = backup_dir(dir.path(), "10.0.0.1", 22, "root");
        let p = write_backup(&b, "a\nb\n").unwrap();
        let list = list_backups(&b);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].lines, 2);
        assert_eq!(read_backup(&b, p.file_name().unwrap().to_str().unwrap()).unwrap(), "a\nb\n");
        assert!(read_backup(&b, "../x.crontab").is_err());
    }
}
