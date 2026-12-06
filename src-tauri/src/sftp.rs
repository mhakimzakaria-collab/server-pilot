//! Backend-owned SFTP: native SFTP protocol operations only (no shell path concatenation), streaming
//! transfers through temporary files with atomic rename, cancellation, overwrite protection and SHA-256
//! integrity verification.
use crate::error::{AppError, AppResult, lock_err};
use crate::ssh::{Session, SshHandle, exec, sh_quote};
use crate::storage::new_id;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHUNK: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub modified: Option<u64>,
    pub permissions: Option<u32>,
}

fn sftp_err(context: &str, e: impl std::fmt::Display) -> AppError {
    let text = e.to_string();
    let lower = text.to_ascii_lowercase();
    let code = if lower.contains("permission") {
        "permission_denied"
    } else if lower.contains("no such file") || lower.contains("not found") {
        "not_found"
    } else {
        "sftp_error"
    };
    AppError::new(code, format!("{context}: {text}"))
}

/// Returns the session's SFTP subsystem, opening it on first use.
pub async fn sftp_for(session: &Session) -> AppResult<Arc<SftpSession>> {
    let mut slot = session.sftp.lock().await;
    if let Some(existing) = slot.as_ref() {
        return Ok(existing.clone());
    }
    let channel = session
        .handle
        .channel_open_session()
        .await
        .map_err(|_| AppError::new("channel_failed", "Unable to open SFTP channel."))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|_| AppError::new("sftp_unavailable", "The server does not provide the SFTP subsystem."))?;
    let config = russh_sftp::client::Config { request_timeout_secs: 30, ..Default::default() };
    let sftp = SftpSession::new_with_config(channel.into_stream(), config)
        .await
        .map_err(|e| sftp_err("SFTP initialisation failed", e))?;
    let sftp = Arc::new(sftp);
    *slot = Some(sftp.clone());
    Ok(sftp)
}

pub fn validate_remote_path(path: &str) -> AppResult<()> {
    if path.is_empty() || path.contains('\0') || path.len() > 4096 {
        return Err(AppError::invalid("Invalid remote path."));
    }
    Ok(())
}

pub fn validate_name(name: &str) -> AppResult<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') || name.len() > 255 {
        return Err(AppError::invalid("Invalid file name."));
    }
    Ok(())
}

pub fn remote_join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

pub fn remote_parent(path: &str) -> String {
    match path.trim_end_matches('/').rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => path[..i].to_string(),
    }
}

fn kind_of(attrs: &FileAttributes) -> &'static str {
    if attrs.is_dir() {
        "dir"
    } else if attrs.is_symlink() {
        "symlink"
    } else if attrs.is_regular() {
        "file"
    } else {
        "other"
    }
}

pub async fn home(sftp: &SftpSession) -> AppResult<String> {
    sftp.canonicalize(".").await.map_err(|e| sftp_err("Cannot resolve home directory", e))
}

pub async fn list(sftp: &SftpSession, path: &str) -> AppResult<Vec<FileEntry>> {
    validate_remote_path(path)?;
    let dir = sftp.read_dir(path).await.map_err(|e| sftp_err("Cannot list directory", e))?;
    let mut entries: Vec<FileEntry> = Vec::new();
    for entry in dir {
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let attrs = entry.metadata();
        let mut kind = kind_of(&attrs).to_string();
        if kind == "symlink" {
            // Resolve link targets so directories behave like directories.
            if let Ok(target) = sftp.metadata(remote_join(path, &name)).await {
                if target.is_dir() {
                    kind = "dir".into();
                }
            }
        }
        entries.push(FileEntry {
            path: remote_join(path, &name),
            name,
            kind,
            size: attrs.size.unwrap_or(0),
            modified: attrs.mtime.map(u64::from),
            permissions: attrs.permissions.map(|p| p & 0o7777),
        });
    }
    entries.sort_by(|a, b| (b.kind == "dir").cmp(&(a.kind == "dir")).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(entries)
}

pub async fn stat(sftp: &SftpSession, path: &str) -> AppResult<Option<FileEntry>> {
    validate_remote_path(path)?;
    match sftp.metadata(path).await {
        Ok(attrs) => Ok(Some(FileEntry {
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            path: path.into(),
            kind: kind_of(&attrs).into(),
            size: attrs.size.unwrap_or(0),
            modified: attrs.mtime.map(u64::from),
            permissions: attrs.permissions.map(|p| p & 0o7777),
        })),
        Err(_) => Ok(None),
    }
}

pub async fn mkdir(sftp: &SftpSession, parent: &str, name: &str) -> AppResult<String> {
    validate_remote_path(parent)?;
    validate_name(name)?;
    let path = remote_join(parent, name);
    if stat(sftp, &path).await?.is_some() {
        return Err(AppError::new("exists", "A file or folder with that name already exists."));
    }
    sftp.create_dir(path.clone()).await.map_err(|e| sftp_err("Cannot create folder", e))?;
    Ok(path)
}

pub async fn rename(sftp: &SftpSession, from: &str, new_name: &str) -> AppResult<String> {
    validate_remote_path(from)?;
    validate_name(new_name)?;
    let to = remote_join(&remote_parent(from), new_name);
    if stat(sftp, &to).await?.is_some() {
        return Err(AppError::new("exists", "The destination already exists; rename refused to overwrite it."));
    }
    sftp.rename(from, to.clone()).await.map_err(|e| sftp_err("Rename failed", e))?;
    Ok(to)
}

/// Deletes a file, or a directory tree when `recursive` is set, using SFTP operations only.
pub async fn remove(sftp: &SftpSession, path: &str, recursive: bool) -> AppResult<u64> {
    validate_remote_path(path)?;
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return Err(AppError::new("refused", "Deleting the filesystem root is refused."));
    }
    let attrs = sftp.symlink_metadata(path).await.map_err(|e| sftp_err("Cannot inspect target", e))?;
    if !attrs.is_dir() {
        sftp.remove_file(path).await.map_err(|e| sftp_err("Delete failed", e))?;
        return Ok(1);
    }
    if !recursive {
        sftp.remove_dir(path).await.map_err(|e| sftp_err("Folder is not empty or cannot be removed", e))?;
        return Ok(1);
    }
    // Iterative post-order walk (symlinks are removed, never followed).
    let mut removed = 0u64;
    let mut stack = vec![(path.to_string(), false)];
    while let Some((dir, visited)) = stack.pop() {
        if visited {
            sftp.remove_dir(dir.clone()).await.map_err(|e| sftp_err("Cannot remove folder", e))?;
            removed += 1;
            continue;
        }
        stack.push((dir.clone(), true));
        for entry in sftp.read_dir(dir.clone()).await.map_err(|e| sftp_err("Cannot list folder", e))? {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let child = remote_join(&dir, &name);
            if entry.metadata().is_dir() {
                stack.push((child, false));
            } else {
                sftp.remove_file(child).await.map_err(|e| sftp_err("Cannot delete file", e))?;
                removed += 1;
            }
            if removed > 200_000 {
                return Err(AppError::new("refused", "Recursive delete stopped: too many entries."));
            }
        }
    }
    Ok(removed)
}

pub async fn chmod(sftp: &SftpSession, path: &str, mode: u32) -> AppResult<()> {
    validate_remote_path(path)?;
    if mode > 0o7777 {
        return Err(AppError::invalid("Mode must be an octal value up to 7777."));
    }
    let attrs = FileAttributes { permissions: Some(mode), ..FileAttributes::empty() };
    sftp.set_metadata(path, attrs).await.map_err(|e| sftp_err("Changing permissions failed", e))
}

// ------------------------------------------------------------------------------------------------
// Local filesystem browsing (read-only listing; downloads write only to user-chosen folders).

pub fn local_list(path: &str) -> AppResult<Vec<FileEntry>> {
    if path.is_empty() {
        return local_roots();
    }
    let dir = std::fs::read_dir(path).map_err(|e| AppError::new("local_error", format!("Cannot list folder: {e}")))?;
    let mut entries = Vec::new();
    for entry in dir.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push(FileEntry {
            path: entry.path().to_string_lossy().into_owned(),
            name,
            kind: if meta.is_dir() { "dir" } else if meta.is_file() { "file" } else { "other" }.into(),
            size: if meta.is_file() { meta.len() } else { 0 },
            modified: meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs()),
            permissions: None,
        });
    }
    entries.sort_by(|a, b| (b.kind == "dir").cmp(&(a.kind == "dir")).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok(entries)
}

fn local_roots() -> AppResult<Vec<FileEntry>> {
    let mut roots = Vec::new();
    for letter in b'A'..=b'Z' {
        let root = format!("{}:\\", letter as char);
        if Path::new(&root).exists() {
            roots.push(FileEntry { name: root.clone(), path: root, kind: "dir".into(), size: 0, modified: None, permissions: None });
        }
    }
    Ok(roots)
}

pub fn local_home() -> String {
    dirs::home_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "C:\\".into())
}

// ------------------------------------------------------------------------------------------------
// Transfers

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TransferProgress {
    pub transfer_id: String,
    pub direction: String,
    pub name: String,
    pub source: String,
    pub destination: String,
    pub transferred: u64,
    pub total: u64,
    pub state: String,
    pub message: String,
    pub sha256: Option<String>,
    pub verification: String,
}

pub struct TransferControl {
    cancelled: AtomicBool,
}
impl TransferControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { cancelled: AtomicBool::new(false) })
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
pub struct TransferManager {
    active: Mutex<BTreeMap<String, Arc<TransferControl>>>,
}
impl TransferManager {
    pub fn register(&self) -> AppResult<(String, Arc<TransferControl>)> {
        let id = new_id("xfer");
        let control = TransferControl::new();
        self.active.lock().map_err(lock_err)?.insert(id.clone(), control.clone());
        Ok((id, control))
    }
    pub fn finish(&self, id: &str) {
        if let Ok(mut m) = self.active.lock() {
            m.remove(id);
        }
    }
    pub fn cancel(&self, id: &str) -> AppResult<()> {
        self.active
            .lock()
            .map_err(lock_err)?
            .get(id)
            .ok_or_else(|| AppError::not_found("Transfer is not active."))?
            .cancel();
        Ok(())
    }
    pub fn active_count(&self) -> usize {
        self.active.lock().map(|m| m.len()).unwrap_or(0)
    }
}

struct Throttle(Instant);
impl Throttle {
    fn ready(&mut self) -> bool {
        if self.0.elapsed() >= Duration::from_millis(200) {
            self.0 = Instant::now();
            true
        } else {
            false
        }
    }
}

/// Remote SHA-256 via `sha256sum` (coreutils, present on CentOS 7) with a quoted path; `None` if unavailable.
async fn remote_sha256(handle: &SshHandle, path: &str) -> Option<String> {
    let cmd = format!("LC_ALL=C sha256sum -- {} 2>/dev/null", sh_quote(path).ok()?);
    let out = exec(handle, &cmd, None, Duration::from_secs(600), 4096).await.ok()?;
    if out.exit_code != Some(0) {
        return None;
    }
    let digest = out.stdout.split_whitespace().next()?.to_ascii_lowercase();
    (digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit())).then_some(digest)
}

/// Fallback: hash the remote file by streaming it back over SFTP.
async fn remote_sha256_readback(sftp: &SftpSession, path: &str) -> AppResult<String> {
    let mut file = sftp.open(path).await.map_err(|e| sftp_err("Cannot reopen for verification", e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = file.read(&mut buf).await.map_err(|e| sftp_err("Verification read failed", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let _ = file.close().await;
    Ok(hex::encode(hasher.finalize()))
}

pub struct UploadRequest<'a> {
    pub transfer_id: &'a str,
    pub local_path: &'a str,
    pub remote_dir: &'a str,
    pub overwrite: bool,
    pub verify: bool,
}

pub async fn upload(
    handle: &SshHandle,
    sftp: &SftpSession,
    req: UploadRequest<'_>,
    control: &TransferControl,
    progress: &(dyn Fn(TransferProgress) + Send + Sync),
) -> AppResult<TransferProgress> {
    validate_remote_path(req.remote_dir)?;
    let local = PathBuf::from(req.local_path);
    let meta = tokio::fs::metadata(&local).await.map_err(|e| AppError::new("local_error", format!("Cannot read local file: {e}")))?;
    if !meta.is_file() {
        return Err(AppError::invalid("Only regular files can be uploaded."));
    }
    let name = local.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| AppError::invalid("Invalid local file name."))?;
    validate_name(&name)?;
    let target = remote_join(req.remote_dir, &name);
    let existing = stat(sftp, &target).await?;
    if let Some(e) = &existing {
        if e.kind == "dir" {
            return Err(AppError::new("exists", "A folder with that name exists at the destination."));
        }
        if !req.overwrite {
            return Err(AppError::new("exists", format!("{name} already exists on the server.")).with_details(serde_json::json!({"path": target})));
        }
    }
    let total = meta.len();
    let mut state = TransferProgress {
        transfer_id: req.transfer_id.into(),
        direction: "upload".into(),
        name: name.clone(),
        source: req.local_path.into(),
        destination: target.clone(),
        transferred: 0,
        total,
        state: "running".into(),
        message: String::new(),
        sha256: None,
        verification: "pending".into(),
    };
    progress(state.clone());

    let temp = remote_join(req.remote_dir, &format!(".{name}.serverpilot-part-{}", &new_id("t")[2..10]));
    let mut remote = sftp
        .open_with_flags(temp.clone(), OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE | OpenFlags::EXCLUDE)
        .await
        .map_err(|e| sftp_err("Cannot create remote file", e))?;
    let mut input = tokio::fs::File::open(&local).await.map_err(|e| AppError::new("local_error", format!("Cannot open local file: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut throttle = Throttle(Instant::now());
    let result: AppResult<()> = async {
        loop {
            if control.is_cancelled() {
                return Err(AppError::new("cancelled", "Transfer cancelled."));
            }
            let n = input.read(&mut buf).await.map_err(|e| AppError::new("local_error", format!("Local read failed: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            remote.write_all(&buf[..n]).await.map_err(|e| sftp_err("Remote write failed", e))?;
            state.transferred += n as u64;
            if throttle.ready() {
                progress(state.clone());
            }
        }
        remote.flush().await.map_err(|e| sftp_err("Remote flush failed", e))?;
        remote.shutdown().await.map_err(|e| sftp_err("Remote close failed", e))?;
        Ok(())
    }
    .await;
    drop(remote);
    if let Err(e) = result {
        let _ = sftp.remove_file(temp.clone()).await;
        return Err(e);
    }
    if state.transferred != total {
        let _ = sftp.remove_file(temp.clone()).await;
        return Err(AppError::new("size_mismatch", "Local file changed during upload; the partial upload was removed."));
    }

    // Atomic-ish replace: move the old file aside, move the new one in, then drop the backup.
    if let Some(old) = existing {
        if let Some(mode) = old.permissions {
            let _ = chmod(sftp, &temp, mode).await;
        }
        let backup = format!("{temp}.old");
        sftp.rename(target.clone(), backup.clone()).await.map_err(|e| sftp_err("Cannot replace existing file", e))?;
        if let Err(e) = sftp.rename(temp.clone(), target.clone()).await {
            let _ = sftp.rename(backup, target.clone()).await;
            let _ = sftp.remove_file(temp).await;
            return Err(sftp_err("Cannot move upload into place (original restored)", e));
        }
        let _ = sftp.remove_file(backup).await;
    } else if let Err(e) = sftp.rename(temp.clone(), target.clone()).await {
        let _ = sftp.remove_file(temp).await;
        return Err(sftp_err("Cannot move upload into place", e));
    }

    let local_digest = hex::encode(hasher.finalize());
    state.sha256 = Some(local_digest.clone());
    if req.verify {
        state.state = "verifying".into();
        progress(state.clone());
        let remote_digest = match remote_sha256(handle, &target).await {
            Some(d) => d,
            None => remote_sha256_readback(sftp, &target).await?,
        };
        if remote_digest != local_digest {
            state.state = "failed".into();
            state.verification = "mismatch".into();
            state.message = "SHA-256 mismatch after upload.".into();
            progress(state.clone());
            return Err(AppError::new("integrity_failed", "SHA-256 of the uploaded file does not match the local file."));
        }
        state.verification = "sha256".into();
    } else {
        let size = stat(sftp, &target).await?.map(|e| e.size).unwrap_or(0);
        state.verification = if size == total { "size".into() } else { "mismatch".into() };
    }
    state.state = "completed".into();
    progress(state.clone());
    Ok(state)
}

pub struct DownloadRequest<'a> {
    pub transfer_id: &'a str,
    pub remote_path: &'a str,
    pub local_dir: &'a str,
    pub overwrite: bool,
    pub verify: bool,
}

pub async fn download(
    handle: &SshHandle,
    sftp: &SftpSession,
    req: DownloadRequest<'_>,
    control: &TransferControl,
    progress: &(dyn Fn(TransferProgress) + Send + Sync),
) -> AppResult<TransferProgress> {
    validate_remote_path(req.remote_path)?;
    let entry = stat(sftp, req.remote_path).await?.ok_or_else(|| AppError::not_found("Remote file not found."))?;
    if entry.kind != "file" {
        return Err(AppError::invalid("Only regular files can be downloaded."));
    }
    validate_name(&entry.name)?;
    if entry.name.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*') || c.is_control()) {
        return Err(AppError::invalid("The remote file name is not valid on Windows."));
    }
    let dir = PathBuf::from(req.local_dir);
    if !dir.is_dir() {
        return Err(AppError::invalid("Local destination folder does not exist."));
    }
    let target = dir.join(&entry.name);
    if target.exists() && !req.overwrite {
        return Err(AppError::new("exists", format!("{} already exists locally.", entry.name))
            .with_details(serde_json::json!({"path": target.to_string_lossy()})));
    }
    let mut state = TransferProgress {
        transfer_id: req.transfer_id.into(),
        direction: "download".into(),
        name: entry.name.clone(),
        source: req.remote_path.into(),
        destination: target.to_string_lossy().into_owned(),
        transferred: 0,
        total: entry.size,
        state: "running".into(),
        message: String::new(),
        sha256: None,
        verification: "pending".into(),
    };
    progress(state.clone());
    let temp = dir.join(format!(".{}.serverpilot-part-{}", entry.name, &new_id("t")[2..10]));
    let mut remote = sftp.open(req.remote_path).await.map_err(|e| sftp_err("Cannot open remote file", e))?;
    let mut output = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .await
        .map_err(|e| AppError::new("local_error", format!("Cannot create local file: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut throttle = Throttle(Instant::now());
    let result: AppResult<()> = async {
        loop {
            if control.is_cancelled() {
                return Err(AppError::new("cancelled", "Transfer cancelled."));
            }
            let n = remote.read(&mut buf).await.map_err(|e| sftp_err("Remote read failed", e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            output.write_all(&buf[..n]).await.map_err(|e| AppError::new("local_error", format!("Local write failed: {e}")))?;
            state.transferred += n as u64;
            if throttle.ready() {
                progress(state.clone());
            }
        }
        output.flush().await.map_err(|e| AppError::new("local_error", e.to_string()))?;
        output.sync_all().await.map_err(|e| AppError::new("local_error", e.to_string()))?;
        Ok(())
    }
    .await;
    drop(output);
    let _ = remote.close().await;
    if let Err(e) = result {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(e);
    }
    let digest = hex::encode(hasher.finalize());
    state.sha256 = Some(digest.clone());
    if req.verify {
        state.state = "verifying".into();
        progress(state.clone());
        let remote_digest = match remote_sha256(handle, req.remote_path).await {
            Some(d) => d,
            None => remote_sha256_readback(sftp, req.remote_path).await?,
        };
        if remote_digest != digest {
            let _ = tokio::fs::remove_file(&temp).await;
            return Err(AppError::new("integrity_failed", "SHA-256 of the downloaded data does not match the remote file; nothing was saved."));
        }
        state.verification = "sha256".into();
    } else {
        state.verification = if state.transferred == entry.size { "size".into() } else { "mismatch".into() };
    }
    tokio::fs::rename(&temp, &target).await.map_err(|e| AppError::new("local_error", format!("Cannot move download into place: {e}")))?;
    state.state = "completed".into();
    progress(state.clone());
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_path_helpers() {
        assert_eq!(remote_join("/a", "b"), "/a/b");
        assert_eq!(remote_join("/", "b"), "/b");
        assert_eq!(remote_parent("/a/b"), "/a");
        assert_eq!(remote_parent("/a"), "/");
        assert!(validate_name("..").is_err());
        assert!(validate_name("a/b").is_err());
        assert!(validate_name("ok.txt").is_ok());
    }
}
