//! Folder transfer support: walks a local or remote tree into a flat plan (directories + files with
//! relative paths) and creates destination directories. Each file is then transferred through the
//! regular verified, cancellable single-file transfer path.
use crate::error::{AppError, AppResult};
use crate::sftp::{self, remote_join, validate_name, validate_remote_path};
use russh_sftp::client::SftpSession;
use serde::Serialize;
use std::path::{Path, PathBuf};

const MAX_ENTRIES: usize = 20_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TreeFile {
    /// Full source path of the file.
    pub path: String,
    /// Directory relative to the destination root, `/`-separated ("" for the root folder itself).
    pub rel_dir: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TreePlan {
    /// Relative directories to create, parents before children (always includes the root folder).
    pub dirs: Vec<String>,
    pub files: Vec<TreeFile>,
    pub total_bytes: u64,
    /// Symlinks and special files are skipped, never followed.
    pub skipped: Vec<String>,
}

fn too_many() -> AppError {
    AppError::new("too_many_entries", format!("The folder has more than {MAX_ENTRIES} entries; transfer it in parts."))
}

pub fn local_tree(root: &str) -> AppResult<TreePlan> {
    let root_path = PathBuf::from(root);
    let meta = std::fs::symlink_metadata(&root_path).map_err(|e| AppError::new("local_error", format!("Cannot read folder: {e}")))?;
    if !meta.is_dir() {
        return Err(AppError::invalid("Not a folder."));
    }
    let base = root_path.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| AppError::invalid("Invalid folder."))?;
    validate_name(&base)?;
    let mut plan = TreePlan { dirs: vec![base.clone()], ..Default::default() };
    let mut stack: Vec<(PathBuf, String)> = vec![(root_path, base)];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir).map_err(|e| AppError::new("local_error", format!("Cannot list {}: {e}", dir.display())))?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else { continue };
            if validate_name(&name).is_err() {
                plan.skipped.push(entry.path().to_string_lossy().into_owned());
                continue;
            }
            let child_rel = format!("{rel}/{name}");
            if meta.is_dir() {
                plan.dirs.push(child_rel.clone());
                stack.push((entry.path(), child_rel));
            } else if meta.is_file() {
                plan.total_bytes += meta.len();
                plan.files.push(TreeFile { path: entry.path().to_string_lossy().into_owned(), rel_dir: rel.clone(), name, size: meta.len() });
            } else {
                plan.skipped.push(entry.path().to_string_lossy().into_owned());
            }
            if plan.files.len() + plan.dirs.len() > MAX_ENTRIES {
                return Err(too_many());
            }
        }
    }
    plan.dirs.sort_by_key(|d| d.matches('/').count());
    Ok(plan)
}

pub async fn remote_tree(sftp: &SftpSession, root: &str) -> AppResult<TreePlan> {
    validate_remote_path(root)?;
    let attrs = sftp.symlink_metadata(root).await.map_err(|e| AppError::new("sftp_error", format!("Cannot read folder: {e}")))?;
    if !attrs.is_dir() {
        return Err(AppError::invalid("Not a folder."));
    }
    let base = root.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string();
    validate_name(&base)?;
    if base.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*') || c.is_control()) {
        return Err(AppError::invalid("The folder name is not valid on Windows."));
    }
    let mut plan = TreePlan { dirs: vec![base.clone()], ..Default::default() };
    let mut stack = vec![(root.trim_end_matches('/').to_string(), base)];
    while let Some((dir, rel)) = stack.pop() {
        let entries = sftp.read_dir(dir.clone()).await.map_err(|e| AppError::new("sftp_error", format!("Cannot list {dir}: {e}")))?;
        for entry in entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let path = remote_join(&dir, &name);
            let windows_ok = !name.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*') || c.is_control());
            let attrs = entry.metadata();
            let child_rel = format!("{rel}/{name}");
            if !windows_ok {
                plan.skipped.push(path);
            } else if attrs.is_dir() {
                plan.dirs.push(child_rel.clone());
                stack.push((path, child_rel));
            } else if attrs.is_regular() {
                let size = attrs.size.unwrap_or(0);
                plan.total_bytes += size;
                plan.files.push(TreeFile { path, rel_dir: rel.clone(), name, size });
            } else {
                plan.skipped.push(path);
            }
            if plan.files.len() + plan.dirs.len() > MAX_ENTRIES {
                return Err(too_many());
            }
        }
    }
    plan.dirs.sort_by_key(|d| d.matches('/').count());
    Ok(plan)
}

fn check_rel(rel: &str) -> AppResult<()> {
    if rel.is_empty() || rel.split('/').any(|seg| validate_name(seg).is_err()) {
        return Err(AppError::invalid("Invalid relative folder."));
    }
    Ok(())
}

/// Creates `rel_dirs` under a remote base; existing directories are accepted, existing files are errors.
pub async fn ensure_remote_dirs(sftp: &SftpSession, base: &str, rel_dirs: &[String]) -> AppResult<()> {
    validate_remote_path(base)?;
    for rel in rel_dirs {
        check_rel(rel)?;
        let path = remote_join(base, rel);
        match sftp::stat(sftp, &path).await? {
            Some(e) if e.kind == "dir" => {}
            Some(_) => return Err(AppError::new("exists", format!("{path} exists and is not a folder."))),
            None => sftp.create_dir(path.clone()).await.map_err(|e| AppError::new("sftp_error", format!("Cannot create {path}: {e}")))?,
        }
    }
    Ok(())
}

pub fn ensure_local_dirs(base: &str, rel_dirs: &[String]) -> AppResult<()> {
    let base = Path::new(base);
    if !base.is_dir() {
        return Err(AppError::invalid("Local destination folder does not exist."));
    }
    for rel in rel_dirs {
        check_rel(rel)?;
        let path = rel.split('/').fold(base.to_path_buf(), |p, seg| p.join(seg));
        if path.exists() && !path.is_dir() {
            return Err(AppError::new("exists", format!("{} exists and is not a folder.", path.display())));
        }
        std::fs::create_dir_all(&path).map_err(|e| AppError::new("local_error", format!("Cannot create {}: {e}", path.display())))?;
    }
    Ok(())
}

pub fn local_join_rel(base: &str, rel: &str) -> String {
    rel.split('/').fold(PathBuf::from(base), |p, seg| p.join(seg)).to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_tree_plans_dirs_before_files_and_rejects_bad_rel() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("site");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("index.html"), b"1").unwrap();
        std::fs::write(root.join("a/b/deep.txt"), b"22").unwrap();
        let plan = local_tree(root.to_str().unwrap()).unwrap();
        assert_eq!(plan.dirs, vec!["site", "site/a", "site/a/b"]);
        assert_eq!(plan.total_bytes, 3);
        assert!(plan.files.iter().any(|f| f.rel_dir == "site/a/b" && f.name == "deep.txt"));
        assert!(check_rel("../x").is_err());
        assert!(check_rel("a//b").is_err());
        let out = tempfile::tempdir().unwrap();
        ensure_local_dirs(out.path().to_str().unwrap(), &plan.dirs).unwrap();
        assert!(out.path().join("site/a/b").is_dir());
        assert!(ensure_local_dirs(out.path().to_str().unwrap(), &["..".into()]).is_err());
    }
}
