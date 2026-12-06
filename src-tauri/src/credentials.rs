//! Windows Credential Manager boundary. Secrets are written from the renderer once and only ever read
//! back inside the backend; no command returns a secret value.
use crate::error::{AppError, AppResult};
use crate::storage::is_safe_id;

/// STABLE IDENTITY (brand/brand.json identity.credentialService): the Credential Manager namespace must not
/// change with a display rename, or existing passwords/keys become unreachable. Checked by validate-release.
pub const SERVICE: &str = "ServerPilot Studio";
pub const KINDS: [&str; 5] = ["password", "key-passphrase", "db-password", "ai-api-key", "sudo-password"];

pub fn entry(owner_id: &str, kind: &str) -> AppResult<keyring::Entry> {
    if !is_safe_id(owner_id) || !KINDS.contains(&kind) {
        return Err(AppError::invalid("Invalid credential reference."));
    }
    keyring::Entry::new(SERVICE, &format!("{owner_id}:{kind}"))
        .map_err(|_| AppError::new("vault_unavailable", "Windows Credential Manager is unavailable."))
}

pub fn store(owner_id: &str, kind: &str, secret: &str) -> AppResult<()> {
    if secret.is_empty() {
        return Err(AppError::invalid("Secret cannot be empty."));
    }
    if secret.len() > 16 * 1024 {
        return Err(AppError::invalid("Secret is too large."));
    }
    entry(owner_id, kind)?
        .set_password(secret)
        .map_err(|_| AppError::new("vault_unavailable", "Unable to store credential securely."))
}

pub fn get(owner_id: &str, kind: &str) -> AppResult<Option<String>> {
    match entry(owner_id, kind)?.get_password() {
        Ok(v) => Ok(Some(v)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(AppError::new("vault_unavailable", "Unable to read credential from Windows Credential Manager.")),
    }
}

pub fn exists(owner_id: &str, kind: &str) -> AppResult<bool> {
    Ok(get(owner_id, kind)?.is_some())
}

pub fn delete(owner_id: &str, kind: &str) -> AppResult<()> {
    match entry(owner_id, kind)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => Err(AppError::new("vault_unavailable", "Unable to delete credential.")),
    }
}

pub fn delete_all(owner_id: &str) {
    for kind in KINDS {
        let _ = delete(owner_id, kind);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_credential_lifecycle() {
        let owner = format!("test_{}", std::process::id());
        delete(&owner, "password").unwrap();
        assert!(!exists(&owner, "password").unwrap());
        store(&owner, "password", "ephemeral-test-secret").unwrap();
        assert_eq!(get(&owner, "password").unwrap().as_deref(), Some("ephemeral-test-secret"));
        store(&owner, "password", "updated-test-secret").unwrap();
        assert_eq!(get(&owner, "password").unwrap().as_deref(), Some("updated-test-secret"));
        delete(&owner, "password").unwrap();
        assert!(get(&owner, "password").unwrap().is_none());
    }
    #[test]
    fn rejects_bad_references() {
        assert!(entry("../x", "password").is_err());
        assert!(entry("ok", "arbitrary").is_err());
        assert!(store("ok", "password", "").is_err());
    }
}
