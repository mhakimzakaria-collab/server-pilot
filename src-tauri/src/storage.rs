//! Local, secret-free persistence: server profiles, database profiles, settings and audit log.
//! Secrets live only in Windows Credential Manager (see `credentials.rs`).
use crate::error::{AppError, AppResult};
use crate::redact::redact;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Generates an opaque random identifier (hex) with a readable prefix.
pub fn new_id(prefix: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    format!("{prefix}-{}", hex::encode(bytes))
}

pub fn is_safe_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Writes through a temporary sibling and renames, so a crash never leaves a truncated file.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let tmp = path.with_extension("tmp-write");
    {
        let mut file = fs::File::create(&tmp).map_err(|e| AppError::internal(format!("Cannot write {}: {e}", path.display())))?;
        file.write_all(bytes).map_err(|e| AppError::internal(format!("Cannot write {}: {e}", path.display())))?;
        file.sync_all().ok();
    }
    fs::rename(&tmp, path).map_err(|e| AppError::internal(format!("Cannot replace {}: {e}", path.display())))
}

pub fn read_json<T: DeserializeOwned + Default>(path: &Path) -> AppResult<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let text = fs::read_to_string(path).map_err(|e| AppError::internal(format!("Cannot read {}: {e}", path.display())))?;
    serde_json::from_str(&text).map_err(|e| AppError::new("corrupt_store", format!("{} is corrupt: {e}", path.display())))
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> AppResult<()> {
    let text = serde_json::to_vec_pretty(value).map_err(|e| AppError::internal(e.to_string()))?;
    atomic_write(path, &text)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// "password" or "private_key".
    pub auth_method: String,
    /// Path to an OpenSSH private key file (only for `private_key`). Never the key itself.
    #[serde(default)]
    pub private_key_path: Option<String>,
    /// "production", "staging", "development" or "test" — drives UI warnings and confirmations.
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default)]
    pub notes: String,
}
fn default_env() -> String {
    "production".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseProfile {
    pub id: String,
    pub name: String,
    /// Server profile used for the SSH tunnel. `None` means direct connection (loopback only).
    #[serde(default)]
    pub server_profile_id: Option<String>,
    /// Database host as seen from the SSH server (tunnel) or from this PC (direct).
    pub db_host: String,
    pub db_port: u16,
    pub db_user: String,
    #[serde(default)]
    pub default_database: Option<String>,
    #[serde(default = "default_true")]
    pub read_only: bool,
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    /// Legacy single-provider fields (migrated into `ai_providers`).
    #[serde(default)]
    pub ai_provider: String,
    #[serde(default)]
    pub ai_model: String,
    #[serde(default)]
    pub ai_enabled: bool,
    #[serde(default = "default_true")]
    pub verify_transfers: bool,
    #[serde(default = "default_true")]
    pub save_query_history: bool,
    /// Configured AI providers (no secrets; keys are in Windows Credential Manager).
    #[serde(default)]
    pub ai_providers: Vec<crate::ai::ProviderConfig>,
    #[serde(default)]
    pub ai_active_provider: Option<String>,
    /// Appearance: "light", "dark" or "system".
    #[serde(default = "default_theme")]
    pub theme: String,
}
fn default_theme() -> String {
    "system".into()
}
impl Default for AppSettings {
    fn default() -> Self {
        Self {
            ai_provider: "anthropic".into(),
            ai_model: "claude-opus-5-5".into(),
            ai_enabled: false,
            verify_transfers: true,
            save_query_history: true,
            ai_providers: vec![],
            ai_active_provider: None,
            theme: default_theme(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub timestamp: u64,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AuditFilter {
    /// Inclusive bounds in Unix seconds (UTC).
    #[serde(default)]
    pub from: Option<u64>,
    #[serde(default)]
    pub to: Option<u64>,
    /// Exact action or a prefix ending in '.' (e.g. "sftp.").
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    /// "ok", "failed" (anything not ok) or an exact outcome code.
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub keyword: Option<String>,
}

impl AuditFilter {
    pub fn matches(&self, r: &AuditRecord) -> bool {
        if self.from.is_some_and(|f| r.timestamp < f) || self.to.is_some_and(|t| r.timestamp > t) {
            return false;
        }
        if let Some(a) = self.action.as_deref().filter(|a| !a.is_empty()) {
            if !(r.action == a || (a.ends_with('.') && r.action.starts_with(a))) {
                return false;
            }
        }
        if let Some(t) = self.target.as_deref().filter(|t| !t.is_empty()) {
            if !r.target.to_lowercase().contains(&t.to_lowercase()) {
                return false;
            }
        }
        match self.outcome.as_deref().filter(|o| !o.is_empty()) {
            Some("ok") if r.outcome != "ok" => return false,
            Some("failed") if r.outcome == "ok" || r.outcome == "sent" => return false,
            Some(o) if o != "ok" && o != "failed" && r.outcome != o => return false,
            _ => {}
        }
        if let Some(k) = self.keyword.as_deref().filter(|k| !k.is_empty()) {
            let k = k.to_lowercase();
            if ![&r.action, &r.target, &r.outcome, &r.detail].iter().any(|f| f.to_lowercase().contains(&k)) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConversationMessage {
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub provider_name: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub ts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Conversation {
    #[serde(default)]
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub updated: u64,
    pub messages: Vec<ConversationMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QueryHistoryEntry {
    pub timestamp: u64,
    pub profile_id: String,
    pub query: String,
}

pub struct Store {
    dir: PathBuf,
    write_lock: Mutex<()>,
}

impl Store {
    /// Default location: `%LOCALAPPDATA%\ServerPilotStudio`, overridable with `SERVERPILOT_DATA_DIR`.
    pub fn open_default() -> AppResult<Self> {
        let dir = match std::env::var_os("SERVERPILOT_DATA_DIR") {
            Some(d) => PathBuf::from(d),
            None => {
                let mut d = dirs::data_local_dir().ok_or("Local application data directory is unavailable.")?;
                // STABLE IDENTITY (brand/brand.json identity.dataDirName): never derived from the display name.
                d.push("ServerPilotStudio");
                d
            }
        };
        Self::open(dir)
    }
    pub fn open(dir: PathBuf) -> AppResult<Self> {
        fs::create_dir_all(&dir).map_err(|e| AppError::internal(format!("Cannot create application storage: {e}")))?;
        Ok(Self { dir, write_lock: Mutex::new(()) })
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    // ---- server profiles ----
    pub fn profiles(&self) -> AppResult<Vec<ServerProfile>> {
        read_json(&self.path("profiles.json"))
    }
    pub fn profile(&self, id: &str) -> AppResult<ServerProfile> {
        self.profiles()?.into_iter().find(|p| p.id == id).ok_or_else(|| AppError::not_found("Server profile not found."))
    }
    pub fn save_profile(&self, mut profile: ServerProfile) -> AppResult<ServerProfile> {
        profile = validate_profile(profile)?;
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let mut all = self.profiles()?;
        if profile.id.is_empty() {
            profile.id = new_id("srv");
        }
        match all.iter_mut().find(|p| p.id == profile.id) {
            Some(existing) => *existing = profile.clone(),
            None => all.push(profile.clone()),
        }
        write_json(&self.path("profiles.json"), &all)?;
        Ok(profile)
    }
    pub fn delete_profile(&self, id: &str) -> AppResult<()> {
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let mut all = self.profiles()?;
        let before = all.len();
        all.retain(|p| p.id != id);
        if all.len() == before {
            return Err(AppError::not_found("Server profile not found."));
        }
        write_json(&self.path("profiles.json"), &all)
    }

    // ---- database profiles ----
    pub fn db_profiles(&self) -> AppResult<Vec<DatabaseProfile>> {
        read_json(&self.path("db_profiles.json"))
    }
    pub fn db_profile(&self, id: &str) -> AppResult<DatabaseProfile> {
        self.db_profiles()?.into_iter().find(|p| p.id == id).ok_or_else(|| AppError::not_found("Database profile not found."))
    }
    pub fn save_db_profile(&self, mut profile: DatabaseProfile) -> AppResult<DatabaseProfile> {
        if profile.name.trim().is_empty() || profile.db_host.trim().is_empty() || profile.db_user.trim().is_empty() {
            return Err(AppError::invalid("Name, database host and user are required."));
        }
        if profile.db_port == 0 {
            return Err(AppError::invalid("Database port must be between 1 and 65535."));
        }
        if profile.server_profile_id.is_none() && !is_loopback(&profile.db_host) {
            return Err(AppError::invalid(
                "Direct database connections are limited to this computer (loopback). Select a server profile to tunnel through SSH.",
            ));
        }
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let mut all = self.db_profiles()?;
        if profile.id.is_empty() {
            profile.id = new_id("db");
        }
        if !is_safe_id(&profile.id) {
            return Err(AppError::invalid("Invalid profile id."));
        }
        match all.iter_mut().find(|p| p.id == profile.id) {
            Some(existing) => *existing = profile.clone(),
            None => all.push(profile.clone()),
        }
        write_json(&self.path("db_profiles.json"), &all)?;
        Ok(profile)
    }
    pub fn delete_db_profile(&self, id: &str) -> AppResult<()> {
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let mut all = self.db_profiles()?;
        all.retain(|p| p.id != id);
        write_json(&self.path("db_profiles.json"), &all)
    }

    // ---- settings ----
    pub fn settings(&self) -> AppResult<AppSettings> {
        read_json(&self.path("settings.json"))
    }
    pub fn save_settings(&self, settings: &AppSettings) -> AppResult<()> {
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        write_json(&self.path("settings.json"), settings)
    }

    // ---- AI conversations (redacted before storage) ----
    pub fn conversations(&self) -> AppResult<Vec<Conversation>> {
        read_json(&self.path("ai_conversations.json"))
    }
    pub fn save_conversation(&self, mut conv: Conversation) -> AppResult<Conversation> {
        if conv.id.is_empty() {
            conv.id = new_id("conv");
        }
        if !is_safe_id(&conv.id) {
            return Err(AppError::invalid("Invalid conversation id."));
        }
        conv.title = redact(&conv.title).chars().take(120).collect();
        for m in conv.messages.iter_mut() {
            m.content = redact(&m.content);
        }
        conv.updated = now_secs();
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let mut all = self.conversations()?;
        all.retain(|c| c.id != conv.id);
        all.insert(0, conv.clone());
        all.truncate(100);
        write_json(&self.path("ai_conversations.json"), &all)?;
        Ok(conv)
    }
    pub fn delete_conversation(&self, id: &str) -> AppResult<()> {
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let mut all = self.conversations()?;
        all.retain(|c| c.id != id);
        write_json(&self.path("ai_conversations.json"), &all)
    }

    // ---- audit ----
    /// Appends a redacted audit record (JSON Lines). Audit failures never block the UI but are logged.
    pub fn audit(&self, action: &str, target: &str, outcome: &str, detail: &str) {
        let record = AuditRecord {
            timestamp: now_secs(),
            action: action.into(),
            target: redact(target),
            outcome: outcome.into(),
            detail: redact(detail).chars().take(2000).collect(),
        };
        let Ok(_guard) = self.write_lock.lock() else { return };
        let line = match serde_json::to_string(&record) {
            Ok(l) => l,
            Err(_) => return,
        };
        let result = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path("audit.jsonl"))
            .and_then(|mut f| writeln!(f, "{line}"));
        if let Err(e) = result {
            log::error!("audit write failed: {e}");
        }
    }
    pub fn audit_records(&self, limit: usize) -> AppResult<Vec<AuditRecord>> {
        let path = self.path("audit.jsonl");
        if !path.exists() {
            return Ok(vec![]);
        }
        let text = fs::read_to_string(path).map_err(|e| AppError::internal(e.to_string()))?;
        let mut records: Vec<AuditRecord> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
        records.reverse();
        records.truncate(limit);
        Ok(records)
    }

    /// Streams the append-only audit log, applying `filter` without loading everything into memory.
    pub fn audit_for_each(&self, filter: &AuditFilter, mut f: impl FnMut(AuditRecord) -> AppResult<bool>) -> AppResult<()> {
        use std::io::BufRead;
        let path = self.path("audit.jsonl");
        if !path.exists() {
            return Ok(());
        }
        let file = fs::File::open(path).map_err(|e| AppError::internal(e.to_string()))?;
        for line in std::io::BufReader::new(file).lines() {
            let Ok(line) = line else { continue };
            let Ok(rec) = serde_json::from_str::<AuditRecord>(&line) else { continue };
            if filter.matches(&rec) && !f(rec)? {
                break;
            }
        }
        Ok(())
    }

    /// Newest-first page of matching records plus the total match count.
    pub fn audit_query(&self, filter: &AuditFilter, offset: usize, limit: usize) -> AppResult<(Vec<AuditRecord>, usize, Vec<String>)> {
        let mut all = Vec::new();
        let mut actions = std::collections::BTreeSet::new();
        self.audit_for_each(&AuditFilter::default(), |r| {
            actions.insert(r.action.clone());
            if filter.matches(&r) {
                all.push(r);
            }
            Ok(true)
        })?;
        let total = all.len();
        all.reverse();
        Ok((all.into_iter().skip(offset).take(limit.min(5000)).collect(), total, actions.into_iter().collect()))
    }

    // ---- query history ----
    pub fn add_query_history(&self, profile_id: &str, query: &str) -> AppResult<()> {
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        let path = self.path("query_history.json");
        let mut all: Vec<QueryHistoryEntry> = read_json(&path)?;
        all.push(QueryHistoryEntry { timestamp: now_secs(), profile_id: profile_id.into(), query: redact_sql(query) });
        let excess = all.len().saturating_sub(200);
        all.drain(0..excess);
        write_json(&path, &all)
    }
    pub fn query_history(&self, profile_id: &str) -> AppResult<Vec<QueryHistoryEntry>> {
        let mut all: Vec<QueryHistoryEntry> = read_json(&self.path("query_history.json"))?;
        all.retain(|e| e.profile_id == profile_id);
        all.reverse();
        Ok(all)
    }
    pub fn clear_query_history(&self) -> AppResult<()> {
        let _guard = self.write_lock.lock().map_err(crate::error::lock_err)?;
        write_json(&self.path("query_history.json"), &Vec::<QueryHistoryEntry>::new())
    }
}

/// Removes literal values from credential-related SQL before it is stored in history.
pub fn redact_sql(query: &str) -> String {
    let lower = query.to_ascii_lowercase();
    if lower.contains("identified by") || lower.contains("password") || lower.contains("authentication_string") {
        return "[query containing credentials not stored]".into();
    }
    redact(query)
}

pub fn is_loopback(host: &str) -> bool {
    matches!(host.trim().to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '_'))
}

pub fn validate_profile(mut profile: ServerProfile) -> AppResult<ServerProfile> {
    profile.name = profile.name.trim().to_string();
    profile.host = profile.host.trim().to_string();
    profile.username = profile.username.trim().to_string();
    if profile.name.is_empty() || profile.host.is_empty() || profile.username.is_empty() {
        return Err(AppError::invalid("Profile name, host, and username are required."));
    }
    if !valid_host(&profile.host) {
        return Err(AppError::invalid("Host contains unsupported characters."));
    }
    if profile.username.len() > 64 || profile.username.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::invalid("Username contains unsupported characters."));
    }
    if profile.port == 0 {
        return Err(AppError::invalid("SSH port must be between 1 and 65535."));
    }
    if !profile.id.is_empty() && !is_safe_id(&profile.id) {
        return Err(AppError::invalid("Invalid profile id."));
    }
    match profile.auth_method.as_str() {
        "password" => profile.private_key_path = None,
        "private_key" => {
            let path = profile.private_key_path.as_deref().unwrap_or("").trim();
            if path.is_empty() {
                return Err(AppError::invalid("Choose the private key file for key authentication."));
            }
        }
        _ => return Err(AppError::invalid("Unsupported authentication type.")),
    }
    if !matches!(profile.environment.as_str(), "production" | "staging" | "development" | "test") {
        return Err(AppError::invalid("Unknown environment classification."));
    }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> ServerProfile {
        ServerProfile {
            id: String::new(),
            name: "web".into(),
            host: "example.com".into(),
            port: 22,
            username: "root".into(),
            auth_method: "password".into(),
            private_key_path: None,
            environment: "production".into(),
            notes: String::new(),
        }
    }
    #[test]
    fn profile_round_trip_contains_no_secret_fields() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().into()).unwrap();
        let saved = store.save_profile(profile()).unwrap();
        assert!(saved.id.starts_with("srv-"));
        let text = fs::read_to_string(store.path("profiles.json")).unwrap();
        assert!(!text.to_lowercase().contains("password\":"), "profile file must not contain password values");
        assert_eq!(store.profile(&saved.id).unwrap(), saved);
        store.delete_profile(&saved.id).unwrap();
        assert!(store.profiles().unwrap().is_empty());
    }
    #[test]
    fn profile_validation_rejects_injection_characters() {
        let mut p = profile();
        p.host = "example.com; rm -rf /".into();
        assert!(validate_profile(p).is_err());
        let mut p = profile();
        p.username = "root -oProxyCommand".into();
        assert!(validate_profile(p).is_err());
        let mut p = profile();
        p.port = 0;
        assert!(validate_profile(p).is_err());
    }
    #[test]
    fn audit_is_redacted_and_ordered_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().into()).unwrap();
        store.audit("a", "t", "ok", "password=hunter2");
        store.audit("b", "t", "ok", "fine");
        let records = store.audit_records(10).unwrap();
        assert_eq!(records[0].action, "b");
        assert!(!records[1].detail.contains("hunter2"));
    }
    #[test]
    fn audit_filters_combine_and_page_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().into()).unwrap();
        let lines = [
            AuditRecord { timestamp: 100, action: "ssh.connect".into(), target: "a@web:22".into(), outcome: "ok".into(), detail: "".into() },
            AuditRecord { timestamp: 200, action: "sftp.upload".into(), target: "a@web:22 x".into(), outcome: "ok".into(), detail: "123 bytes".into() },
            AuditRecord { timestamp: 300, action: "sftp.delete".into(), target: "a@db:22 y".into(), outcome: "permission_denied".into(), detail: "".into() },
            AuditRecord { timestamp: 400, action: "cron.edit".into(), target: "ssh=a@web owner=root".into(), outcome: "ok".into(), detail: "Add".into() },
        ];
        let body: String = lines.iter().map(|r| serde_json::to_string(r).unwrap() + "\n").collect();
        fs::write(store.path("audit.jsonl"), body + "garbage line\n").unwrap();
        let q = |f: AuditFilter| store.audit_query(&f, 0, 100).unwrap();
        let (all, total, actions) = q(AuditFilter::default());
        assert_eq!((total, all[0].timestamp), (4, 400));
        assert_eq!(actions.len(), 4);
        assert_eq!(q(AuditFilter { from: Some(150), to: Some(350), ..Default::default() }).1, 2);
        assert_eq!(q(AuditFilter { action: Some("sftp.".into()), ..Default::default() }).1, 2);
        assert_eq!(q(AuditFilter { action: Some("sftp.".into()), outcome: Some("failed".into()), ..Default::default() }).0[0].timestamp, 300);
        assert_eq!(q(AuditFilter { target: Some("WEB".into()), keyword: Some("bytes".into()), ..Default::default() }).1, 1);
        let (page, total, _) = store.audit_query(&AuditFilter::default(), 1, 2).unwrap();
        assert_eq!((total, page.len(), page[0].timestamp), (4, 2, 300));
    }

    #[test]
    fn query_history_never_stores_credential_statements() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().into()).unwrap();
        store.add_query_history("db-1", "ALTER USER 'x' IDENTIFIED BY 'secret'").unwrap();
        let h = store.query_history("db-1").unwrap();
        assert!(!h[0].query.contains("secret"));
    }
    #[test]
    fn direct_db_profiles_limited_to_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().into()).unwrap();
        let p = DatabaseProfile {
            id: String::new(),
            name: "x".into(),
            server_profile_id: None,
            db_host: "10.0.0.5".into(),
            db_port: 3306,
            db_user: "u".into(),
            default_database: None,
            read_only: true,
        };
        assert!(store.save_db_profile(p.clone()).is_err());
        assert!(store.save_db_profile(DatabaseProfile { db_host: "127.0.0.1".into(), ..p }).is_ok());
    }
}
