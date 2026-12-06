//! ServerPilot Studio native backend. The renderer only ever holds opaque ids; secrets, SSH handles,
//! SFTP sessions and database connections stay in this process.
pub mod admin;
pub mod ai;
pub mod build_info;
pub mod diag;
pub mod credentials;
pub mod cron;
pub mod database;
pub mod error;
pub mod export;
pub mod hostkeys;
pub mod logexport;
pub mod metrics;
pub mod redact;
pub mod rt;
pub mod sftp;
pub mod ssh;
pub mod storage;
pub mod terminal;
pub mod tree;
pub mod webmon;

#[cfg(test)]
mod fixture_tests;

use error::{AppError, AppResult};
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use storage::{AppSettings, AuditRecord, DatabaseProfile, ServerProfile, Store};
use tauri::{Emitter, Manager, State};
use terminal::Emit;

pub struct AppState {
    pub store: Arc<Store>,
    pub known_hosts: Arc<hostkeys::KnownHosts>,
    pub sessions: Arc<ssh::SessionManager>,
    pub terminals: terminal::TerminalManager,
    pub transfers: Arc<sftp::TransferManager>,
    pub follows: admin::LogFollowManager,
    pub databases: database::DbManager,
    pub metrics: Arc<metrics::MetricsStore>,
    pub monitors: metrics::Monitors,
    pub webmon_configs: webmon::config::ConfigStore,
    pub collectors: Arc<webmon::collector::Collectors>,
}

impl AppState {
    pub fn new(store: Store) -> Self {
        let known_hosts = Arc::new(hostkeys::KnownHosts::new(store.path("known_hosts.json")));
        let metrics_store = Arc::new(metrics::MetricsStore::new(store.path("metrics")));
        let webmon_configs = webmon::config::ConfigStore::new(store.path("webmon.json"));
        let collectors = Arc::new(webmon::collector::Collectors::new(Arc::new(webmon::history::History::new(store.path("webmon")))));
        Self {
            store: Arc::new(store),
            known_hosts,
            sessions: Arc::new(ssh::SessionManager::default()),
            terminals: terminal::TerminalManager::default(),
            transfers: Arc::new(sftp::TransferManager::default()),
            follows: admin::LogFollowManager::default(),
            databases: database::DbManager::default(),
            metrics: metrics_store,
            monitors: metrics::Monitors::default(),
            webmon_configs,
            collectors,
        }
    }
    fn session_target(&self, session_id: &str) -> String {
        self.sessions.get(session_id).map(|s| format!("{}@{}:{}", s.info.username, s.info.host, s.info.port)).unwrap_or_else(|_| session_id.into())
    }
}

fn emitter(app: &tauri::AppHandle) -> Emit {
    let app = app.clone();
    Arc::new(move |event: &str, payload: serde_json::Value| {
        let _ = app.emit(event, payload);
    })
}

type Cmd<T> = Result<T, AppError>;

// ------------------------------------------------------------------------------------------------
// Profiles & credentials

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialStatus {
    password: bool,
    key_passphrase: bool,
    sudo_password: bool,
}

#[tauri::command]
async fn list_profiles(state: State<'_, AppState>) -> Cmd<Vec<ServerProfile>> {
    state.store.profiles()
}

/// Saves a profile. An optional secret is written straight to Windows Credential Manager and never to disk.
#[tauri::command]
async fn save_profile(state: State<'_, AppState>, profile: ServerProfile, password: Option<String>, key_passphrase: Option<String>, sudo_password: Option<String>) -> Cmd<ServerProfile> {
    let saved = state.store.save_profile(profile)?;
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        credentials::store(&saved.id, "password", &p)?;
    }
    if let Some(p) = key_passphrase.filter(|p| !p.is_empty()) {
        credentials::store(&saved.id, "key-passphrase", &p)?;
    }
    if let Some(p) = sudo_password.filter(|p| !p.is_empty()) {
        credentials::store(&saved.id, "sudo-password", &p)?;
    }
    state.store.audit("profile.save", &format!("{} ({}@{}:{})", saved.name, saved.username, saved.host, saved.port), "ok", "");
    Ok(saved)
}

#[tauri::command]
async fn delete_profile(state: State<'_, AppState>, profile_id: String) -> Cmd<()> {
    let profile = state.store.profile(&profile_id)?;
    state.store.delete_profile(&profile_id)?;
    credentials::delete_all(&profile_id);
    state.store.audit("profile.delete", &profile.name, "ok", "credentials removed from Windows Credential Manager");
    Ok(())
}

#[tauri::command]
async fn credential_status(profile_id: String) -> Cmd<CredentialStatus> {
    Ok(CredentialStatus {
        password: credentials::exists(&profile_id, "password")?,
        key_passphrase: credentials::exists(&profile_id, "key-passphrase")?,
        sudo_password: credentials::exists(&profile_id, "sudo-password")?,
    })
}

#[tauri::command]
async fn forget_credential(state: State<'_, AppState>, owner_id: String, kind: String) -> Cmd<()> {
    credentials::delete(&owner_id, &kind)?;
    state.store.audit("credential.delete", &owner_id, "ok", &kind);
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Host keys

#[tauri::command]
async fn pending_host_trust(state: State<'_, AppState>, host: String, port: u16) -> Cmd<Option<hostkeys::PendingTrust>> {
    state.known_hosts.pending_for(&host, port)
}

#[tauri::command]
async fn approve_pending_host_trust(state: State<'_, AppState>, request_id: String) -> Cmd<hostkeys::PinnedHost> {
    let result = state.known_hosts.approve(&request_id);
    match &result {
        Ok(p) => state.store.audit("hostkey.trust", &p.host_id, "ok", &format!("{} {}", p.algorithm, p.fingerprint_sha256)),
        Err(e) => state.store.audit("hostkey.trust", &request_id, "rejected", &e.message),
    }
    result
}

#[tauri::command]
async fn cancel_pending_host_trust(state: State<'_, AppState>, request_id: String) -> Cmd<()> {
    state.known_hosts.cancel(&request_id);
    Ok(())
}

#[tauri::command]
async fn list_known_hosts(state: State<'_, AppState>) -> Cmd<Vec<hostkeys::PinnedHost>> {
    state.known_hosts.list()
}

#[tauri::command]
async fn forget_known_host(state: State<'_, AppState>, host: String, port: u16, fingerprint: String) -> Cmd<()> {
    let result = state.known_hosts.forget(&host, port, &fingerprint);
    state.store.audit("hostkey.forget", &hostkeys::host_id(&host, port), if result.is_ok() { "ok" } else { "rejected" }, &fingerprint);
    result
}

// ------------------------------------------------------------------------------------------------
// SSH sessions

fn auth_for(profile: &ServerProfile) -> AppResult<ssh::SshAuth> {
    match profile.auth_method.as_str() {
        "password" => {
            let password = credentials::get(&profile.id, "password")?
                .ok_or_else(|| AppError::new("credential_missing", "No password is stored for this profile. Enter it in the profile editor."))?;
            Ok(ssh::SshAuth::Password(password))
        }
        "private_key" => Ok(ssh::SshAuth::PrivateKey {
            path: profile.private_key_path.clone().unwrap_or_default(),
            passphrase: credentials::get(&profile.id, "key-passphrase")?,
        }),
        _ => Err(AppError::invalid("Unsupported authentication method.")),
    }
}

#[tauri::command]
async fn connect_profile(app: tauri::AppHandle, state: State<'_, AppState>, profile_id: String) -> Cmd<ssh::SessionInfo> {
    let profile = state.store.profile(&profile_id)?;
    let target = ssh::ConnectTarget { host: profile.host.clone(), port: profile.port, username: profile.username.clone() };
    let session_id = ssh::SessionManager::new_session_id();
    let emit = emitter(&app);
    let closed_id = session_id.clone();
    let on_disconnect: ssh::DisconnectCallback = Arc::new(move || {
        diag::info("ssh", &format!("session {closed_id} transport closed"));
        emit("ssh-session-closed", serde_json::json!({ "sessionId": closed_id }))
    });
    let label = format!("{}@{}:{}", profile.username, profile.host, profile.port);
    diag::info("ssh", &format!("connect attempt profile={} target={label} auth={} env={}", profile.id, profile.auth_method, profile.environment));
    let auth = match auth_for(&profile) {
        Ok(a) => a,
        Err(e) => {
            diag::warn("ssh", &format!("connect aborted before network: {} ({})", e.code, e.message));
            return Err(e);
        }
    };
    let started = std::time::Instant::now();
    match ssh::connect(&target, auth, state.known_hosts.clone(), Some(on_disconnect)).await {
        Ok(handle) => {
            let info = state.sessions.insert(session_id.clone(), &profile.id, &profile.environment, &target, handle)?;
            state.store.audit("ssh.connect", &label, "ok", &profile.environment);
            diag::info("ssh", &format!("connected session={session_id} target={label} in {} ms", started.elapsed().as_millis()));
            Ok(info)
        }
        Err(e) => {
            state.store.audit("ssh.connect", &label, &e.code, &e.message);
            // Recoverable connection errors are returned to the UI; they never terminate the application.
            diag::warn("ssh", &format!("connect failed target={label} code={} after {} ms: {}", e.code, started.elapsed().as_millis(), e.message));
            Err(e)
        }
    }
}

#[tauri::command]
async fn disconnect_session(state: State<'_, AppState>, session_id: String) -> Cmd<()> {
    state.monitors.stop(&session_id);
    if let Ok(session) = state.sessions.get(&session_id) {
        let n = state.collectors.stop_for_profile(&session.info.profile_id).await;
        if n > 0 {
            diag::info("webmon", &format!("stopped {n} web monitor(s) on disconnect of session={session_id}"));
        }
    }
    state.terminals.close_for_session(&session_id).await;
    if let Some(session) = state.sessions.remove(&session_id) {
        ssh::disconnect(&session).await;
        state.store.audit("ssh.disconnect", &format!("{}@{}", session.info.username, session.info.host), "ok", "");
        diag::info("ssh", &format!("disconnected session={session_id}"));
    }
    Ok(())
}

#[tauri::command]
async fn list_sessions(state: State<'_, AppState>) -> Cmd<Vec<ssh::SessionInfo>> {
    Ok(state.sessions.list())
}

// ------------------------------------------------------------------------------------------------
// Terminal

#[tauri::command]
async fn open_ssh_terminal(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String, columns: u32, rows: u32) -> Cmd<String> {
    let session = state.sessions.get(&session_id)?;
    let r = state.terminals.open(session, columns, rows, emitter(&app)).await;
    match &r {
        Ok(id) => diag::info("terminal", &format!("opened {id} on session={session_id} {columns}x{rows}")),
        Err(e) => diag::warn("terminal", &format!("open failed on session={session_id}: {}", e.code)),
    }
    r
}
#[tauri::command]
async fn write_ssh_terminal(state: State<'_, AppState>, terminal_id: String, data: String) -> Cmd<()> {
    state.terminals.write(&terminal_id, data.into_bytes()).await
}
#[tauri::command]
async fn resize_ssh_terminal(state: State<'_, AppState>, terminal_id: String, columns: u32, rows: u32) -> Cmd<()> {
    state.terminals.resize(&terminal_id, columns, rows).await
}
#[tauri::command]
async fn close_ssh_terminal(state: State<'_, AppState>, terminal_id: String) -> Cmd<()> {
    diag::info("terminal", &format!("close requested {terminal_id}"));
    state.terminals.close(&terminal_id).await
}

// ------------------------------------------------------------------------------------------------
// SFTP & local files

#[tauri::command]
async fn sftp_home(state: State<'_, AppState>, session_id: String) -> Cmd<String> {
    let session = state.sessions.get(&session_id)?;
    sftp::home(&*sftp::sftp_for(&session).await?).await
}
#[tauri::command]
async fn sftp_list(state: State<'_, AppState>, session_id: String, path: String) -> Cmd<Vec<sftp::FileEntry>> {
    let session = state.sessions.get(&session_id)?;
    sftp::list(&*sftp::sftp_for(&session).await?, &path).await
}
#[tauri::command]
async fn sftp_mkdir(state: State<'_, AppState>, session_id: String, parent: String, name: String) -> Cmd<String> {
    let session = state.sessions.get(&session_id)?;
    let r = sftp::mkdir(&*sftp::sftp_for(&session).await?, &parent, &name).await;
    state.store.audit("sftp.mkdir", &format!("{}:{}", state.session_target(&session_id), sftp::remote_join(&parent, &name)), if r.is_ok() { "ok" } else { "failed" }, "");
    r
}
#[tauri::command]
async fn sftp_rename(state: State<'_, AppState>, session_id: String, path: String, new_name: String) -> Cmd<String> {
    let session = state.sessions.get(&session_id)?;
    let r = sftp::rename(&*sftp::sftp_for(&session).await?, &path, &new_name).await;
    state.store.audit("sftp.rename", &format!("{}:{path}", state.session_target(&session_id)), if r.is_ok() { "ok" } else { "failed" }, &new_name);
    r
}
#[tauri::command]
async fn sftp_delete(state: State<'_, AppState>, session_id: String, path: String, recursive: bool, confirmed: bool) -> Cmd<u64> {
    if !confirmed {
        return Err(AppError::new("confirmation_required", "Deletion requires explicit confirmation."));
    }
    let session = state.sessions.get(&session_id)?;
    let r = sftp::remove(&*sftp::sftp_for(&session).await?, &path, recursive).await;
    state.store.audit(
        "sftp.delete",
        &format!("{}:{path}", state.session_target(&session_id)),
        if r.is_ok() { "ok" } else { "failed" },
        &format!("recursive={recursive}"),
    );
    r
}
#[tauri::command]
async fn sftp_chmod(state: State<'_, AppState>, session_id: String, path: String, mode: u32) -> Cmd<()> {
    let session = state.sessions.get(&session_id)?;
    let r = sftp::chmod(&*sftp::sftp_for(&session).await?, &path, mode).await;
    state.store.audit("sftp.chmod", &format!("{}:{path}", state.session_target(&session_id)), if r.is_ok() { "ok" } else { "failed" }, &format!("{mode:o}"));
    r
}

/// Returns the names that already exist at the destination so the UI can ask before overwriting.
#[tauri::command]
async fn transfer_conflicts(state: State<'_, AppState>, session_id: String, direction: String, sources: Vec<String>, destination: String) -> Cmd<Vec<String>> {
    let mut conflicts = Vec::new();
    if direction == "upload" {
        let session = state.sessions.get(&session_id)?;
        let sftp = sftp::sftp_for(&session).await?;
        for s in sources {
            let name = std::path::Path::new(&s).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if sftp::stat(&sftp, &sftp::remote_join(&destination, &name)).await?.is_some() {
                conflicts.push(name);
            }
        }
    } else {
        for s in sources {
            let name = s.rsplit('/').next().unwrap_or("").to_string();
            if std::path::Path::new(&destination).join(&name).exists() {
                conflicts.push(name);
            }
        }
    }
    Ok(conflicts)
}

#[tauri::command]
async fn start_transfer(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    direction: String,
    source: String,
    destination: String,
    overwrite: bool,
) -> Cmd<String> {
    if direction != "upload" && direction != "download" {
        return Err(AppError::invalid("Unknown transfer direction."));
    }
    let session = state.sessions.get(&session_id)?;
    let sftp_session = sftp::sftp_for(&session).await?;
    let verify = state.store.settings().map(|s| s.verify_transfers).unwrap_or(true);
    let (transfer_id, control) = state.transfers.register()?;
    let emit = emitter(&app);
    let transfers = state.transfers.clone();
    let store = state.store.clone();
    let target = state.session_target(&session_id);
    let id = transfer_id.clone();
    rt::spawn(async move {
        let progress_emit = emit.clone();
        let progress = move |p: sftp::TransferProgress| progress_emit("sftp-transfer-progress", serde_json::to_value(p).unwrap_or_default());
        let result = if direction == "upload" {
            sftp::upload(
                &session.handle,
                &sftp_session,
                sftp::UploadRequest { transfer_id: &id, local_path: &source, remote_dir: &destination, overwrite, verify },
                &control,
                &progress,
            )
            .await
        } else {
            sftp::download(
                &session.handle,
                &sftp_session,
                sftp::DownloadRequest { transfer_id: &id, remote_path: &source, local_dir: &destination, overwrite, verify },
                &control,
                &progress,
            )
            .await
        };
        transfers.finish(&id);
        match result {
            Ok(done) => store.audit(&format!("sftp.{direction}"), &format!("{target} {source} -> {destination}"), "ok", &format!("{} bytes sha256={}", done.total, done.sha256.unwrap_or_default())),
            Err(e) => {
                store.audit(&format!("sftp.{direction}"), &format!("{target} {source} -> {destination}"), &e.code, &e.message);
                emit(
                    "sftp-transfer-progress",
                    serde_json::json!({ "transferId": id, "direction": direction, "name": source.rsplit(['/', '\\']).next().unwrap_or(&source), "source": source,
                        "destination": destination, "transferred": 0, "total": 0, "state": if e.code == "cancelled" { "cancelled" } else { "failed" },
                        "message": e.message, "errorCode": e.code, "sha256": null, "verification": "none" }),
                );
            }
        }
    });
    Ok(transfer_id)
}

#[tauri::command]
async fn local_tree(path: String) -> Cmd<tree::TreePlan> {
    tree::local_tree(&path)
}
#[tauri::command]
async fn remote_tree(state: State<'_, AppState>, session_id: String, path: String) -> Cmd<tree::TreePlan> {
    let session = state.sessions.get(&session_id)?;
    tree::remote_tree(&*sftp::sftp_for(&session).await?, &path).await
}
/// Creates the folder structure for a folder transfer at the destination (remote for uploads, local for downloads).
#[tauri::command]
async fn prepare_folder_transfer(state: State<'_, AppState>, session_id: String, direction: String, base: String, rel_dirs: Vec<String>) -> Cmd<()> {
    if direction == "upload" {
        let session = state.sessions.get(&session_id)?;
        let r = tree::ensure_remote_dirs(&*sftp::sftp_for(&session).await?, &base, &rel_dirs).await;
        state.store.audit("sftp.mkdirs", &format!("{}:{base}", state.session_target(&session_id)), if r.is_ok() { "ok" } else { "failed" }, &format!("{} folder(s)", rel_dirs.len()));
        r
    } else {
        tree::ensure_local_dirs(&base, &rel_dirs)
    }
}

#[tauri::command]
async fn cancel_transfer(state: State<'_, AppState>, transfer_id: String) -> Cmd<()> {
    state.transfers.cancel(&transfer_id)
}
#[tauri::command]
async fn local_list(path: String) -> Cmd<Vec<sftp::FileEntry>> {
    sftp::local_list(&path)
}
#[tauri::command]
async fn local_home() -> Cmd<String> {
    Ok(sftp::local_home())
}

// ------------------------------------------------------------------------------------------------
// Administration

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DashboardResult {
    dashboard: admin::Dashboard,
    sample: metrics::Sample,
}

/// Collects a live snapshot and records it in the local metrics history (monitoring is active while the
/// dashboard refreshes).
#[tauri::command]
async fn server_dashboard(state: State<'_, AppState>, session_id: String) -> Cmd<DashboardResult> {
    let session = state.sessions.get(&session_id)?;
    let dashboard = admin::dashboard(&session.handle).await?;
    let sample = state.metrics.record(&metrics::server_key(&session.info.host, session.info.port), &dashboard)?;
    Ok(DashboardResult { dashboard, sample })
}

#[tauri::command]
async fn metrics_start(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String, interval_secs: u64) -> Cmd<()> {
    let session = state.sessions.get(&session_id)?;
    let _ = state.metrics.prune(&metrics::server_key(&session.info.host, session.info.port), storage::now_secs());
    diag::info("metrics", &format!("monitor start session={session_id} interval={interval_secs}s"));
    state.monitors.start(session, state.metrics.clone(), interval_secs, emitter(&app))
}
#[tauri::command]
async fn metrics_stop(state: State<'_, AppState>, session_id: String) -> Cmd<()> {
    state.monitors.stop(&session_id);
    Ok(())
}
#[tauri::command]
async fn metrics_status(state: State<'_, AppState>, session_id: String) -> Cmd<Option<u64>> {
    Ok(state.monitors.status(&session_id))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryResult {
    samples: Vec<metrics::Sample>,
    first: Option<u64>,
    last: Option<u64>,
    total: usize,
    raw_in_window: usize,
}

#[tauri::command]
async fn metrics_history(state: State<'_, AppState>, session_id: String, from: u64, to: u64, max_points: usize) -> Cmd<HistoryResult> {
    let session = state.sessions.get(&session_id)?;
    let key = metrics::server_key(&session.info.host, session.info.port);
    let raw = state.metrics.load(&key, from, to);
    let range = state.metrics.range(&key);
    Ok(HistoryResult {
        raw_in_window: raw.len(),
        samples: metrics::downsample(&raw, max_points.clamp(10, 5000)),
        first: range.map(|r| r.0),
        last: range.map(|r| r.1),
        total: range.map(|r| r.2).unwrap_or(0),
    })
}

fn identity(session: &ssh::Session) -> String {
    format!("{}@{}:{}", session.info.username, session.info.host, session.info.port)
}

#[tauri::command]
async fn export_metrics_snapshot_csv(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String) -> Cmd<Option<String>> {
    let session = state.sessions.get(&session_id)?;
    let d = admin::dashboard(&session.handle).await?;
    let name = format!("server-snapshot-{}-{}.csv", d.hostname, metrics::iso_utc(d.collected_at).replace(':', ""));
    let Some(path) = export::choose_path(&app, &name, ("CSV", &["csv"])).await? else { return Ok(None) };
    let mut csv = export::CsvFile::create(path, &["section", "item", "metric", "value", "unit"])?;
    for row in metrics::snapshot_rows(&d, &identity(&session)) {
        csv.row(&row)?;
    }
    let (path, rows) = csv.finish()?;
    state.store.audit("export.metrics_snapshot", &identity(&session), "ok", &format!("{rows} rows"));
    Ok(Some(path.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn export_metrics_history_csv(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String, from: u64, to: u64) -> Cmd<Option<String>> {
    let session = state.sessions.get(&session_id)?;
    let key = metrics::server_key(&session.info.host, session.info.port);
    let samples = state.metrics.load(&key, from, to);
    if samples.is_empty() {
        return Err(AppError::new("no_data", "No recorded samples in the selected window. Start monitoring to collect history."));
    }
    let name = format!("server-history-{}-{}.csv", session.info.host, metrics::iso_utc(samples[0].ts).replace(':', ""));
    let Some(path) = export::choose_path(&app, &name, ("CSV", &["csv"])).await? else { return Ok(None) };
    let mut csv = export::CsvFile::create(path, &metrics::HISTORY_HEADER)?;
    let server = identity(&session);
    for s in &samples {
        csv.row(&metrics::history_row(s, &server))?;
    }
    let (path, rows) = csv.finish()?;
    state.store.audit("export.metrics_history", &server, "ok", &format!("{rows} samples"));
    Ok(Some(path.to_string_lossy().into_owned()))
}

/// Saves renderer-generated content (e.g. a PDF report or CSV of loaded log lines) to a path the user
/// picks in the native dialog. The renderer never chooses the path.
#[tauri::command]
async fn save_export(app: tauri::AppHandle, state: State<'_, AppState>, default_name: String, base64: Option<String>, text: Option<String>, kind: String) -> Cmd<Option<String>> {
    let (filter, exts): (&str, &[&str]) = match kind.as_str() {
        "pdf" => ("PDF", &["pdf"]),
        "csv" => ("CSV", &["csv"]),
        "txt" => ("Text", &["txt"]),
        _ => return Err(AppError::invalid("Unsupported export type.")),
    };
    let bytes = match (base64, text) {
        (Some(b), None) => data_encoding::BASE64.decode(b.as_bytes()).map_err(|_| AppError::invalid("Invalid export payload."))?,
        (None, Some(t)) => {
            let mut v = if kind == "csv" { b"\xEF\xBB\xBF".to_vec() } else { vec![] };
            v.extend_from_slice(t.as_bytes());
            v
        }
        _ => return Err(AppError::invalid("Provide exactly one payload.")),
    };
    if bytes.len() > 200 * 1024 * 1024 {
        return Err(AppError::invalid("Export is too large."));
    }
    if kind == "pdf" && !bytes.starts_with(b"%PDF-") {
        return Err(AppError::invalid("Payload is not a PDF document."));
    }
    let Some(path) = export::choose_path(&app, &default_name, (filter, exts)).await? else { return Ok(None) };
    export::write_file(&path, &bytes)?;
    state.store.audit(&format!("export.{kind}"), &export::safe_file_name(&default_name, "export"), "ok", &format!("{} bytes", bytes.len()));
    Ok(Some(path.to_string_lossy().into_owned()))
}
#[tauri::command]
async fn list_services(state: State<'_, AppState>, session_id: String) -> Cmd<admin::ServiceList> {
    admin::list_services(&state.sessions.get(&session_id)?.handle).await
}
#[tauri::command]
async fn service_status(state: State<'_, AppState>, session_id: String, manager: String, name: String) -> Cmd<ssh::ExecOutput> {
    admin::service_status(&state.sessions.get(&session_id)?.handle, &manager, &name).await
}

/// Sudo password for a session's profile: the dedicated "sudo-password" credential if stored, otherwise the
/// SSH password (password-auth profiles). Read only inside the backend; never returned to the renderer.
fn sudo_password(session: &ssh::Session, store: &Store, use_stored: bool) -> AppResult<Option<String>> {
    if !use_stored {
        return Ok(None);
    }
    let profile = store.profile(&session.info.profile_id)?;
    if let Some(p) = credentials::get(&profile.id, "sudo-password")? {
        return Ok(Some(p));
    }
    if profile.auth_method != "password" {
        return Ok(None);
    }
    credentials::get(&profile.id, "password")
}

#[tauri::command]
async fn service_action(
    state: State<'_, AppState>,
    session_id: String,
    manager: String,
    name: String,
    action: String,
    elevation: admin::Elevation,
    use_stored_password_for_sudo: bool,
    confirmed: bool,
) -> Cmd<ssh::ExecOutput> {
    if !confirmed {
        return Err(AppError::new("confirmation_required", "Service changes require explicit confirmation."));
    }
    let session = state.sessions.get(&session_id)?;
    let command = admin::service_action_command(&manager, &name, &action)?;
    let password = sudo_password(&session, &state.store, use_stored_password_for_sudo)?;
    let out = admin::run_elevated(&session.handle, &command, elevation, password.as_deref(), Duration::from_secs(120)).await;
    let outcome = match &out {
        Ok(o) if o.exit_code == Some(0) => "ok".to_string(),
        Ok(o) => format!("exit {}", o.exit_code.map(|c| c.to_string()).unwrap_or("?".into())),
        Err(e) => e.code.clone(),
    };
    state.store.audit("service.action", &format!("{} {name}", state.session_target(&session_id)), &outcome, &format!("{action} via {manager} ({elevation:?})"));
    out
}

fn cron_ctx(session: &ssh::Session, ctx: &cron::CronContext) -> AppResult<cron::CronContext> {
    cron::normalise(ctx, &session.info.username)
}

fn cron_backup_dir(state: &AppState, session: &ssh::Session, ctx: &cron::CronContext) -> std::path::PathBuf {
    cron::backup_dir(state.store.dir(), &session.info.host, session.info.port, ctx.owner.as_deref().unwrap_or(&session.info.username))
}

fn cron_identity(session: &ssh::Session, ctx: &cron::CronContext) -> String {
    format!(
        "ssh={}@{}:{} owner={} via {:?}",
        session.info.username,
        session.info.host,
        session.info.port,
        ctx.owner.as_deref().unwrap_or(&session.info.username),
        ctx.sudo
    )
}

#[tauri::command]
async fn cron_view(state: State<'_, AppState>, session_id: String, context: cron::CronContext) -> Cmd<cron::CronView> {
    let session = state.sessions.get(&session_id)?;
    let ctx = cron_ctx(&session, &context)?;
    let password = sudo_password(&session, &state.store, ctx.sudo == cron::SudoMode::Password)?;
    let (content, available) = cron::read(&session.handle, &ctx, password.as_deref()).await?;
    Ok(cron::view(&content, &session.info.username, &ctx, available))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CronWriteResult {
    backup_path: String,
    view: cron::CronView,
}

/// Modifying another user's crontab (root included) needs `privileged_write` in addition to `confirmed`; the
/// UI keeps those views read-only until the user explicitly unlocks editing.
fn cron_write_guard(ctx: &cron::CronContext, confirmed: bool, privileged_write: bool) -> AppResult<()> {
    if !confirmed {
        return Err(AppError::new("confirmation_required", "Crontab changes require explicit confirmation."));
    }
    if ctx.owner.is_some() && !privileged_write {
        return Err(AppError::new("read_only", "This crontab belongs to another user and is read-only. Unlock editing explicitly first."));
    }
    Ok(())
}

#[tauri::command]
async fn cron_edit(
    state: State<'_, AppState>,
    session_id: String,
    context: cron::CronContext,
    expected_hash: String,
    edit: admin::CronEdit,
    confirmed: bool,
    privileged_write: bool,
) -> Cmd<CronWriteResult> {
    let session = state.sessions.get(&session_id)?;
    let ctx = cron_ctx(&session, &context)?;
    cron_write_guard(&ctx, confirmed, privileged_write)?;
    let password = sudo_password(&session, &state.store, ctx.sudo == cron::SudoMode::Password)?;
    let dir = cron_backup_dir(&state, &session, &ctx);
    let r = cron::edit(&session, &ctx, &expected_hash, &edit, password.as_deref(), &dir).await;
    state.store.audit("cron.edit", &cron_identity(&session, &ctx), match &r { Ok(_) => "ok", Err(e) => e.code.as_str() }, &format!("{edit:?}"));
    let w = r?;
    Ok(CronWriteResult { backup_path: w.backup.to_string_lossy().into_owned(), view: cron::view(&w.content, &session.info.username, &ctx, true) })
}

#[tauri::command]
async fn cron_restore(
    state: State<'_, AppState>,
    session_id: String,
    context: cron::CronContext,
    expected_hash: String,
    backup_id: String,
    confirmed: bool,
    privileged_write: bool,
) -> Cmd<CronWriteResult> {
    let session = state.sessions.get(&session_id)?;
    let ctx = cron_ctx(&session, &context)?;
    cron_write_guard(&ctx, confirmed, privileged_write)?;
    let password = sudo_password(&session, &state.store, ctx.sudo == cron::SudoMode::Password)?;
    let dir = cron_backup_dir(&state, &session, &ctx);
    let content = cron::read_backup(&dir, &backup_id)?;
    let r = cron::replace(&session, &ctx, &expected_hash, |_| Ok(content.clone()), password.as_deref(), &dir).await;
    state.store.audit("cron.restore", &cron_identity(&session, &ctx), match &r { Ok(_) => "ok", Err(e) => e.code.as_str() }, &format!("backup {backup_id}"));
    let w = r?;
    Ok(CronWriteResult { backup_path: w.backup.to_string_lossy().into_owned(), view: cron::view(&w.content, &session.info.username, &ctx, true) })
}

#[tauri::command]
async fn cron_backups(state: State<'_, AppState>, session_id: String, context: cron::CronContext) -> Cmd<Vec<cron::BackupEntry>> {
    let session = state.sessions.get(&session_id)?;
    let ctx = cron_ctx(&session, &context)?;
    Ok(cron::list_backups(&cron_backup_dir(&state, &session, &ctx)))
}

#[tauri::command]
async fn cron_system(state: State<'_, AppState>, session_id: String) -> Cmd<cron::SystemCron> {
    cron::system(&state.sessions.get(&session_id)?.handle).await
}

/// Exports the exact current crontab (re-read from the server) to a file chosen in the native Save dialog.
#[tauri::command]
async fn cron_export(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String, context: cron::CronContext) -> Cmd<Option<String>> {
    let session = state.sessions.get(&session_id)?;
    let ctx = cron_ctx(&session, &context)?;
    let password = sudo_password(&session, &state.store, ctx.sudo == cron::SudoMode::Password)?;
    let (content, _) = cron::read(&session.handle, &ctx, password.as_deref()).await?;
    let owner = ctx.owner.clone().unwrap_or_else(|| session.info.username.clone());
    let name = format!("crontab-{}-{}-{}.txt", session.info.host, owner, storage::now_secs());
    let Some(path) = export::choose_path(&app, &name, ("Text", &["txt", "crontab"])).await? else { return Ok(None) };
    export::write_file(&path, content.as_bytes())?;
    state.store.audit("cron.export", &cron_identity(&session, &ctx), "ok", &format!("{} lines", content.lines().count()));
    Ok(Some(path.to_string_lossy().into_owned()))
}

#[tauri::command]
async fn list_logs(state: State<'_, AppState>, session_id: String) -> Cmd<Vec<admin::LogSource>> {
    let session = state.sessions.get(&session_id)?;
    admin::list_logs(&session).await
}
#[tauri::command]
async fn read_log(state: State<'_, AppState>, session_id: String, query: admin::LogQuery) -> Cmd<admin::LogChunk> {
    admin::read_log(&state.sessions.get(&session_id)?.handle, &query).await
}
const LOG_CSV_HEADER: [&str; 5] = ["timestamp", "source", "line", "severity", "message"];

fn log_row(source: &str, e: &logexport::LogEntry) -> Vec<String> {
    vec![e.timestamp.clone().unwrap_or_default(), source.to_string(), e.line.map(|n| n.to_string()).unwrap_or_default(), e.severity.clone().unwrap_or_default(), e.message.clone()]
}

/// Exports lines the renderer currently holds ("loaded" or "filtered" scope). Timestamps/severity are only
/// filled when present in the line itself.
#[tauri::command]
async fn export_log_lines(app: tauri::AppHandle, state: State<'_, AppState>, source: String, scope: String, lines: Vec<logexport::LogLine>, multiline: bool) -> Cmd<Option<String>> {
    if lines.len() > 2_000_000 {
        return Err(AppError::invalid("Too many lines for an in-memory export; use the server-side export."));
    }
    let base = source.rsplit('/').next().unwrap_or("log");
    let Some(path) = export::choose_path(&app, &format!("{base}-{scope}-{}.csv", storage::now_secs()), ("CSV", &["csv"])).await? else { return Ok(None) };
    let mut csv = export::CsvFile::create(path, &LOG_CSV_HEADER)?;
    for e in logexport::group_entries(&lines, multiline) {
        csv.row(&log_row(&source, &e))?;
    }
    let (path, rows) = csv.finish()?;
    state.store.audit("export.log", &source, "ok", &format!("scope={scope} {rows} entr(ies) from {} line(s)", lines.len()));
    Ok(Some(path.to_string_lossy().into_owned()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerExport {
    path: Option<String>,
    lines: u64,
    entries: u64,
    truncated: bool,
}

/// Full server-side export (entire grep result or last N lines of the file), streamed to CSV without
/// holding the whole result in memory.
#[tauri::command]
async fn export_log_server(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String, scope: logexport::ExportScope, multiline: bool) -> Cmd<ServerExport> {
    let session = state.sessions.get(&session_id)?;
    let cmd = logexport::export_command(&scope)?;
    let base = scope.path.rsplit('/').next().unwrap_or("log").to_string();
    let Some(path) = export::choose_path(&app, &format!("{base}-{}-{}.csv", scope.mode, storage::now_secs()), ("CSV", &["csv"])).await? else {
        return Ok(ServerExport { path: None, lines: 0, entries: 0, truncated: false });
    };
    let mut csv = export::CsvFile::create(path, &LOG_CSV_HEADER)?;
    let numbered = scope.path != "journal";
    let mut current: Option<logexport::LogEntry> = None;
    let mut entries = 0u64;
    let source = scope.path.clone();
    let (lines, truncated, stderr) = logexport::stream_lines(&session.handle, &cmd, Duration::from_secs(900), logexport::MAX_EXPORT_LINES, |raw| {
        let line = if numbered { logexport::split_numbered(raw) } else { logexport::LogLine { n: None, text: raw.to_string() } };
        let ts = logexport::extract_timestamp(&line.text);
        if multiline && ts.is_none() {
            if let Some(cur) = current.as_mut().filter(|c| c.timestamp.is_some()) {
                cur.message.push('\n');
                cur.message.push_str(&line.text);
                return Ok(());
            }
        }
        if let Some(done) = current.take() {
            csv.row(&log_row(&source, &done))?;
            entries += 1;
        }
        current = Some(logexport::LogEntry { line: line.n, severity: logexport::extract_severity(&line.text), timestamp: ts, message: line.text });
        Ok(())
    })
    .await?;
    if let Some(done) = current.take() {
        csv.row(&log_row(&source, &done))?;
        entries += 1;
    }
    let (path, _) = csv.finish()?;
    let denied = stderr.contains("Permission denied") || stderr.contains("No such file");
    state.store.audit("export.log", &format!("{} {}", identity(&session), scope.path), if denied { "partial" } else { "ok" }, &format!("mode={} {lines} line(s), {entries} entr(ies), truncated={truncated}", scope.mode));
    if denied && lines == 0 {
        return Err(AppError::new("permission_denied", stderr.lines().next().unwrap_or("Permission denied").to_string()));
    }
    Ok(ServerExport { path: Some(path.to_string_lossy().into_owned()), lines, entries, truncated })
}

#[tauri::command]
async fn start_log_follow(app: tauri::AppHandle, state: State<'_, AppState>, session_id: String, path: String) -> Cmd<String> {
    state.follows.start(state.sessions.get(&session_id)?, &path, emitter(&app)).await
}
#[tauri::command]
async fn stop_log_follow(state: State<'_, AppState>, follow_id: String) -> Cmd<()> {
    state.follows.stop(&follow_id)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OperationAssessment {
    risk: String,
    requires_approval: bool,
    reason: String,
}

fn assess(input: &str) -> OperationAssessment {
    let lower = format!(" {} ", input.to_lowercase());
    let protected = [
        "rm -rf", "rm -fr", " mkfs", " dd ", "iptables", "firewall", "shutdown", "reboot", "halt", "poweroff", " drop ", "truncate", ":(){",
        "> /dev/sd", "chmod -r 777 /", "init 0", "init 6",
    ];
    let modifying = [
        " rm ", " mv ", " cp ", "chmod", "chown", " kill", "pkill", "restart", " stop", " start", " enable", " disable", " yum ", " apt",
        " dnf ", " rpm ", " sed -i", " tee ", " > ", ">>", "crontab", " useradd", " userdel", " passwd", " insert ", " update ", " delete ",
        " alter ", " create ", " sudo ",
    ];
    if protected.iter().any(|n| lower.contains(n)) {
        return OperationAssessment { risk: "protected".into(), requires_approval: true, reason: "High-risk operation: may destroy data or cause downtime.".into() };
    }
    if modifying.iter().any(|n| lower.contains(n)) {
        return OperationAssessment { risk: "modify".into(), requires_approval: true, reason: "State-changing operation requires explicit approval.".into() };
    }
    OperationAssessment { risk: "read".into(), requires_approval: false, reason: "Appears read-only; review before running.".into() }
}

#[tauri::command]
async fn assess_operation(input: String) -> Cmd<OperationAssessment> {
    Ok(assess(&input))
}

/// Runs a command the user explicitly approved (e.g. an AI suggestion). Every run is audited.
#[tauri::command]
async fn run_approved_command(state: State<'_, AppState>, session_id: String, command: String, approved: bool) -> Cmd<ssh::ExecOutput> {
    if !approved {
        return Err(AppError::new("confirmation_required", "Commands must be explicitly approved before they run."));
    }
    if command.trim().is_empty() || command.len() > 16 * 1024 {
        return Err(AppError::invalid("Command is empty or too long."));
    }
    let session = state.sessions.get(&session_id)?;
    let risk = assess(&command).risk;
    let out = ssh::exec(&session.handle, &command, None, Duration::from_secs(120), 2 * 1024 * 1024).await;
    state.store.audit(
        "command.run",
        &state.session_target(&session_id),
        match &out { Ok(o) => if o.exit_code == Some(0) { "ok" } else { "nonzero" }, Err(e) => e.code.as_str() },
        &format!("[{risk}] {command}"),
    );
    out
}

// ------------------------------------------------------------------------------------------------
// Database

#[tauri::command]
async fn list_db_profiles(state: State<'_, AppState>) -> Cmd<Vec<DatabaseProfile>> {
    state.store.db_profiles()
}
#[tauri::command]
async fn save_db_profile(state: State<'_, AppState>, profile: DatabaseProfile, password: Option<String>) -> Cmd<DatabaseProfile> {
    let saved = state.store.save_db_profile(profile)?;
    if let Some(p) = password.filter(|p| !p.is_empty()) {
        credentials::store(&saved.id, "db-password", &p)?;
    }
    state.store.audit("db.profile.save", &saved.name, "ok", "");
    Ok(saved)
}
#[tauri::command]
async fn delete_db_profile(state: State<'_, AppState>, profile_id: String) -> Cmd<()> {
    state.store.delete_db_profile(&profile_id)?;
    credentials::delete_all(&profile_id);
    state.store.audit("db.profile.delete", &profile_id, "ok", "");
    Ok(())
}
#[tauri::command]
async fn db_credential_status(profile_id: String) -> Cmd<bool> {
    credentials::exists(&profile_id, "db-password")
}

#[tauri::command]
async fn db_connect(state: State<'_, AppState>, profile_id: String, session_id: Option<String>) -> Cmd<String> {
    let profile = state.store.db_profile(&profile_id)?;
    let session = match (&profile.server_profile_id, session_id) {
        (Some(_), Some(sid)) => Some(state.sessions.get(&sid)?),
        (Some(server), None) => {
            // Use any open session for the linked server profile.
            let found = state.sessions.list().into_iter().find(|s| &s.profile_id == server);
            match found {
                Some(info) => Some(state.sessions.get(&info.session_id)?),
                None => None,
            }
        }
        (None, _) => None,
    };
    let password = credentials::get(&profile.id, "db-password")?;
    let label = format!("{}@{}:{}", profile.db_user, profile.db_host, profile.db_port);
    match database::connect(profile, password, session).await {
        Ok(conn) => {
            state.store.audit("db.connect", &label, "ok", "");
            state.databases.insert(conn)
        }
        Err(e) => {
            state.store.audit("db.connect", &label, &e.code, &e.message);
            Err(e)
        }
    }
}
#[tauri::command]
async fn db_disconnect(state: State<'_, AppState>, connection_id: String) -> Cmd<()> {
    if let Some(conn) = state.databases.remove(&connection_id) {
        let mut c = conn.lock().await;
        let had_tx = c.in_transaction;
        c.close().await;
        if had_tx {
            state.store.audit("db.rollback", &c.profile.name, "ok", "open transaction rolled back on disconnect");
        }
    }
    Ok(())
}
#[tauri::command]
async fn db_databases(state: State<'_, AppState>, connection_id: String) -> Cmd<Vec<String>> {
    state.databases.get(&connection_id)?.lock().await.databases().await
}
#[tauri::command]
async fn db_tables(state: State<'_, AppState>, connection_id: String, database: String) -> Cmd<database::QueryResult> {
    state.databases.get(&connection_id)?.lock().await.tables(&database).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SchemaResult {
    columns: database::QueryResult,
    create_statement: String,
}

#[tauri::command]
async fn db_schema(state: State<'_, AppState>, connection_id: String, database: String, table: String) -> Cmd<SchemaResult> {
    let (columns, create_statement) = state.databases.get(&connection_id)?.lock().await.schema(&database, &table).await?;
    Ok(SchemaResult { columns, create_statement })
}
#[tauri::command]
async fn db_table_meta(state: State<'_, AppState>, connection_id: String, database: String, table: String) -> Cmd<database::TableMeta> {
    state.databases.get(&connection_id)?.lock().await.table_meta(&database, &table).await
}
#[tauri::command]
async fn db_browse(state: State<'_, AppState>, connection_id: String, database: String, table: String, limit: u32, offset: u64) -> Cmd<database::QueryResult> {
    state.databases.get(&connection_id)?.lock().await.browse(&database, &table, limit, offset).await
}
#[tauri::command]
async fn classify_sql(sql: String) -> Cmd<database::SqlAssessment> {
    database::assess_sql(&sql)
}
#[tauri::command]
async fn db_state(state: State<'_, AppState>, connection_id: String) -> Cmd<database::ConnectionState> {
    Ok(state.databases.get(&connection_id)?.lock().await.state(&connection_id))
}

fn db_env(state: &AppState, profile: &DatabaseProfile) -> String {
    profile.server_profile_id.as_ref().and_then(|id| state.store.profile(id).ok()).map(|p| p.environment).unwrap_or_else(|| "local".into())
}

/// Write mode must be enabled explicitly per connection (production confirmation is enforced in the UI with
/// typed confirmation; the backend requires `confirmed` and records the change).
#[tauri::command]
async fn db_set_write_mode(state: State<'_, AppState>, connection_id: String, enabled: bool, confirmed: bool) -> Cmd<database::ConnectionState> {
    if enabled && !confirmed {
        return Err(AppError::new("confirmation_required", "Enabling write mode requires explicit confirmation."));
    }
    let conn = state.databases.get(&connection_id)?;
    let mut c = conn.lock().await;
    let r = c.set_write_mode(enabled).await;
    let env = db_env(&state, &c.profile);
    state.store.audit("db.write_mode", &c.profile.name, match &r { Ok(_) => "ok", Err(e) => e.code.as_str() }, &format!("enabled={enabled} environment={env}"));
    r?;
    Ok(c.state(&connection_id))
}

#[tauri::command]
async fn db_transaction(state: State<'_, AppState>, connection_id: String, action: String) -> Cmd<database::ConnectionState> {
    let conn = state.databases.get(&connection_id)?;
    let mut c = conn.lock().await;
    let r: AppResult<String> = match action.as_str() {
        "begin" => c.begin().await.map(|_| "begin".to_string()),
        "commit" => c.commit().await.map(|n| format!("committed {n} statement(s)")),
        "rollback" => c.rollback().await.map(|n| format!("rolled back {n} statement(s)")),
        _ => Err(AppError::invalid("Unknown transaction action.")),
    };
    state.store.audit(&format!("db.{action}"), &c.profile.name, match &r { Ok(_) => "ok", Err(e) => e.code.as_str() }, r.as_ref().map(|s| s.as_str()).unwrap_or(""));
    r?;
    Ok(c.state(&connection_id))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplyResult {
    results: Vec<database::ChangeResult>,
    state: database::ConnectionState,
}

/// Applies grid edits (parameterized, keyed by PK/unique key) inside a transaction left open for commit/rollback.
/// Values are never written to the audit log — only the parameterized statements.
#[tauri::command]
async fn db_apply_changes(state: State<'_, AppState>, connection_id: String, database: String, table: String, changes: Vec<database::RowChange>, confirmed: bool) -> Cmd<ApplyResult> {
    if !confirmed {
        return Err(AppError::new("confirmation_required", "Review and confirm the pending changes first."));
    }
    let conn = state.databases.get(&connection_id)?;
    let mut c = conn.lock().await;
    let r = c.apply_changes(&database, &table, &changes).await;
    let target = format!("{} {database}.{table}", c.profile.name);
    match &r {
        Ok(res) => state.store.audit("db.apply_changes", &target, "ok", &res.iter().map(|x| format!("{} [{} row]", x.statement, x.affected_rows)).collect::<Vec<_>>().join("; ")),
        Err(e) => state.store.audit("db.apply_changes", &target, &e.code, &e.message),
    }
    let results = r?;
    Ok(ApplyResult { results, state: c.state(&connection_id) })
}

#[tauri::command]
async fn db_preview_row(state: State<'_, AppState>, connection_id: String, database: String, table: String, key: std::collections::BTreeMap<String, serde_json::Value>) -> Cmd<database::QueryResult> {
    state.databases.get(&connection_id)?.lock().await.preview_row(&database, &table, &key).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct QueryOutcome {
    result: database::QueryResult,
    state: database::ConnectionState,
}

#[tauri::command]
async fn db_query(state: State<'_, AppState>, connection_id: String, sql: String, confirmed: bool, allow_unrestricted: bool) -> Cmd<QueryOutcome> {
    let conn = state.databases.get(&connection_id)?;
    let mut conn = conn.lock().await;
    let profile_id = conn.profile.id.clone();
    let result = conn.query(&sql, confirmed, allow_unrestricted, 5000).await;
    let settings = state.store.settings().unwrap_or_default();
    if settings.save_query_history && result.is_ok() {
        let _ = state.store.add_query_history(&profile_id, &sql);
    }
    match &result {
        Ok(r) if r.risk != database::SqlRisk::Read => {
            state.store.audit("db.query", &conn.profile.name, "ok", &format!("[{:?}] {} ({} rows affected, in_transaction={})", r.risk, storage::redact_sql(&sql), r.affected_rows, conn.in_transaction))
        }
        Err(e) if e.code != "confirmation_required" && e.code != "unrestricted_refused" && database::classify_sql(&sql).map(|r| r != database::SqlRisk::Read).unwrap_or(false) => {
            state.store.audit("db.query", &conn.profile.name, &e.code, &storage::redact_sql(&sql))
        }
        _ => {}
    }
    Ok(QueryOutcome { result: result?, state: conn.state(&connection_id) })
}
#[tauri::command]
async fn db_history(state: State<'_, AppState>, profile_id: String) -> Cmd<Vec<storage::QueryHistoryEntry>> {
    state.store.query_history(&profile_id)
}
#[tauri::command]
async fn db_clear_history(state: State<'_, AppState>) -> Cmd<()> {
    state.store.clear_query_history()
}
/// Exports a result grid (or any table data the renderer holds) as CSV via the native Save dialog.
#[tauri::command]
async fn export_table_csv(app: tauri::AppHandle, state: State<'_, AppState>, columns: Vec<String>, rows: Vec<Vec<serde_json::Value>>, default_name: String) -> Cmd<Option<String>> {
    let Some(path) = export::choose_path(&app, &format!("{}.csv", export::safe_file_name(&default_name, "export")), ("CSV", &["csv"])).await? else { return Ok(None) };
    let header: Vec<&str> = columns.iter().map(|s| s.as_str()).collect();
    let mut csv = export::CsvFile::create(path, &header)?;
    for row in &rows {
        csv.row(&row.iter().map(export::json_cell).collect::<Vec<_>>())?;
    }
    let (path, n) = csv.finish()?;
    state.store.audit("export.csv", &export::safe_file_name(&default_name, "export"), "ok", &format!("{n} rows"));
    Ok(Some(path.to_string_lossy().into_owned()))
}

// ------------------------------------------------------------------------------------------------
// Settings, AI, audit

#[tauri::command]
async fn get_settings(state: State<'_, AppState>) -> Cmd<AppSettings> {
    state.store.settings()
}
/// Saves general settings. AI providers are managed by the dedicated ai_* commands; provider data in this
/// payload is ignored so a stale UI cannot overwrite them.
#[tauri::command]
async fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Cmd<()> {
    let mut current = state.store.settings()?;
    current.ai_enabled = settings.ai_enabled;
    current.verify_transfers = settings.verify_transfers;
    current.save_query_history = settings.save_query_history;
    if !matches!(settings.theme.as_str(), "light" | "dark" | "system") {
        return Err(AppError::invalid("Theme must be light, dark or system."));
    }
    current.theme = settings.theme.clone();
    state.store.save_settings(&current)?;
    state.store.audit("settings.save", "app", "ok", &format!("ai_enabled={} verify_transfers={} query_history={}", current.ai_enabled, current.verify_transfers, current.save_query_history));
    Ok(())
}

/// Migrates the legacy single Anthropic configuration (key stored under owner "ai") into a provider entry.
fn migrate_ai(store: &Store) -> AppResult<AppSettings> {
    let mut s = store.settings()?;
    if s.ai_providers.is_empty() && (credentials::exists("ai", "ai-api-key").unwrap_or(false) || s.ai_enabled) {
        s.ai_providers.push(ai::ProviderConfig {
            id: "ai".into(),
            name: "Anthropic".into(),
            kind: ai::ProviderKind::Anthropic,
            endpoint: None,
            model: if s.ai_model.is_empty() { "claude-opus-5-5".into() } else { s.ai_model.clone() },
            enabled: true,
            max_tokens: 4096,
            timeout_secs: 180,
            temperature: None,
        });
        s.ai_active_provider = Some("ai".into());
        store.save_settings(&s)?;
    }
    Ok(s)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProvidersView {
    enabled: bool,
    providers: Vec<ai::ProviderConfig>,
    active: Option<String>,
    /// provider id -> whether an API key is stored (never the key itself)
    keys: std::collections::BTreeMap<String, bool>,
}

#[tauri::command]
async fn ai_providers(state: State<'_, AppState>) -> Cmd<ProvidersView> {
    let s = migrate_ai(&state.store)?;
    let keys = s.ai_providers.iter().map(|p| (p.id.clone(), credentials::exists(&p.id, "ai-api-key").unwrap_or(false))).collect();
    Ok(ProvidersView { enabled: s.ai_enabled, active: s.ai_active_provider.clone(), providers: s.ai_providers, keys })
}

#[tauri::command]
async fn ai_save_provider(state: State<'_, AppState>, provider: ai::ProviderConfig, api_key: Option<String>) -> Cmd<ai::ProviderConfig> {
    let mut provider = provider;
    if provider.id.is_empty() {
        provider.id = storage::new_id("aip");
    }
    if !storage::is_safe_id(&provider.id) {
        return Err(AppError::invalid("Invalid provider id."));
    }
    ai::validate(&provider)?;
    let mut s = migrate_ai(&state.store)?;
    if let Some(k) = api_key.filter(|k| !k.trim().is_empty()) {
        credentials::store(&provider.id, "ai-api-key", k.trim())?;
    }
    match s.ai_providers.iter_mut().find(|p| p.id == provider.id) {
        Some(existing) => *existing = provider.clone(),
        None => s.ai_providers.push(provider.clone()),
    }
    if s.ai_active_provider.is_none() {
        s.ai_active_provider = Some(provider.id.clone());
    }
    state.store.save_settings(&s)?;
    state.store.audit("ai.provider.save", &provider.name, "ok", &format!("{:?} model={} endpoint={}", provider.kind, provider.model, provider.endpoint.clone().unwrap_or_default()));
    Ok(provider)
}

#[tauri::command]
async fn ai_delete_provider(state: State<'_, AppState>, provider_id: String) -> Cmd<()> {
    let mut s = migrate_ai(&state.store)?;
    s.ai_providers.retain(|p| p.id != provider_id);
    if s.ai_active_provider.as_deref() == Some(provider_id.as_str()) {
        s.ai_active_provider = s.ai_providers.first().map(|p| p.id.clone());
    }
    state.store.save_settings(&s)?;
    let _ = credentials::delete(&provider_id, "ai-api-key");
    state.store.audit("ai.provider.delete", &provider_id, "ok", "API key removed from Credential Manager");
    Ok(())
}

#[tauri::command]
async fn ai_set_active_provider(state: State<'_, AppState>, provider_id: String) -> Cmd<()> {
    let mut s = migrate_ai(&state.store)?;
    if !s.ai_providers.iter().any(|p| p.id == provider_id) {
        return Err(AppError::not_found("Provider not found."));
    }
    s.ai_active_provider = Some(provider_id);
    state.store.save_settings(&s)
}

fn provider(state: &AppState, provider_id: &str) -> AppResult<(ai::ProviderConfig, Option<String>)> {
    let s = migrate_ai(&state.store)?;
    let p = s.ai_providers.into_iter().find(|p| p.id == provider_id).ok_or_else(|| AppError::not_found("Provider not found."))?;
    let key = credentials::get(&p.id, "ai-api-key")?;
    Ok((p, key))
}

/// Real connection test using the configured credentials: lists models (no generation, no token cost).
#[tauri::command]
async fn ai_test_provider(state: State<'_, AppState>, provider_id: String) -> Cmd<Vec<String>> {
    let (p, key) = provider(&state, &provider_id)?;
    let r = ai::list_models(&p, key.as_deref()).await;
    state.store.audit("ai.provider.test", &p.name, match &r { Ok(_) => "ok", Err(e) => e.code.as_str() }, &match &r { Ok(m) => format!("{} model(s) listed", m.len()), Err(e) => e.message.clone() });
    r
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AiPreview {
    provider_name: String,
    kind: ai::ProviderKind,
    model: String,
    endpoint: String,
    content: String,
}

/// Returns exactly what will be transmitted for the next user turn (after redaction).
#[tauri::command]
async fn ai_preview(state: State<'_, AppState>, provider_id: String, message: String, context: Vec<ai::ContextItem>) -> Cmd<AiPreview> {
    let (p, _) = provider(&state, &provider_id)?;
    let endpoint = ai::validate(&p)?;
    Ok(AiPreview { provider_name: p.name, kind: p.kind, model: p.model, endpoint, content: ai::user_content(&message, &context) })
}

#[tauri::command]
async fn ai_chat(state: State<'_, AppState>, provider_id: String, history: Vec<ai::ChatMessage>, context: Vec<ai::ContextItem>) -> Cmd<ai::AiReply> {
    let settings = state.store.settings()?;
    if !settings.ai_enabled {
        return Err(AppError::new("ai_disabled", "The AI assistant is disabled. Enable it in Settings."));
    }
    let (p, key) = provider(&state, &provider_id)?;
    if !p.enabled {
        return Err(AppError::new("ai_disabled", format!("{} is disabled in Settings.", p.name)));
    }
    state.store.audit(
        "ai.request",
        &format!("{} ({})", p.name, p.model),
        "sent",
        &format!("{} message(s), {} context item(s): {}", history.len(), context.len(), context.iter().map(|c| c.label.as_str()).collect::<Vec<_>>().join(", ")),
    );
    ai::send(&p, key.as_deref(), &history, &context).await
}

#[tauri::command]
async fn ai_conversations(state: State<'_, AppState>) -> Cmd<Vec<storage::Conversation>> {
    state.store.conversations()
}
#[tauri::command]
async fn ai_save_conversation(state: State<'_, AppState>, conversation: storage::Conversation) -> Cmd<storage::Conversation> {
    state.store.save_conversation(conversation)
}
#[tauri::command]
async fn ai_delete_conversation(state: State<'_, AppState>, conversation_id: String) -> Cmd<()> {
    state.store.delete_conversation(&conversation_id)
}
#[tauri::command]
async fn audit_log(state: State<'_, AppState>, limit: usize) -> Cmd<Vec<AuditRecord>> {
    state.store.audit_records(limit.min(5000))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditPage {
    records: Vec<AuditRecord>,
    total: usize,
    actions: Vec<String>,
}

#[tauri::command]
async fn audit_query(state: State<'_, AppState>, filter: storage::AuditFilter, offset: usize, limit: usize) -> Cmd<AuditPage> {
    let (records, total, actions) = state.store.audit_query(&filter, offset, limit)?;
    Ok(AuditPage { records, total, actions })
}

/// Streams matching audit records (already redacted at write time) into a CSV chosen in the Save dialog.
#[tauri::command]
async fn audit_export_csv(app: tauri::AppHandle, state: State<'_, AppState>, filter: storage::AuditFilter) -> Cmd<Option<String>> {
    let name = format!("serverpilot-audit-{}.csv", metrics::iso_utc(storage::now_secs()).replace(':', ""));
    let Some(path) = export::choose_path(&app, &name, ("CSV", &["csv"])).await? else { return Ok(None) };
    let mut csv = export::CsvFile::create(path, &["timestamp_utc", "unix_time", "action", "target", "outcome", "details"])?;
    let mut err = None;
    state.store.audit_for_each(&filter, |r| {
        if let Err(e) = csv.row(&[metrics::iso_utc(r.timestamp), r.timestamp.to_string(), r.action, r.target, r.outcome, r.detail]) {
            err = Some(e);
            return Ok(false);
        }
        Ok(true)
    })?;
    if let Some(e) = err {
        return Err(e);
    }
    let (path, rows) = csv.finish()?;
    state.store.audit("export.audit", "audit log", "ok", &format!("{rows} record(s); filter={}", serde_json::to_string(&filter).unwrap_or_default()));
    Ok(Some(path.to_string_lossy().into_owned()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    display_name: String,
    version: String,
    git_commit: String,
    build_timestamp: u64,
    channel: String,
    platform: String,
    arch: String,
    identifier: String,
    data_dir: String,
    active_transfers: usize,
    open_terminals: usize,
}
#[tauri::command]
async fn app_info(app: tauri::AppHandle, state: State<'_, AppState>) -> Cmd<AppInfo> {
    Ok(AppInfo {
        display_name: app.package_info().name.clone(),
        version: build_info::VERSION.into(),
        git_commit: build_info::GIT_COMMIT.into(),
        build_timestamp: build_info::BUILD_TIMESTAMP.parse().unwrap_or(0),
        channel: build_info::CHANNEL.into(),
        platform: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        identifier: app.config().identifier.clone(),
        data_dir: state.store.dir().to_string_lossy().into_owned(),
        active_transfers: state.transfers.active_count(),
        open_terminals: state.terminals.count(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagInfo {
    log_dir: String,
    files: Vec<diag::LogFile>,
    previous_session: diag::PreviousSession,
}
#[tauri::command]
async fn diag_info() -> Cmd<DiagInfo> {
    Ok(DiagInfo {
        log_dir: diag::log_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default(),
        files: diag::files(),
        previous_session: diag::previous_session(),
    })
}
/// Opens the log folder in Windows Explorer (fixed path from the backend; nothing from the renderer).
#[tauri::command]
async fn diag_open_folder() -> Cmd<()> {
    let dir = diag::log_dir().ok_or_else(|| AppError::internal("Logging is not initialised."))?;
    std::process::Command::new("explorer").arg(&dir).spawn().map_err(|e| AppError::internal(format!("Cannot open Explorer: {e}")))?;
    Ok(())
}
/// Writes a redacted diagnostic bundle (build info, previous-session outcome, log tail; no profiles,
/// credentials, audit details or server data) to a file chosen in the Save dialog.
#[tauri::command]
async fn diag_export_bundle(app: tauri::AppHandle, state: State<'_, AppState>) -> Cmd<Option<String>> {
    let profiles = state.store.profiles().map(|p| p.len()).unwrap_or(0);
    let extra = [
        ("display name", app.package_info().name.clone()),
        ("identifier", app.config().identifier.clone()),
        ("server profiles (count only)", profiles.to_string()),
        ("open sessions", state.sessions.list().len().to_string()),
        ("open terminals", state.terminals.count().to_string()),
        ("active transfers", state.transfers.active_count().to_string()),
    ];
    let text = diag::bundle(&extra);
    let name = format!("serverpilot-diagnostics-{}.txt", metrics::iso_utc(storage::now_secs()).replace(':', ""));
    let Some(path) = export::choose_path(&app, &name, ("Text", &["txt"])).await? else { return Ok(None) };
    export::write_file(&path, text.as_bytes())?;
    diag::info("app", "diagnostic bundle exported");
    Ok(Some(path.to_string_lossy().into_owned()))
}

// ------------------------------------------------------------------------------------------------
// Web Traffic & Health Monitoring (read-only)

use webmon::config::MonitorConfig;
use webmon::remote::{Remote, SshRemote};

fn webmon_sudo_password(store: &Store, profile_id: &str, allow: bool) -> AppResult<Option<String>> {
    if !allow {
        return Ok(None);
    }
    let profile = store.profile(profile_id)?;
    if let Some(p) = credentials::get(&profile.id, "sudo-password")? {
        return Ok(Some(p));
    }
    if profile.auth_method != "password" {
        return Ok(None);
    }
    credentials::get(&profile.id, "password")
}

fn webmon_remote_for_session(state: &AppState, session_id: &str, use_sudo: bool, use_stored: bool) -> AppResult<SshRemote> {
    let session = state.sessions.get(session_id)?;
    let sudo_password = if use_sudo { webmon_sudo_password(&state.store, &session.info.profile_id, use_stored)? } else { None };
    Ok(SshRemote { session, sudo: use_sudo, sudo_password })
}

fn webmon_factory(state: &AppState, c: &MonitorConfig) -> AppResult<webmon::collector::RemoteFactory> {
    let sessions = state.sessions.clone();
    let profile = c.profile_id.clone();
    let sudo = c.use_sudo;
    let password = if sudo { webmon_sudo_password(&state.store, &profile, c.use_stored_password_for_sudo)? } else { None };
    Ok(Arc::new(move || sessions.for_profile(&profile).map(|s| Arc::new(SshRemote { session: s, sudo, sudo_password: password.clone() }) as Arc<dyn Remote>)))
}

fn now_i64() -> i64 {
    storage::now_secs() as i64
}

#[tauri::command]
async fn webmon_templates() -> Cmd<Vec<webmon::config::Template>> {
    Ok(webmon::config::templates())
}

#[tauri::command]
async fn webmon_configs(state: State<'_, AppState>, profile_id: Option<String>) -> Cmd<Vec<MonitorConfig>> {
    match profile_id {
        Some(p) => state.webmon_configs.for_profile(&p),
        None => state.webmon_configs.all(),
    }
}

#[tauri::command]
async fn webmon_new_config(state: State<'_, AppState>, profile_id: String, template: String) -> Cmd<MonitorConfig> {
    let profile = state.store.profile(&profile_id)?;
    webmon::config::from_template(&template, &profile.id, &profile.host)
}

#[tauri::command]
async fn webmon_save_config(state: State<'_, AppState>, config: MonitorConfig) -> Cmd<MonitorConfig> {
    state.store.profile(&config.profile_id)?;
    let saved = state.webmon_configs.save(config)?;
    state.store.audit("webmon.config.save", &saved.name, "ok", &format!("{} sources, profile {}", saved.sources.len(), saved.profile_id));
    Ok(saved)
}

#[tauri::command]
async fn webmon_delete_config(state: State<'_, AppState>, monitor_id: String, delete_history: bool) -> Cmd<()> {
    let c = state.webmon_configs.get(&monitor_id)?;
    state.collectors.stop(&monitor_id).await;
    state.webmon_configs.delete(&monitor_id)?;
    if delete_history {
        state.collectors.history.delete_monitor(&monitor_id)?;
    }
    state.store.audit("webmon.config.delete", &c.name, "ok", if delete_history { "history deleted" } else { "history kept" });
    Ok(())
}

/// Read-only discovery over the session. Optional sudo is explicit (never silent escalation).
#[tauri::command]
async fn webmon_discover(state: State<'_, AppState>, session_id: String, use_sudo: bool, use_stored_password_for_sudo: bool) -> Cmd<webmon::discover::Discovery> {
    let remote = webmon_remote_for_session(&state, &session_id, use_sudo, use_stored_password_for_sudo)?;
    let profile = state.store.profile(&remote.session.info.profile_id)?;
    diag::info("webmon", &format!("discovery session={session_id} sudo={use_sudo}"));
    let d = webmon::discover::discover(&remote, &profile.id, &profile.host).await;
    state.store.audit("webmon.discover", &state.session_target(&session_id), if d.is_ok() { "ok" } else { "error" }, if use_sudo { "read-only, sudo" } else { "read-only" });
    d
}

#[tauri::command]
async fn webmon_test_config(state: State<'_, AppState>, session_id: String, config: MonitorConfig) -> Cmd<webmon::discover::ConfigTest> {
    let config = webmon::config::validate(config)?;
    let remote = webmon_remote_for_session(&state, &session_id, config.use_sudo, config.use_stored_password_for_sudo)?;
    webmon::discover::test_config(&remote, &config, now_i64()).await
}

#[tauri::command]
async fn webmon_start(app: tauri::AppHandle, state: State<'_, AppState>, monitor_id: String) -> Cmd<webmon::collector::MonitorStatus> {
    let c = state.webmon_configs.get(&monitor_id)?;
    if state.sessions.for_profile(&c.profile_id).is_none() {
        return Err(AppError::new("not_connected", "Connect to this server first; monitoring runs over its SSH session."));
    }
    let factory = webmon_factory(&state, &c)?;
    let started = state.collectors.start(c.clone(), factory, emitter(&app))?;
    if started {
        state.store.audit("webmon.start", &c.name, "ok", &format!("interval {}s", c.limits.interval_secs));
    }
    state.collectors.with_live(&monitor_id, |l| l.status(now_i64()))
}

#[tauri::command]
async fn webmon_stop(state: State<'_, AppState>, monitor_id: String) -> Cmd<bool> {
    let stopped = state.collectors.stop(&monitor_id).await;
    if stopped {
        state.store.audit("webmon.stop", &monitor_id, "ok", "");
    }
    Ok(stopped)
}

#[tauri::command]
async fn webmon_statuses(state: State<'_, AppState>) -> Cmd<Vec<webmon::collector::MonitorStatus>> {
    let now = now_i64();
    Ok(state.collectors.running_ids().iter().filter_map(|id| state.collectors.with_live(id, |l| l.status(now)).ok()).collect())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LiveView {
    status: webmon::collector::MonitorStatus,
    summary: webmon::aggregate::Summary,
    health: Vec<webmon::health::HealthSample>,
    errors: Vec<webmon::aggregate::StoredError>,
    alerts: Vec<webmon::alerts::Alert>,
    events: Vec<webmon::history::HistoryEvent>,
    server_now: i64,
    window_secs: i64,
}

#[tauri::command]
async fn webmon_live(state: State<'_, AppState>, monitor_id: String, window_secs: i64, vhost: Option<String>) -> Cmd<LiveView> {
    let now = now_i64();
    let window = window_secs.clamp(60, 3 * 3600);
    state.collectors.with_live(&monitor_id, |l| {
        let server_now = now + l.clock_skew;
        let from = server_now - window + 1;
        LiveView {
            status: l.status(now),
            summary: l.agg.summary(from, server_now, vhost.as_deref().filter(|v| !v.is_empty()), 25),
            health: l.health_since(now - window.max(900)),
            errors: l.agg.errors.iter().rev().filter(|e| e.rec.ts >= from).take(100).cloned().collect(),
            alerts: l.alerts.alerts.iter().rev().take(50).cloned().collect(),
            events: l.events.iter().rev().take(50).cloned().collect(),
            server_now,
            window_secs: window,
        }
    })
}

fn label_rules(c: &MonitorConfig) -> webmon::aggregate::LabelRules {
    webmon::aggregate::LabelRules { ip_share_warn: c.thresholds.ip_share_warn, not_found_warn: c.thresholds.not_found_per_ip_warn }
}

#[tauri::command]
async fn webmon_investigate(state: State<'_, AppState>, monitor_id: String, filter: webmon::aggregate::RecordFilter, limit: usize) -> Cmd<webmon::aggregate::IpInvestigation> {
    let f = filter.compile().map_err(AppError::invalid)?;
    state.collectors.with_live(&monitor_id, |l| webmon::aggregate::investigate(l.agg.records.iter(), &f, &label_rules(&l.config), limit.clamp(1, 2000), l.agg.records_cap))
}

#[tauri::command]
async fn webmon_ip_detail(state: State<'_, AppState>, monitor_id: String, ip: String, filter: webmon::aggregate::RecordFilter) -> Cmd<webmon::aggregate::IpDetail> {
    let f = filter.compile().map_err(AppError::invalid)?;
    state.collectors.with_live(&monitor_id, |l| webmon::aggregate::ip_detail(l.agg.records.iter(), &ip, &f, &label_rules(&l.config)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestPage {
    records: Vec<webmon::aggregate::StoredRecord>,
    matched: u64,
    scanned: u64,
    ring_oldest: Option<i64>,
}

#[tauri::command]
async fn webmon_requests(state: State<'_, AppState>, monitor_id: String, filter: webmon::aggregate::RecordFilter, limit: usize) -> Cmd<RequestPage> {
    let f = filter.compile().map_err(AppError::invalid)?;
    state.collectors.with_live(&monitor_id, |l| {
        let mut matched = 0u64;
        let mut records = vec![];
        for r in l.agg.records.iter().rev() {
            if f.matches(r) {
                matched += 1;
                if records.len() < limit.clamp(1, 5000) {
                    records.push(r.clone());
                }
            }
        }
        RequestPage { records, matched, scanned: l.agg.records.len() as u64, ring_oldest: l.agg.records.front().map(|r| r.rec.ts) }
    })
}

#[tauri::command]
async fn webmon_diagnose(state: State<'_, AppState>, monitor_id: String) -> Cmd<webmon::diagnose::Diagnosis> {
    let now = now_i64();
    state.collectors.with_live(&monitor_id, |l| {
        let sn = now + l.clock_skew;
        let recent = l.agg.summary(sn - 300, sn, None, 10);
        let baseline = l.agg.summary(sn - 3900, sn - 301, None, 5);
        let baseline_minutes = l.agg.buckets.keys().map(|(m, _)| *m).filter(|m| *m >= sn - 3900 && *m < sn - 300).collect::<std::collections::BTreeSet<_>>().len() as u64;
        let health: Vec<_> = l.health.iter().rev().take(10).rev().cloned().collect();
        let has_duration = l.config.sources.iter().filter(|s| s.role == webmon::config::SourceRole::Primary).any(|s| webmon::parse::CompiledFormat::compile(s.format_kind, &s.format).map(|f| f.has_duration).unwrap_or(false));
        webmon::diagnose::diagnose(&webmon::diagnose::DiagnosisInput {
            now,
            ssh_connected: l.ssh_connected,
            health: &health,
            recent: &recent,
            baseline: &baseline,
            baseline_minutes,
            sources: &l.sources,
            thresholds: &l.config.thresholds,
            has_duration_field: has_duration,
            status_enabled: l.config.status.enabled,
            probe_enabled: l.config.probe.enabled,
            external_configured: l.config.external_probe_url.is_some(),
            service_configured: !l.config.service_name.is_empty(),
            tcp_ports: &l.config.limits.tcp_ports,
        })
    })
}

#[tauri::command]
async fn webmon_history(state: State<'_, AppState>, monitor_id: String, from: i64, to: i64, vhost: Option<String>) -> Cmd<webmon::history::HistoryResult> {
    if to < from || to - from > 366 * 86400 {
        return Err(AppError::invalid("Invalid time range."));
    }
    state.webmon_configs.get(&monitor_id)?;
    Ok(state.collectors.history.query(&monitor_id, from, to, vhost.as_deref().filter(|v| !v.is_empty()), 25))
}

#[tauri::command]
async fn webmon_alerts(state: State<'_, AppState>, monitor_id: String) -> Cmd<Vec<webmon::alerts::Alert>> {
    match state.collectors.with_live(&monitor_id, |l| l.alerts.alerts.clone()) {
        Ok(a) => Ok(a),
        Err(_) => Ok(state.collectors.history.load_alerts(&monitor_id)),
    }
}

#[tauri::command]
async fn webmon_ack_alert(state: State<'_, AppState>, monitor_id: String, alert_id: String) -> Cmd<()> {
    let now = now_i64();
    let history = state.collectors.history.clone();
    let live = state.collectors.with_live(&monitor_id, |l| {
        let ok = l.alerts.acknowledge(&alert_id, now);
        if ok {
            let _ = history.save_alerts(&monitor_id, &l.alerts.alerts);
        }
        ok
    });
    if live.is_err() {
        let mut alerts = history.load_alerts(&monitor_id);
        if let Some(a) = alerts.iter_mut().find(|a| a.id == alert_id) {
            a.acknowledged = true;
            a.acknowledged_ts = Some(now);
        }
        history.save_alerts(&monitor_id, &alerts)?;
    }
    state.store.audit("webmon.alert.ack", &monitor_id, "ok", &alert_id);
    Ok(())
}

#[tauri::command]
async fn webmon_usage(state: State<'_, AppState>, monitor_id: String) -> Cmd<webmon::history::StorageUsage> {
    Ok(state.collectors.history.usage(&monitor_id))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebExportRequest {
    kind: String, // requests | ips | history | alerts
    #[serde(default)]
    filter: webmon::aggregate::RecordFilter,
    #[serde(default)]
    from: Option<i64>,
    #[serde(default)]
    to: Option<i64>,
    #[serde(default)]
    vhost: Option<String>,
}

#[tauri::command]
async fn webmon_export_csv(app: tauri::AppHandle, state: State<'_, AppState>, monitor_id: String, request: WebExportRequest) -> Cmd<Option<String>> {
    let c = state.webmon_configs.get(&monitor_id)?;
    let profile = state.store.profile(&c.profile_id)?;
    let server = format!("{}@{}:{}", profile.username, profile.host, profile.port);
    let now = now_i64();
    let fmt_range = |a: Option<i64>, b: Option<i64>| format!("{} .. {}", a.map(|t| metrics::iso_utc(t.max(0) as u64)).unwrap_or_else(|| "start of data".into()), b.map(|t| metrics::iso_utc(t.max(0) as u64)).unwrap_or_else(|| "now".into()));
    let (body, name) = match request.kind.as_str() {
        "requests" | "ips" => {
            let f = request.filter.compile().map_err(AppError::invalid)?;
            let (text, n) = state.collectors.with_live(&monitor_id, |l| {
                let meta = webmon::export::Meta {
                    server: &server,
                    monitor: &c.name,
                    window: fmt_range(request.filter.from, request.filter.to),
                    completeness: format!("SAMPLED: in-memory ring of the most recent {} records (oldest {}); older requests exist only as per-minute aggregates", l.agg.records_cap, l.agg.records.front().map(|r| metrics::iso_utc(r.rec.ts.max(0) as u64)).unwrap_or_default()),
                };
                if request.kind == "requests" {
                    let recs: Vec<&webmon::aggregate::StoredRecord> = l.agg.records.iter().filter(|r| f.matches(r)).collect();
                    (webmon::export::requests_csv(&meta, &recs), recs.len())
                } else {
                    let inv = webmon::aggregate::investigate(l.agg.records.iter(), &f, &label_rules(&l.config), 5000, l.agg.records_cap);
                    (webmon::export::ips_csv(&meta, &inv), inv.rows.len())
                }
            })?;
            let _ = n;
            (text, format!("web-{}-{}.csv", request.kind, now))
        }
        "history" => {
            let (from, to) = (request.from.unwrap_or(now - 86400), request.to.unwrap_or(now));
            let h = state.collectors.history.query(&monitor_id, from, to, request.vhost.as_deref().filter(|v| !v.is_empty()), 25);
            let meta = webmon::export::Meta { server: &server, monitor: &c.name, window: fmt_range(Some(from), Some(to)), completeness: format!("{} recorded minutes, {} gap interval(s); minutes flagged partial may be incomplete", h.minutes_recorded, h.gaps.len()) };
            (webmon::export::series_csv(&meta, &h.summary, &h.gaps), format!("web-traffic-history-{now}.csv"))
        }
        "alerts" => {
            let alerts = match state.collectors.with_live(&monitor_id, |l| l.alerts.alerts.clone()) {
                Ok(a) => a,
                Err(_) => state.collectors.history.load_alerts(&monitor_id),
            };
            let meta = webmon::export::Meta { server: &server, monitor: &c.name, window: "all retained alerts".into(), completeness: "complete alert history (max 1000 entries)".into() };
            (webmon::export::alerts_csv(&meta, &alerts), format!("web-alerts-{now}.csv"))
        }
        _ => return Err(AppError::invalid("Unknown export kind.")),
    };
    let Some(path) = export::choose_path(&app, &name, ("CSV", &["csv"])).await? else { return Ok(None) };
    export::write_file(&path, body.as_bytes())?;
    state.store.audit("webmon.export", &c.name, "ok", &request.kind);
    Ok(Some(path.to_string_lossy().into_owned()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let store = Store::open_default().expect("ServerPilot Studio cannot open its local data folder");
    diag::init(store.dir());
    tauri::Builder::default()
        .manage(AppState::new(store))
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(tauri_plugin_log::Builder::default().level(log::LevelFilter::Info).build())?;
            }
            app.handle().plugin(tauri_plugin_dialog::init())?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_profiles,
            save_profile,
            delete_profile,
            credential_status,
            forget_credential,
            pending_host_trust,
            approve_pending_host_trust,
            cancel_pending_host_trust,
            list_known_hosts,
            forget_known_host,
            connect_profile,
            disconnect_session,
            list_sessions,
            open_ssh_terminal,
            write_ssh_terminal,
            resize_ssh_terminal,
            close_ssh_terminal,
            sftp_home,
            sftp_list,
            sftp_mkdir,
            sftp_rename,
            sftp_delete,
            sftp_chmod,
            transfer_conflicts,
            start_transfer,
            cancel_transfer,
            local_tree,
            remote_tree,
            prepare_folder_transfer,
            local_list,
            local_home,
            server_dashboard,
            metrics_start,
            metrics_stop,
            metrics_status,
            metrics_history,
            export_metrics_snapshot_csv,
            export_metrics_history_csv,
            save_export,
            list_services,
            service_status,
            service_action,
            cron_view,
            cron_edit,
            cron_restore,
            cron_backups,
            cron_system,
            cron_export,
            list_logs,
            read_log,
            start_log_follow,
            export_log_lines,
            export_log_server,
            stop_log_follow,
            assess_operation,
            run_approved_command,
            list_db_profiles,
            save_db_profile,
            delete_db_profile,
            db_credential_status,
            db_connect,
            db_disconnect,
            db_databases,
            db_tables,
            db_schema,
            db_browse,
            db_table_meta,
            db_state,
            db_set_write_mode,
            db_transaction,
            db_apply_changes,
            db_preview_row,
            classify_sql,
            db_query,
            db_history,
            db_clear_history,
            export_table_csv,
            get_settings,
            save_settings,
            ai_providers,
            ai_save_provider,
            ai_delete_provider,
            ai_set_active_provider,
            ai_test_provider,
            ai_preview,
            ai_chat,
            ai_conversations,
            ai_save_conversation,
            ai_delete_conversation,
            audit_log,
            audit_query,
            audit_export_csv,
            app_info,
            diag_info,
            diag_open_folder,
            diag_export_bundle,
            webmon_templates,
            webmon_configs,
            webmon_new_config,
            webmon_save_config,
            webmon_delete_config,
            webmon_discover,
            webmon_test_config,
            webmon_start,
            webmon_stop,
            webmon_statuses,
            webmon_live,
            webmon_investigate,
            webmon_ip_detail,
            webmon_requests,
            webmon_diagnose,
            webmon_history,
            webmon_alerts,
            webmon_ack_alert,
            webmon_usage,
            webmon_export_csv
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                diag::shutdown();
                let state = app.state::<AppState>();
                for id in state.collectors.running_ids() {
                    tauri::async_runtime::block_on(async {
                        let _ = tokio::time::timeout(Duration::from_secs(5), state.collectors.stop(&id)).await;
                    });
                }
                // Clean shutdown: close every SSH session so remote shells and channels are released.
                let state = app.state::<AppState>();
                for id in state.sessions.all_ids() {
                    if let Some(session) = state.sessions.remove(&id) {
                        tauri::async_runtime::block_on(async {
                            let _ = tokio::time::timeout(Duration::from_secs(3), ssh::disconnect(&session)).await;
                        });
                    }
                }
            }
        });
}
