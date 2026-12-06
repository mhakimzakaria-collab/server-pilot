//! Integration tests against the isolated Docker fixtures in `tests/ssh-fixture`:
//! - `serverpilot-ssh-fixture`     Alpine OpenSSH + SFTP          127.0.0.1:22222
//! - `serverpilot-mariadb-fixture` MariaDB 10.11                  127.0.0.1:33306 (and `mariadb:3306` via SSH tunnel)
//! - `serverpilot-legacy-fixture`  CentOS 7.9 / OpenSSH 7.4 / SysV 127.0.0.1:22223
//! Every test uses its own temporary known-hosts file, so the user's real pins are never touched.
//! Credentials below are deliberately test-only and exist solely in the fixture definitions.
use crate::admin;
use crate::cron;
use crate::database;
use crate::hostkeys::{HostIdentity, KnownHosts};
use crate::sftp;
use crate::ssh::{self, ConnectTarget, Session, SessionManager, SshAuth};
use crate::storage::DatabaseProfile;
use crate::terminal::{Emit, TerminalManager};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PASSWORD: &str = "serverpilot-test-only-password";

fn target(port: u16) -> ConnectTarget {
    target_as(port, "serverpilot")
}

fn target_as(port: u16, user: &str) -> ConnectTarget {
    ConnectTarget { host: "127.0.0.1".into(), port, username: user.into() }
}

fn temp_hosts() -> (tempfile::TempDir, Arc<KnownHosts>) {
    let dir = tempfile::tempdir().unwrap();
    let kh = Arc::new(KnownHosts::new(dir.path().join("known_hosts.json")));
    (dir, kh)
}

/// Performs the first-use flow (unknown -> explicit approval) and returns an authenticated session.
async fn trusted_session(port: u16) -> (tempfile::TempDir, Arc<Session>) {
    trusted_session_as(port, "serverpilot").await
}

async fn trusted_session_as(port: u16, user: &str) -> (tempfile::TempDir, Arc<Session>) {
    let (dir, kh) = temp_hosts();
    let first = ssh::connect(&target_as(port, user), SshAuth::Password(PASSWORD.into()), kh.clone(), None).await;
    let err = first.err().expect("first connection must not authenticate");
    assert_eq!(err.code, "host_key_unknown", "{err:?}");
    let request_id = err.details.as_ref().and_then(|d| d["requestId"].as_str()).expect("pending request in details").to_string();
    kh.approve(&request_id).unwrap();
    let handle = ssh::connect(&target_as(port, user), SshAuth::Password(PASSWORD.into()), kh, None).await.expect("pinned reconnect");
    let mgr = SessionManager::default();
    mgr.insert("ssh-test".into(), "srv-test", "test", &target_as(port, user), handle).unwrap();
    (dir, mgr.get("ssh-test").unwrap())
}

fn collector() -> (Emit, Arc<Mutex<Vec<(String, serde_json::Value)>>>) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    (Arc::new(move |name: &str, payload: serde_json::Value| sink.lock().unwrap().push((name.to_string(), payload))), events)
}

async fn wait_for(events: &Arc<Mutex<Vec<(String, serde_json::Value)>>>, pred: impl Fn(&str) -> bool, secs: u64) -> String {
    let start = Instant::now();
    loop {
        let text: String = events.lock().unwrap().iter().filter_map(|(_, p)| p["data"].as_str().map(str::to_string)).collect();
        if pred(&text) {
            return text;
        }
        if start.elapsed() > Duration::from_secs(secs) {
            panic!("timed out waiting for output; got: {text:?}");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// SSH security

#[tokio::test]
async fn ssh_unknown_host_requires_explicit_trust_then_authenticates() {
    let (_dir, session) = trusted_session(22222).await;
    let out = ssh::exec(&session.handle, "whoami && pwd && ls -a", None, Duration::from_secs(15), 4096).await.unwrap();
    assert_eq!(out.exit_code, Some(0));
    assert!(out.stdout.starts_with("serverpilot"), "{out:?}");
    ssh::disconnect(&session).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(session.is_closed());
}

#[tokio::test]
async fn ssh_cancelled_trust_never_pins() {
    let (_dir, kh) = temp_hosts();
    let err = ssh::connect(&target(22222), SshAuth::Password(PASSWORD.into()), kh.clone(), None).await.err().unwrap();
    let request_id = err.details.unwrap()["requestId"].as_str().unwrap().to_string();
    kh.cancel(&request_id);
    assert!(kh.approve(&request_id).is_err());
    let again = ssh::connect(&target(22222), SshAuth::Password(PASSWORD.into()), kh.clone(), None).await.err().unwrap();
    assert_eq!(again.code, "host_key_unknown");
    assert!(kh.list().unwrap().is_empty());
}

#[tokio::test]
async fn ssh_host_key_mismatch_is_rejected_and_not_approvable() {
    let (_dir, kh) = temp_hosts();
    kh.pin_for_test("127.0.0.1", 22222, HostIdentity { algorithm: "ssh-ed25519".into(), fingerprint_sha256: "SHA256:forged".into() });
    let err = ssh::connect(&target(22222), SshAuth::Password(PASSWORD.into()), kh.clone(), None).await.err().unwrap();
    assert_eq!(err.code, "host_key_mismatch", "{err:?}");
    assert!(kh.pending_for("127.0.0.1", 22222).unwrap().is_none(), "mismatch must not produce an approvable request");
    let details = err.details.unwrap();
    assert_eq!(details["expected"]["fingerprint_sha256"], "SHA256:forged");
    assert!(details["observed"]["fingerprint_sha256"].as_str().unwrap().starts_with("SHA256:"));
}

#[tokio::test]
async fn ssh_wrong_password_is_rejected() {
    let (_dir, session) = trusted_session(22222).await;
    drop(session);
    let (_d2, kh) = temp_hosts();
    let first = ssh::connect(&target(22222), SshAuth::Password("wrong".into()), kh.clone(), None).await.err().unwrap();
    kh.approve(first.details.unwrap()["requestId"].as_str().unwrap()).unwrap();
    let err = ssh::connect(&target(22222), SshAuth::Password("wrong".into()), kh, None).await.err().unwrap();
    assert!(matches!(err.code.as_str(), "auth_rejected" | "auth_failed"), "{err:?}");
}

#[tokio::test]
async fn ssh_unreachable_port_reports_network_error() {
    let (_dir, kh) = temp_hosts();
    let err = ssh::connect(&target(1), SshAuth::Password(PASSWORD.into()), kh, None).await.err().unwrap();
    assert!(matches!(err.code.as_str(), "network" | "handshake_failed" | "timeout"), "{err:?}");
}

// ---------------------------------------------------------------------------------------------
// PTY

#[tokio::test]
async fn pty_io_resize_ctrl_c_and_close() {
    let (_dir, session) = trusted_session(22222).await;
    let (emit, events) = collector();
    let terms = TerminalManager::default();
    let id = terms.open(session.clone(), 100, 30, emit).await.unwrap();
    terms.write(&id, b"echo marker-$((40+2))\n".to_vec()).await.unwrap();
    wait_for(&events, |t| t.contains("marker-42"), 10).await;
    terms.resize(&id, 132, 40).await.unwrap();
    terms.write(&id, b"stty size\n".to_vec()).await.unwrap();
    wait_for(&events, |t| t.contains("40 132"), 10).await;
    terms.write(&id, b"sleep 30\n".to_vec()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = Instant::now();
    terms.write(&id, vec![3]).await.unwrap();
    terms.write(&id, b"echo after-interrupt\n".to_vec()).await.unwrap();
    wait_for(&events, |t| t.contains("after-interrupt\r\n") || t.matches("after-interrupt").count() >= 2, 10).await;
    assert!(started.elapsed() < Duration::from_secs(10), "Ctrl+C did not interrupt sleep");
    // Two terminals on one session must be independent.
    let (emit2, events2) = collector();
    let id2 = terms.open(session.clone(), 80, 24, emit2).await.unwrap();
    terms.write(&id2, b"echo second-terminal\n".to_vec()).await.unwrap();
    wait_for(&events2, |t| t.contains("second-terminal"), 10).await;
    terms.close(&id).await.unwrap();
    terms.close(&id2).await.unwrap();
    let start = Instant::now();
    while events.lock().unwrap().iter().all(|(n, _)| n != "ssh-terminal-closed") {
        assert!(start.elapsed() < Duration::from_secs(10), "terminal close event missing");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!session.is_closed(), "closing a terminal must not drop the SSH session");
    ssh::disconnect(&session).await;
}

// ---------------------------------------------------------------------------------------------
// SFTP

fn sha256_file(path: &std::path::Path) -> String {
    hex::encode(Sha256::digest(std::fs::read(path).unwrap()))
}

#[tokio::test]
async fn sftp_full_file_manager_cycle_with_checksums() {
    let (_dir, session) = trusted_session(22222).await;
    let sftp_s = sftp::sftp_for(&session).await.unwrap();
    let home = sftp::home(&sftp_s).await.unwrap();
    let work = sftp::mkdir(&sftp_s, &home, &format!("sp-test-{}", std::process::id())).await.unwrap();
    assert_eq!(sftp::mkdir(&sftp_s, &home, work.rsplit('/').next().unwrap()).await.unwrap_err().code, "exists");

    // 6 MiB pseudo-random file exercises multi-chunk streaming.
    let local = tempfile::tempdir().unwrap();
    let src = local.path().join("payload.bin");
    let mut data = vec![0u8; 6 * 1024 * 1024 + 123];
    let mut x: u32 = 0x1234_5678;
    for b in data.iter_mut() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = x as u8;
    }
    std::fs::write(&src, &data).unwrap();
    let local_sha = sha256_file(&src);

    let control = sftp::TransferControl::new();
    let updates = Arc::new(Mutex::new(0usize));
    let counter = updates.clone();
    let progress = move |_p: sftp::TransferProgress| *counter.lock().unwrap() += 1;
    let up = sftp::upload(
        &session.handle,
        &sftp_s,
        sftp::UploadRequest { transfer_id: "t1", local_path: src.to_str().unwrap(), remote_dir: &work, overwrite: false, verify: true },
        &control,
        &progress,
    )
    .await
    .unwrap();
    assert_eq!(up.state, "completed");
    assert_eq!(up.verification, "sha256");
    assert_eq!(up.sha256.as_deref(), Some(local_sha.as_str()));
    assert_eq!(up.transferred, data.len() as u64);
    assert!(*updates.lock().unwrap() >= 2);

    // Overwrite protection.
    let again = sftp::upload(
        &session.handle,
        &sftp_s,
        sftp::UploadRequest { transfer_id: "t2", local_path: src.to_str().unwrap(), remote_dir: &work, overwrite: false, verify: true },
        &control,
        &progress,
    )
    .await
    .unwrap_err();
    assert_eq!(again.code, "exists");

    // Download into a separate folder and compare SHA-256 end to end.
    let dl_dir = tempfile::tempdir().unwrap();
    let remote_file = sftp::remote_join(&work, "payload.bin");
    let down = sftp::download(
        &session.handle,
        &sftp_s,
        sftp::DownloadRequest { transfer_id: "t3", remote_path: &remote_file, local_dir: dl_dir.path().to_str().unwrap(), overwrite: false, verify: true },
        &control,
        &progress,
    )
    .await
    .unwrap();
    assert_eq!(down.verification, "sha256");
    assert_eq!(sha256_file(&dl_dir.path().join("payload.bin")), local_sha);
    let refused = sftp::download(
        &session.handle,
        &sftp_s,
        sftp::DownloadRequest { transfer_id: "t4", remote_path: &remote_file, local_dir: dl_dir.path().to_str().unwrap(), overwrite: false, verify: true },
        &control,
        &progress,
    )
    .await
    .unwrap_err();
    assert_eq!(refused.code, "exists");

    // Overwrite with different content keeps permissions and verifies.
    sftp::chmod(&sftp_s, &remote_file, 0o640).await.unwrap();
    std::fs::write(&src, b"replacement content").unwrap();
    let replaced = sftp::upload(
        &session.handle,
        &sftp_s,
        sftp::UploadRequest { transfer_id: "t5", local_path: src.to_str().unwrap(), remote_dir: &work, overwrite: true, verify: true },
        &control,
        &progress,
    )
    .await
    .unwrap();
    assert_eq!(replaced.total, 19);
    let st = sftp::stat(&sftp_s, &remote_file).await.unwrap().unwrap();
    assert_eq!(st.size, 19);
    assert_eq!(st.permissions, Some(0o640));

    // Listing, rename (refuses clobber), nested folder, recursive delete.
    let listed = sftp::list(&sftp_s, &work).await.unwrap();
    assert_eq!(listed.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), vec!["payload.bin"], "no temp files may remain: {listed:?}");
    let sub = sftp::mkdir(&sftp_s, &work, "nested").await.unwrap();
    assert_eq!(sftp::rename(&sftp_s, &remote_file, "nested").await.unwrap_err().code, "exists");
    let renamed = sftp::rename(&sftp_s, &remote_file, "renamed.bin").await.unwrap();
    assert!(renamed.ends_with("/renamed.bin"));
    std::fs::write(&src, b"x").unwrap();
    std::fs::rename(&src, local.path().join("inner.txt")).unwrap();
    sftp::upload(
        &session.handle,
        &sftp_s,
        sftp::UploadRequest { transfer_id: "t6", local_path: local.path().join("inner.txt").to_str().unwrap(), remote_dir: &sub, overwrite: false, verify: false },
        &control,
        &progress,
    )
    .await
    .unwrap();
    assert!(sftp::remove(&sftp_s, &work, false).await.is_err(), "non-recursive delete of a non-empty folder must fail");
    assert!(sftp::remove(&sftp_s, "/", true).await.is_err());
    let removed = sftp::remove(&sftp_s, &work, true).await.unwrap();
    assert_eq!(removed, 4);
    assert!(sftp::stat(&sftp_s, &work).await.unwrap().is_none());
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn sftp_cancelled_upload_leaves_no_partial_file() {
    let (_dir, session) = trusted_session(22222).await;
    let sftp_s = sftp::sftp_for(&session).await.unwrap();
    let home = sftp::home(&sftp_s).await.unwrap();
    let work = sftp::mkdir(&sftp_s, &home, &format!("sp-cancel-{}", std::process::id())).await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let src = local.path().join("big.bin");
    std::fs::write(&src, vec![7u8; 24 * 1024 * 1024]).unwrap();
    let control = sftp::TransferControl::new();
    let c2 = control.clone();
    let progress = move |p: sftp::TransferProgress| {
        if p.transferred > 0 {
            c2.cancel();
        }
    };
    let err = sftp::upload(
        &session.handle,
        &sftp_s,
        sftp::UploadRequest { transfer_id: "c1", local_path: src.to_str().unwrap(), remote_dir: &work, overwrite: false, verify: true },
        &control,
        &progress,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, "cancelled");
    assert!(sftp::list(&sftp_s, &work).await.unwrap().is_empty(), "partial upload must be removed");
    sftp::remove(&sftp_s, &work, true).await.unwrap();
    ssh::disconnect(&session).await;
}

// ---------------------------------------------------------------------------------------------
// Administration (Alpine fixture: minimal/busybox userland)

#[tokio::test]
async fn dashboard_reports_real_metrics_on_busybox_host() {
    let (_dir, session) = trusted_session(22222).await;
    let d = admin::dashboard(&session.handle).await.unwrap();
    assert!(!d.hostname.is_empty());
    assert!(d.os.contains("Alpine"), "{}", d.os);
    assert!(d.mem_total_kb > 0 && d.cpu_count > 0 && d.uptime_seconds > 0);
    assert!(d.cpu_percent.is_some());
    assert!(!d.disks.is_empty());
    assert!(d.process_total > 0);
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn logs_tail_search_page_and_follow() {
    let (_dir, session) = trusted_session(22222).await;
    let home = ssh::exec(&session.handle, "printf %s \"$HOME\"", None, Duration::from_secs(10), 1024).await.unwrap().stdout;
    let path = format!("{home}/sp-log-{}.log", std::process::id());
    let seed = format!("for i in $(seq 1 500); do echo \"2026-11-14 10:00:$i line $i\"; done > {}", ssh::sh_quote(&path).unwrap());
    ssh::exec(&session.handle, &seed, None, Duration::from_secs(10), 1024).await.unwrap();
    let base = admin::LogQuery { path: path.clone(), lines: 10, offset_from_end: 0, search: None, ignore_case: false, unit: None };
    let tail = admin::read_log(&session.handle, &base).await.unwrap();
    assert_eq!(tail.lines.len(), 10);
    assert!(tail.lines.last().unwrap().text.ends_with("line 500"));
    assert_eq!(tail.lines.last().unwrap().n, Some(500), "real line numbers");
    assert_eq!(tail.lines[0].n, Some(491));
    let page = admin::read_log(&session.handle, &admin::LogQuery { offset_from_end: 100, ..base.clone() }).await.unwrap();
    assert!(page.lines.last().unwrap().text.ends_with("line 400"), "{:?}", page.lines);
    assert_eq!(page.lines.last().unwrap().n, Some(400));
    let found = admin::read_log(&session.handle, &admin::LogQuery { search: Some("LINE 42".into()), ignore_case: true, lines: 100, ..base.clone() }).await.unwrap();
    assert_eq!(found.lines.len(), 1 + 10, "{:?}", found.lines); // 42, 420-429
    assert_eq!(found.lines[0].n, Some(42));
    let missing = admin::read_log(&session.handle, &admin::LogQuery { path: "/nonexistent/x.log".into(), ..base.clone() }).await.unwrap();
    assert!(missing.error.is_some());

    let follows = admin::LogFollowManager::default();
    let (emit, events) = collector();
    let fid = follows.start(session.clone(), &path, emit).await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    ssh::exec(&session.handle, &format!("echo followed-entry >> {}", ssh::sh_quote(&path).unwrap()), None, Duration::from_secs(10), 64).await.unwrap();
    wait_for(&events, |t| t.contains("followed-entry"), 10).await;
    follows.stop(&fid).unwrap();
    ssh::exec(&session.handle, &format!("rm -f {}", ssh::sh_quote(&path).unwrap()), None, Duration::from_secs(10), 64).await.unwrap();
    ssh::disconnect(&session).await;
}

// ---------------------------------------------------------------------------------------------
// Legacy CentOS 7 fixture: SysV services, cronie, sudo, coreutils

#[tokio::test]
async fn legacy_centos7_dashboard_services_sudo_and_cron() {
    let (_dir, session) = trusted_session(22223).await;
    let d = admin::dashboard(&session.handle).await.unwrap();
    assert!(d.os.contains("CentOS Linux 7"), "{}", d.os);
    assert!(!d.top_processes.is_empty(), "procps ps -eo should work on CentOS 7");

    let services = admin::list_services(&session.handle).await.unwrap();
    assert_eq!(services.manager, "sysv");
    let demo = services.services.iter().find(|s| s.name == "spdemo").expect("spdemo listed");
    assert_eq!(demo.enabled, "enabled");

    // Unprivileged action fails cleanly, sudo with password (stdin) succeeds; narrow sudoers rules apply.
    let cmd = admin::service_action_command("sysv", "spdemo", "restart").unwrap();
    let denied = admin::run_elevated(&session.handle, &cmd, admin::Elevation::None, None, Duration::from_secs(30)).await.unwrap();
    assert_ne!(denied.exit_code, Some(0));
    let no_pw = admin::run_elevated(&session.handle, &cmd, admin::Elevation::Sudo, None, Duration::from_secs(30)).await.unwrap();
    assert_ne!(no_pw.exit_code, Some(0), "sudo -n must not hang or succeed without a password");
    let ok = admin::run_elevated(&session.handle, &cmd, admin::Elevation::Sudo, Some(PASSWORD), Duration::from_secs(30)).await.unwrap();
    assert_eq!(ok.exit_code, Some(0), "{ok:?}");
    let status = admin::service_status(&session.handle, "sysv", "spdemo").await.unwrap();
    assert!(status.stdout.contains("is running"), "{status:?}");
    let stop = admin::service_action_command("sysv", "spdemo", "stop").unwrap();
    admin::run_elevated(&session.handle, &stop, admin::Elevation::Sudo, Some(PASSWORD), Duration::from_secs(30)).await.unwrap();
    let status = admin::service_status(&session.handle, "sysv", "spdemo").await.unwrap();
    assert!(status.stdout.contains("stopped"), "{status:?}");

    // Cron (current user): add, toggle, conflict detection, local backups, delete — unrelated lines preserved.
    let seed = "MAILTO=\"\"\n# keep me\n";
    ssh::exec(&session.handle, "crontab -", Some(seed.as_bytes()), Duration::from_secs(10), 1024).await.unwrap();
    let me = cron::CronContext { owner: None, sudo: cron::SudoMode::None };
    let backups_dir = tempfile::tempdir().unwrap();
    let (content, available) = cron::read(&session.handle, &me, None).await.unwrap();
    assert!(available);
    let add = cron::edit(&session, &me, &admin::hash_content(&content), &admin::CronEdit::Add { line: "*/15 * * * * /usr/bin/true".into() }, None, backups_dir.path()).await.unwrap();
    let table = cron::view(&add.content, "serverpilot", &me, true);
    let job = table.lines.iter().find(|l| l.kind == "job").unwrap().clone();
    assert_eq!(job.schedule, "*/15 * * * *");
    let stale_hash = table.content_hash.clone();
    let toggled = cron::edit(&session, &me, &table.content_hash, &admin::CronEdit::Toggle { index: job.index, original: job.raw.clone() }, None, backups_dir.path()).await.unwrap();
    let table = cron::view(&toggled.content, "serverpilot", &me, true);
    assert_eq!(table.lines[job.index].kind, "disabled_job");
    let conflict = cron::edit(&session, &me, &stale_hash, &admin::CronEdit::Delete { index: job.index, original: job.raw.clone() }, None, backups_dir.path()).await.err().unwrap();
    assert_eq!(conflict.code, "conflict");
    let disabled = table.lines[job.index].clone();
    let deleted = cron::edit(&session, &me, &table.content_hash, &admin::CronEdit::Delete { index: disabled.index, original: disabled.raw }, None, backups_dir.path()).await.unwrap();
    let raw: Vec<String> = cron::view(&deleted.content, "serverpilot", &me, true).lines.iter().map(|l| l.raw.clone()).collect();
    assert_eq!(raw, vec!["MAILTO=\"\"", "# keep me"]);
    assert_eq!(cron::list_backups(backups_dir.path()).len(), 3);

    // Logs on legacy host (sha256sum + tail present).
    let chunk = admin::read_log(&session.handle, &admin::LogQuery { path: "/var/log/spdemo/app.log".into(), lines: 5, offset_from_end: 0, search: None, ignore_case: false, unit: None }).await.unwrap();
    assert_eq!(chunk.lines, vec![crate::logexport::LogLine { n: Some(1), text: "legacy fixture log line".into() }]);
    let logs = admin::list_logs(&session).await.unwrap();
    assert!(logs.iter().any(|l| l.path == "/var/log/spdemo/app.log"));
    ssh::disconnect(&session).await;
}

// ---------------------------------------------------------------------------------------------
// Database

fn db_profile(server: Option<&str>, host: &str, port: u16, read_only: bool) -> DatabaseProfile {
    db_profile_as(server, host, port, read_only, "spuser")
}

fn db_profile_as(server: Option<&str>, host: &str, port: u16, read_only: bool, user: &str) -> DatabaseProfile {
    DatabaseProfile {
        id: "db-test".into(),
        name: "fixture".into(),
        server_profile_id: server.map(str::to_string),
        db_host: host.into(),
        db_port: port,
        db_user: user.into(),
        default_database: Some("spfixture".into()),
        read_only,
    }
}

const DB_PW: &str = "serverpilot-test-only-db";

async fn rw_conn() -> database::DbConnection {
    let mut db = database::connect(db_profile(None, "127.0.0.1", 33306, false), Some(DB_PW.into()), None).await.unwrap();
    db.set_write_mode(true).await.unwrap();
    db
}

fn key(id: i64) -> std::collections::BTreeMap<String, serde_json::Value> {
    [("id".to_string(), serde_json::json!(id))].into_iter().collect()
}
fn vals(pairs: &[(&str, serde_json::Value)]) -> std::collections::BTreeMap<String, serde_json::Value> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

#[tokio::test]
async fn database_direct_loopback_browse_query_and_guards() {
    let mut db = database::connect(db_profile(None, "127.0.0.1", 33306, false), Some(DB_PW.into()), None).await.unwrap();
    assert!(db.server_enforced_read_only, "new connections are server-enforced read-only until write mode is enabled");
    assert!(db.databases().await.unwrap().contains(&"spfixture".to_string()));
    let tables = db.tables("spfixture").await.unwrap();
    let names: Vec<_> = tables.rows.iter().map(|r| r[0].as_str().unwrap().to_string()).collect();
    assert!(names.contains(&"customers".to_string()) && names.contains(&"orders".to_string()));
    let (cols, create) = db.schema("spfixture", "customers").await.unwrap();
    assert_eq!(cols.rows[0][0], "id");
    assert!(create.contains("CREATE TABLE"));
    let rows = db.browse("spfixture", "customers", 2, 0).await.unwrap();
    assert_eq!(rows.rows.len(), 2);
    let joined = db.query("SELECT c.name, SUM(o.total) AS spent FROM customers c JOIN orders o ON o.customer_id = c.id GROUP BY c.name ORDER BY c.name", false, false, 100).await.unwrap();
    assert_eq!(joined.rows.len(), 2);
    // Read-write profile but write mode off: refused by the backend...
    assert_eq!(db.query("INSERT INTO customers (name) VALUES ('x')", true, false, 10).await.unwrap_err().code, "write_mode_off");
    assert!(db.query("SELECT 1; SELECT 2", false, false, 10).await.is_err());
    let limited = db.query("SELECT * FROM customers", false, false, 1).await.unwrap();
    assert!(limited.truncated && limited.rows.len() == 1);
    let bad = database::connect(db_profile(None, "127.0.0.1", 33306, true), Some("wrong".into()), None).await.err().unwrap();
    assert_eq!(bad.code, "auth_failed");
}

#[tokio::test]
async fn database_read_only_is_enforced_by_backend_and_server() {
    let mut ro = database::connect(db_profile(None, "127.0.0.1", 33306, true), Some(DB_PW.into()), None).await.unwrap();
    assert!(ro.server_enforced_read_only);
    assert_eq!(ro.set_write_mode(true).await.unwrap_err().code, "read_only");
    for sql in ["UPDATE customers SET name='y' WHERE id=1", "/*!50000 DELETE FROM customers WHERE id=1 */", "CALL purge_customers()", "SELECT * FROM customers FOR UPDATE"] {
        assert_eq!(ro.query(sql, true, true, 10).await.unwrap_err().code, "read_only", "{sql}");
    }
    assert!(ro.query("SELECT COUNT(*) FROM customers", false, false, 10).await.is_ok());
    // Grid edits are refused too.
    assert_eq!(ro.apply_changes("spfixture", "customers", &[database::RowChange::Delete { key: key(1) }]).await.unwrap_err().code, "read_only");

    // Defence in depth: even if the classifier were bypassed, the READ ONLY session rejects writes server-side.
    // (Simulated by sending a write through the read path of a read-write profile with write mode off.)
    let mut rw = database::connect(db_profile(None, "127.0.0.1", 33306, false), Some(DB_PW.into()), None).await.unwrap();
    assert!(rw.server_enforced_read_only);
    rw.write_mode = true; // backend flag only; session is still READ ONLY on the server
    let e = rw.query("INSERT INTO customers (name) VALUES ('should-fail')", true, false, 10).await.unwrap_err();
    assert_eq!(e.code, "read_only", "server must refuse: {e:?}");
}

#[tokio::test]
async fn database_edit_commit_rollback_duplicate_and_cleanup() {
    let mut db = rw_conn().await;
    let t = format!("sp_edit_{}", std::process::id());
    db.query(&format!("CREATE TABLE {t} (id INT PRIMARY KEY, name VARCHAR(50) NOT NULL, email VARCHAR(80) UNIQUE)"), true, false, 10).await.unwrap();
    let meta = db.table_meta("spfixture", &t).await.unwrap();
    assert_eq!(meta.key_columns, vec!["id"]);
    assert_eq!(meta.key_kind.as_deref(), Some("primary"));

    // INSERT + COMMIT
    let r = db.apply_changes("spfixture", &t, &[
        database::RowChange::Insert { values: vals(&[("id", serde_json::json!(1)), ("name", serde_json::json!("Ada")), ("email", serde_json::json!("a@x.test"))]) },
        database::RowChange::Insert { values: vals(&[("id", serde_json::json!(2)), ("name", serde_json::json!("x'); DROP TABLE customers; --")), ("email", serde_json::json!("b@x.test"))]) },
    ]).await.unwrap();
    assert_eq!(r.len(), 2);
    assert!(db.in_transaction);
    assert_eq!(db.commit().await.unwrap(), 2);
    let mut other = rw_conn().await;
    let seen = other.query(&format!("SELECT name FROM {t} ORDER BY id"), false, false, 10).await.unwrap();
    assert_eq!(seen.rows[1][0], "x'); DROP TABLE customers; --", "value stored literally (parameterized)");
    assert!(other.query("SELECT COUNT(*) FROM customers", false, false, 10).await.is_ok(), "customers table intact");

    // UPDATE unchanged value still counts as 1 matched row (CLIENT_FOUND_ROWS); then ROLLBACK
    db.apply_changes("spfixture", &t, &[database::RowChange::Update { key: key(1), set: vals(&[("name", serde_json::json!("Ada"))]) }]).await.unwrap();
    db.apply_changes("spfixture", &t, &[database::RowChange::Update { key: key(1), set: vals(&[("name", serde_json::json!("Changed"))]) }]).await.unwrap();
    db.apply_changes("spfixture", &t, &[database::RowChange::Delete { key: key(2) }]).await.unwrap();
    assert_eq!(db.rollback().await.unwrap(), 3);
    let after = other.query(&format!("SELECT id, name FROM {t} ORDER BY id"), false, false, 10).await.unwrap();
    assert_eq!(after.rows.len(), 2);
    assert_eq!(after.rows[0][1], "Ada");

    // Missing row -> ambiguous_change and automatic rollback of the whole batch
    let e = db.apply_changes("spfixture", &t, &[
        database::RowChange::Update { key: key(1), set: vals(&[("name", serde_json::json!("Z"))]) },
        database::RowChange::Delete { key: key(99) },
    ]).await.unwrap_err();
    assert_eq!(e.code, "ambiguous_change");
    assert!(!db.in_transaction);
    assert_eq!(other.query(&format!("SELECT name FROM {t} WHERE id=1"), false, false, 10).await.unwrap().rows[0][0], "Ada");

    // Duplicate key -> db_duplicate_key, rolled back
    let e = db.apply_changes("spfixture", &t, &[database::RowChange::Insert { values: vals(&[("id", serde_json::json!(1)), ("name", serde_json::json!("dup"))]) }]).await.unwrap_err();
    assert_eq!(e.code, "db_duplicate_key");
    assert!(!db.in_transaction);

    // Wrong key columns / unknown columns are rejected before any SQL runs
    assert!(db.apply_changes("spfixture", &t, &[database::RowChange::Delete { key: vals(&[("name", serde_json::json!("Ada"))]) }]).await.is_err());
    assert!(db.apply_changes("spfixture", &t, &[database::RowChange::Update { key: key(1), set: vals(&[("nope`; DROP", serde_json::json!(1))]) }]).await.is_err());

    // Preview of the row a key identifies
    assert_eq!(db.preview_row("spfixture", &t, &key(1)).await.unwrap().rows.len(), 1);

    // Unrestricted DELETE needs explicit confirmation flags
    assert_eq!(db.query(&format!("DELETE FROM {t}"), false, false, 10).await.unwrap_err().code, "confirmation_required");
    assert_eq!(db.query(&format!("DELETE FROM {t}"), true, false, 10).await.unwrap_err().code, "unrestricted_refused");

    // Connection loss with an open transaction: the server rolls it back.
    db.begin().await.unwrap();
    db.query(&format!("UPDATE {t} SET name='uncommitted' WHERE id=1"), true, false, 10).await.unwrap();
    drop(db);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(other.query(&format!("SELECT name FROM {t} WHERE id=1"), false, false, 10).await.unwrap().rows[0][0], "Ada");

    other.query(&format!("DROP TABLE {t}"), true, false, 10).await.unwrap();
}

#[tokio::test]
async fn database_tables_without_safe_key_and_unique_key_identity() {
    let mut db = rw_conn().await;
    let no_pk = db.table_meta("spfixture", "no_pk_notes").await.unwrap();
    assert!(no_pk.key_columns.is_empty() && no_pk.edit_disabled_reason.is_some());
    let e = db.apply_changes("spfixture", "no_pk_notes", &[database::RowChange::Delete { key: vals(&[("note", serde_json::json!("dup"))]) }]).await.unwrap_err();
    assert_eq!(e.code, "no_row_identity");
    let uniq = db.table_meta("spfixture", "uniq_items").await.unwrap();
    assert_eq!((uniq.key_columns.clone(), uniq.key_kind.as_deref()), (vec!["sku".to_string()], Some("unique")));
    db.apply_changes("spfixture", "uniq_items", &[database::RowChange::Update { key: vals(&[("sku", serde_json::json!("A-1"))]), set: vals(&[("label", serde_json::json!("edited"))]) }]).await.unwrap();
    db.rollback().await.unwrap();
}

#[tokio::test]
async fn database_permission_denied_is_reported() {
    let mut db = database::connect(db_profile_as(None, "127.0.0.1", 33306, false, "spreader"), Some("serverpilot-test-only-reader".into()), None).await.unwrap();
    db.set_write_mode(true).await.unwrap();
    let e = db.apply_changes("spfixture", "uniq_items", &[database::RowChange::Insert { values: vals(&[("sku", serde_json::json!("Z-9"))]) }]).await.unwrap_err();
    assert_eq!(e.code, "db_permission_denied", "{e:?}");
    assert!(!db.in_transaction);
    let e = db.query("UPDATE uniq_items SET label='x' WHERE sku='A-1'", true, false, 10).await.unwrap_err();
    assert_eq!(e.code, "db_permission_denied");
}

#[tokio::test]
async fn database_through_ssh_tunnel() {
    let (_dir, session) = trusted_session(22222).await;
    let mut db = database::connect(db_profile(Some("srv-test"), "mariadb", 3306, true), Some(DB_PW.into()), Some(session.clone())).await.unwrap();
    let r = db.query("SELECT name FROM customers ORDER BY id", false, false, 10).await.unwrap();
    assert_eq!(r.rows[0][0], "Ada");
    // The fixture's PermitOpen only allows mariadb:3306; anything else must fail.
    let denied = database::connect(db_profile(Some("srv-test"), "127.0.0.1", 22, true), Some("x".into()), Some(session.clone())).await;
    assert!(denied.is_err());
    drop(db);
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn sftp_folder_round_trip_preserves_tree_and_content() {
    let (_dir, session) = trusted_session(22222).await;
    let sftp_s = sftp::sftp_for(&session).await.unwrap();
    let home = sftp::home(&sftp_s).await.unwrap();
    let remote_base = sftp::mkdir(&sftp_s, &home, &format!("sp-tree-{}", std::process::id())).await.unwrap();
    let local = tempfile::tempdir().unwrap();
    let root = local.path().join("site");
    std::fs::create_dir_all(root.join("assets/img")).unwrap();
    std::fs::create_dir_all(root.join("empty")).unwrap();
    std::fs::write(root.join("index.php"), b"<?php echo 1;").unwrap();
    std::fs::write(root.join("assets/app.css"), vec![b'x'; 300_000]).unwrap();
    std::fs::write(root.join("assets/img/logo.bin"), (0..=255u8).cycle().take(70_000).collect::<Vec<_>>()).unwrap();

    let plan = crate::tree::local_tree(root.to_str().unwrap()).unwrap();
    crate::tree::ensure_remote_dirs(&sftp_s, &remote_base, &plan.dirs).await.unwrap();
    let control = sftp::TransferControl::new();
    let noop = |_p: sftp::TransferProgress| {};
    for f in &plan.files {
        let dest = sftp::remote_join(&remote_base, &f.rel_dir);
        sftp::upload(&session.handle, &sftp_s, sftp::UploadRequest { transfer_id: "f", local_path: &f.path, remote_dir: &dest, overwrite: false, verify: true }, &control, &noop).await.unwrap();
    }
    let remote_plan = crate::tree::remote_tree(&sftp_s, &sftp::remote_join(&remote_base, "site")).await.unwrap();
    let mut a: Vec<_> = plan.dirs.clone();
    let mut b: Vec<_> = remote_plan.dirs.clone();
    a.sort();
    b.sort();
    assert_eq!(a, b, "directory structure (including empty folders) must match");
    assert_eq!(remote_plan.total_bytes, plan.total_bytes);

    let out = tempfile::tempdir().unwrap();
    crate::tree::ensure_local_dirs(out.path().to_str().unwrap(), &remote_plan.dirs).unwrap();
    for f in &remote_plan.files {
        let dest = crate::tree::local_join_rel(out.path().to_str().unwrap(), &f.rel_dir);
        sftp::download(&session.handle, &sftp_s, sftp::DownloadRequest { transfer_id: "d", remote_path: &f.path, local_dir: &dest, overwrite: false, verify: true }, &control, &noop).await.unwrap();
    }
    for rel in ["index.php", "assets/app.css", "assets/img/logo.bin"] {
        assert_eq!(sha256_file(&root.join(rel)), sha256_file(&out.path().join("site").join(rel)), "{rel}");
    }
    assert!(out.path().join("site/empty").is_dir());
    sftp::remove(&sftp_s, &remote_base, true).await.unwrap();
    ssh::disconnect(&session).await;
}

/// Generates throwaway keys inside the CentOS 7 fixture at test time (never committed), authorises them
/// for the test user and authenticates with an encrypted Ed25519 key and an RSA key (SHA-2 signatures).
#[tokio::test]
async fn private_key_auth_ed25519_with_passphrase_and_rsa() {
    let tmp = tempfile::tempdir().unwrap();
    let setup = r#"set -e; rm -f /tmp/sp_ed /tmp/sp_ed.pub /tmp/sp_rsa /tmp/sp_rsa.pub
ssh-keygen -q -t ed25519 -N 'e2e-key-passphrase' -f /tmp/sp_ed
ssh-keygen -q -t rsa -b 3072 -N '' -f /tmp/sp_rsa
install -d -m 700 -o serverpilot -g serverpilot /home/serverpilot/.ssh
cat /tmp/sp_ed.pub /tmp/sp_rsa.pub > /home/serverpilot/.ssh/authorized_keys
chown serverpilot:serverpilot /home/serverpilot/.ssh/authorized_keys; chmod 600 /home/serverpilot/.ssh/authorized_keys"#;
    let status = std::process::Command::new("docker").args(["exec", "serverpilot-legacy-fixture", "sh", "-c", setup]).status().unwrap();
    assert!(status.success());
    for name in ["sp_ed", "sp_rsa"] {
        let dest = tmp.path().join(name);
        let ok = std::process::Command::new("docker").args(["cp", &format!("serverpilot-legacy-fixture:/tmp/{name}"), dest.to_str().unwrap()]).status().unwrap();
        assert!(ok.success());
    }
    let _ = std::process::Command::new("docker").args(["exec", "serverpilot-legacy-fixture", "rm", "-f", "/tmp/sp_ed", "/tmp/sp_rsa"]).status();

    let (_dir, kh) = temp_hosts();
    let ed = tmp.path().join("sp_ed").to_string_lossy().into_owned();
    let first = ssh::connect(&target(22223), SshAuth::PrivateKey { path: ed.clone(), passphrase: Some("e2e-key-passphrase".into()) }, kh.clone(), None).await.err().unwrap();
    kh.approve(first.details.unwrap()["requestId"].as_str().unwrap()).unwrap();

    let handle = ssh::connect(&target(22223), SshAuth::PrivateKey { path: ed.clone(), passphrase: Some("e2e-key-passphrase".into()) }, kh.clone(), None).await.expect("ed25519 key auth");
    let out = ssh::exec(&handle, "whoami", None, Duration::from_secs(10), 256).await.unwrap();
    assert_eq!(out.stdout.trim(), "serverpilot");
    drop(handle);

    let wrong = ssh::connect(&target(22223), SshAuth::PrivateKey { path: ed, passphrase: Some("wrong".into()) }, kh.clone(), None).await.err().unwrap();
    assert_eq!(wrong.code, "key_unreadable", "{wrong:?}");

    let rsa = tmp.path().join("sp_rsa").to_string_lossy().into_owned();
    let handle = ssh::connect(&target(22223), SshAuth::PrivateKey { path: rsa, passphrase: None }, kh, None).await.expect("rsa-sha2 key auth on OpenSSH 7.4");
    assert_eq!(ssh::exec(&handle, "whoami", None, Duration::from_secs(10), 256).await.unwrap().stdout.trim(), "serverpilot");
    let _ = std::process::Command::new("docker").args(["exec", "serverpilot-legacy-fixture", "rm", "-f", "/home/serverpilot/.ssh/authorized_keys"]).status();
}

/// Rocky Linux 9 with systemd as PID 1: service discovery, status, sudo-elevated actions, journal.
#[tokio::test]
async fn modern_systemd_services_and_journal() {
    let (_dir, session) = trusted_session(22224).await;
    let d = admin::dashboard(&session.handle).await.unwrap();
    assert!(d.os.contains("Rocky Linux 9"), "{}", d.os);

    let list = admin::list_services(&session.handle).await.unwrap();
    assert_eq!(list.manager, "systemd");
    let demo = list.services.iter().find(|s| s.name == "spdemo").expect("spdemo unit listed");
    assert_eq!((demo.active.as_str(), demo.enabled.as_str()), ("active", "enabled"));
    assert!(list.services.iter().any(|s| s.name == "sshd" && s.active == "active"));

    let run = |action: &'static str| {
        let handle = session.handle.clone();
        async move {
            let cmd = admin::service_action_command("systemd", "spdemo", action).unwrap();
            admin::run_elevated(&handle, &cmd, admin::Elevation::Sudo, Some(PASSWORD), Duration::from_secs(60)).await.unwrap()
        }
    };
    let state = || async {
        admin::list_services(&session.handle).await.unwrap().services.into_iter().find(|s| s.name == "spdemo").unwrap()
    };
    assert_eq!(run("stop").await.exit_code, Some(0));
    assert_eq!(state().await.active, "inactive");
    let status = admin::service_status(&session.handle, "systemd", "spdemo").await.unwrap();
    assert!(status.stdout.contains("inactive (dead)"), "{status:?}");
    assert_eq!(run("start").await.exit_code, Some(0));
    assert_eq!(state().await.active, "active");
    assert_eq!(run("restart").await.exit_code, Some(0));
    assert_eq!(run("disable").await.exit_code, Some(0));
    assert_eq!(state().await.enabled, "disabled");
    assert_eq!(run("enable").await.exit_code, Some(0));
    assert_eq!(state().await.enabled, "enabled");

    let logs = admin::list_logs(&session).await.unwrap();
    assert_eq!(logs.first().map(|l| l.kind.as_str()), Some("journal"));
    let q = admin::LogQuery { path: "journal".into(), lines: 50, offset_from_end: 0, search: None, ignore_case: false, unit: Some("spdemo".into()) };
    let chunk = admin::read_log(&session.handle, &q).await.unwrap();
    assert!(chunk.lines.iter().any(|l| l.text.contains("spdemo") || l.text.contains("ServerPilot test-only demo")) || chunk.lines.iter().any(|l| l.text.contains("No entries") || l.text.contains("Hint")), "{:?}", chunk.lines);
    ssh::disconnect(&session).await;
}

/// Opt-in (pauses a shared fixture): `cargo test -- --ignored network_loss`. Freezes the server with
/// `docker pause` and checks keepalives detect the dead peer, fire the disconnect callback and mark the
/// session closed.
#[tokio::test]
#[ignore]
async fn network_loss_is_detected_by_keepalive() {
    let (_dir, kh) = temp_hosts();
    let first = ssh::connect(&target(22224), SshAuth::Password(PASSWORD.into()), kh.clone(), None).await.err().unwrap();
    kh.approve(first.details.unwrap()["requestId"].as_str().unwrap()).unwrap();
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = fired.clone();
    let cb: ssh::DisconnectCallback = Arc::new(move || flag.store(true, std::sync::atomic::Ordering::SeqCst));
    let handle = ssh::connect(&target(22224), SshAuth::Password(PASSWORD.into()), kh, Some(cb)).await.unwrap();
    let mgr = SessionManager::default();
    mgr.insert("ssh-net".into(), "srv-net", "test", &target(22224), handle).unwrap();
    assert!(std::process::Command::new("docker").args(["pause", "serverpilot-modern-fixture"]).status().unwrap().success());
    let start = Instant::now();
    while !fired.load(std::sync::atomic::Ordering::SeqCst) && start.elapsed() < Duration::from_secs(150) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let elapsed = start.elapsed();
    let _ = std::process::Command::new("docker").args(["unpause", "serverpilot-modern-fixture"]).status();
    eprintln!("[network-loss] detected after {elapsed:?}");
    assert!(fired.load(std::sync::atomic::Ordering::SeqCst), "disconnect callback did not fire within 150s");
    assert_eq!(mgr.get("ssh-net").err().map(|e| e.code), Some("session_closed".to_string()));
}


// ---------------------------------------------------------------------------------------------
// Multi-user cron (CentOS 7 fixture)

fn root_ctx(sudo: cron::SudoMode) -> cron::CronContext {
    cron::CronContext { owner: Some("root".into()), sudo }
}

#[tokio::test]
async fn cron_empty_current_user_is_reported_as_empty_not_error() {
    let (_dir, session) = trusted_session_as(22223, "spnosudo").await;
    let me = cron::CronContext { owner: None, sudo: cron::SudoMode::None };
    let (content, available) = cron::read(&session.handle, &me, None).await.unwrap();
    assert!(available && content.is_empty());
    let view = cron::view(&content, "spnosudo", &me, available);
    assert!(view.empty && view.job_count == 0 && view.owner == "spnosudo");
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn cron_root_large_crontab_via_sudo_password_preserves_formatting() {
    let (_dir, session) = trusted_session(22223).await;
    let ctx = root_ctx(cron::SudoMode::Password);
    let (content, available) = cron::read(&session.handle, &ctx, Some(PASSWORD)).await.unwrap();
    assert!(available);
    let view = cron::view(&content, "serverpilot", &ctx, true);
    assert!(view.line_count >= 1111, "only {} lines", view.line_count);
    assert!(view.job_count >= 1080, "{} jobs", view.job_count);
    assert_eq!(view.owner, "root");
    assert!(view.mechanism.contains("sudo -S"));
    assert_eq!(view.lines[0].kind, "comment");
    assert_eq!(view.lines[1].kind, "env");
    assert!(view.lines.iter().any(|l| l.kind == "blank"));
    assert!(view.lines.iter().any(|l| l.raw.contains("# disabled by ops")));
    assert!(view.lines.iter().any(|l| l.schedule == "@reboot"));
    // Byte-exact: rejoining the parsed lines reproduces what crontab -l printed.
    let rejoined = view.lines.iter().map(|l| l.raw.as_str()).collect::<Vec<_>>().join("\n") + "\n";
    assert_eq!(rejoined, content);
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn cron_sudo_failures_are_actionable_errors() {
    // Password required but sudo -n used.
    let (_d1, s1) = trusted_session(22223).await;
    let e = cron::read(&s1.handle, &root_ctx(cron::SudoMode::Nopasswd), None).await.err().unwrap();
    assert_eq!(e.code, "sudo_password_required", "{e:?}");
    // Wrong password.
    let e = cron::read(&s1.handle, &root_ctx(cron::SudoMode::Password), Some("wrong-password")).await.err().unwrap();
    assert_eq!(e.code, "sudo_auth_failed", "{e:?}");
    // Password mode without a stored password.
    let e = cron::read(&s1.handle, &root_ctx(cron::SudoMode::Password), None).await.err().unwrap();
    assert_eq!(e.code, "sudo_password_missing");
    // Other owner without sudo: crontab -u needs privileges.
    let e = cron::read(&s1.handle, &root_ctx(cron::SudoMode::None), None).await.err().unwrap();
    assert_eq!(e.code, "permission_denied", "{e:?}");
    ssh::disconnect(&s1).await;
    // User without any sudo rights.
    let (_d2, s2) = trusted_session_as(22223, "spnosudo").await;
    let e = cron::read(&s2.handle, &root_ctx(cron::SudoMode::Password), Some(PASSWORD)).await.err().unwrap();
    assert_eq!(e.code, "sudo_denied", "{e:?}");
    ssh::disconnect(&s2).await;
    // Alpine fixture: sudo present but the user has no rule -> an error, never an empty crontab.
    // (The 'sudo not installed' path is covered by cron::tests::failures_are_classified_not_treated_as_empty.)
    let (_d3, s3) = trusted_session(22222).await;
    let e = cron::read(&s3.handle, &root_ctx(cron::SudoMode::Nopasswd), None).await.err().unwrap();
    assert!(matches!(e.code.as_str(), "sudo_password_required" | "sudo_denied" | "sudo_missing"), "{e:?}");
    ssh::disconnect(&s3).await;
}

#[tokio::test]
async fn cron_root_edit_with_nopasswd_sudo_conflict_backup_and_restore() {
    let (_dir, session) = trusted_session_as(22223, "spnopass").await;
    let ctx = root_ctx(cron::SudoMode::Nopasswd);
    let backups = tempfile::tempdir().unwrap();
    let (original, _) = cron::read(&session.handle, &ctx, None).await.unwrap();
    let h0 = admin::hash_content(&original);

    // External modification after load -> conflict, nothing written.
    let marker = format!("# external-{}", std::process::id());
    let ext = format!("(crontab -u root -l; echo '{marker}') | crontab -u root -");
    assert!(std::process::Command::new("docker").args(["exec", "serverpilot-legacy-fixture", "sh", "-c", &ext]).status().unwrap().success());
    let e = cron::edit(&session, &ctx, &h0, &admin::CronEdit::Add { line: "0 3 * * * /bin/true".into() }, None, backups.path()).await.err().unwrap();
    assert_eq!(e.code, "conflict");
    assert!(cron::list_backups(backups.path()).is_empty(), "no backup/write on conflict");

    // Fresh hash -> edit succeeds through staged file + sudo crontab -u root <file>.
    let (current, _) = cron::read(&session.handle, &ctx, None).await.unwrap();
    let w = cron::edit(&session, &ctx, &admin::hash_content(&current), &admin::CronEdit::Add { line: "0 3 * * * /bin/true # sp-test".into() }, None, backups.path()).await.unwrap();
    assert!(w.content.ends_with("0 3 * * * /bin/true # sp-test\n"));
    assert_eq!(w.content.lines().count(), current.lines().count() + 1);
    assert!(w.content.starts_with(&current), "existing 1,100+ lines must be preserved verbatim");
    let staged = ssh::exec(&session.handle, "ls ~/.serverpilot/ 2>/dev/null | grep -c crontab- || true", None, Duration::from_secs(10), 64).await.unwrap();
    assert_eq!(staged.stdout.trim(), "0", "staging file must be removed");

    // Restore the pre-edit backup.
    let list = cron::list_backups(backups.path());
    assert_eq!(list.len(), 1);
    let backup = cron::read_backup(backups.path(), &list[0].id).unwrap();
    assert_eq!(backup, current);
    let restored = cron::replace(&session, &ctx, &admin::hash_content(&w.content), |_| Ok(backup.clone()), None, backups.path()).await.unwrap();
    assert_eq!(restored.content, current);
    // Remove the external marker line again to leave the fixture as found.
    let cleanup = format!("crontab -u root -l | grep -v '^{marker}$' | crontab -u root -");
    let _ = std::process::Command::new("docker").args(["exec", "serverpilot-legacy-fixture", "sh", "-c", &cleanup]).status();
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn cron_system_files_are_listed_read_only_with_permission_flags() {
    let (_dir, session) = trusted_session(22223).await;
    let sys = cron::system(&session.handle).await.unwrap();
    let fixture = sys.files.iter().find(|f| f.path == "/etc/cron.d/sp-fixture").expect("sp-fixture");
    assert!(fixture.readable);
    let job = fixture.lines.iter().find(|l| l.kind == "job").unwrap();
    assert_eq!(job.user.as_deref(), Some("root"));
    assert_eq!(job.command, "/usr/local/bin/sp-check >/dev/null 2>&1");
    let private = sys.files.iter().find(|f| f.path == "/etc/cron.d/sp-private").expect("sp-private");
    assert!(!private.readable && private.error.is_some() && private.lines.is_empty());
    assert!(sys.periodic.iter().any(|(d, _)| d == "/etc/cron.daily"));
    ssh::disconnect(&session).await;
}

#[tokio::test]
async fn log_server_export_streams_numbered_lines_and_groups_multiline() {
    let (_dir, session) = trusted_session(22222).await;
    let home = ssh::exec(&session.handle, "printf %s \"$HOME\"", None, Duration::from_secs(10), 1024).await.unwrap().stdout;
    let path = format!("{home}/sp-export-{}.log", std::process::id());
    let body = "2026-11-15 10:00:01 ERROR boom\n    at a.b(C.java:1)\n2026-11-15 10:00:02 INFO ok\nplain line\n2026-11-15 10:00:03 WARN =cmd|' x\n";
    let write = format!("cat > {}", ssh::sh_quote(&path).unwrap());
    ssh::exec(&session.handle, &write, Some(body.as_bytes()), Duration::from_secs(10), 64).await.unwrap();

    let tail = crate::logexport::ExportScope { path: path.clone(), mode: "tail".into(), search: None, ignore_case: false, lines: 1000, unit: None };
    let mut lines = Vec::new();
    let (n, truncated, _) = crate::logexport::stream_lines(&session.handle, &crate::logexport::export_command(&tail).unwrap(), Duration::from_secs(30), 1000, |l| { lines.push(crate::logexport::split_numbered(l)); Ok(()) }).await.unwrap();
    assert_eq!((n, truncated), (5, false));
    assert_eq!(lines.iter().map(|l| l.n).collect::<Vec<_>>(), vec![Some(1), Some(2), Some(3), Some(4), Some(5)]);
    let entries = crate::logexport::group_entries(&lines, true);
    assert_eq!(entries.len(), 3, "continuation and untimestamped lines attach to the previous timestamped entry");
    assert_eq!((entries[0].line, entries[0].severity.as_deref(), entries[0].timestamp.as_deref()), (Some(1), Some("error"), Some("2026-11-15 10:00:01")));
    assert!(entries[1].message.ends_with("\nplain line"));

    let search = crate::logexport::ExportScope { mode: "search".into(), search: Some("info".into()), ignore_case: true, ..tail.clone() };
    let mut found = Vec::new();
    crate::logexport::stream_lines(&session.handle, &crate::logexport::export_command(&search).unwrap(), Duration::from_secs(30), 1000, |l| { found.push(crate::logexport::split_numbered(l)); Ok(()) }).await.unwrap();
    assert_eq!(found, vec![crate::logexport::LogLine { n: Some(3), text: "2026-11-15 10:00:02 INFO ok".into() }]);

    // Line cap is honoured while streaming.
    let (n, truncated, _) = crate::logexport::stream_lines(&session.handle, &crate::logexport::export_command(&tail).unwrap(), Duration::from_secs(30), 2, |_| Ok(())).await.unwrap();
    assert_eq!((n, truncated), (2, true));

    // CSV row output stays formula-safe.
    assert!(crate::export::csv_line(&["=cmd|' x".to_string()]).starts_with("'="));
    ssh::exec(&session.handle, &format!("rm -f {}", ssh::sh_quote(&path).unwrap()), None, Duration::from_secs(10), 64).await.unwrap();
    ssh::disconnect(&session).await;
}
