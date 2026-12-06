//! Per-server Web Monitor configuration, templates and local persistence.
//!
//! Each configuration is linked to a server profile by its stable profile id. A profile may have several
//! monitors (e.g. one per virtual host group). Nothing here is written to the remote server.
use super::net::Cidr;
use super::parse::{APACHE_COMBINED, APACHE_COMMON, APACHE_SSL_REQUEST, CompiledFormat, FormatKind, NGINX_COMBINED};
use crate::error::{AppError, AppResult, lock_err};
use crate::storage::{is_safe_id, new_id, now_secs, read_json, write_json};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ServerKind {
    #[default]
    Apache,
    Nginx,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceRole {
    /// Counted in request totals.
    Primary,
    /// Parsed and shown per source, but excluded from totals (prevents double counting of mirrored logs).
    Supplementary,
    /// Error log: feeds error-burst detection and diagnosis evidence.
    Error,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogSourceConfig {
    pub id: String,
    pub label: String,
    pub path: String,
    pub role: SourceRole,
    pub format_kind: FormatKind,
    /// Apache LogFormat / Nginx log_format string (access sources). Ignored for error sources.
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub vhost_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualHostConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// Best-effort duplicate suppression across several *primary* sources of this vhost.
    #[serde(default)]
    pub dedup_primary: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeConfig {
    pub enabled: bool,
    pub scheme: String, // http | https
    /// Host header / TLS SNI name. The local probe connects to 127.0.0.1 but presents this name.
    pub host: String,
    pub port: u16,
    pub path: String,
    pub timeout_secs: u64,
    #[serde(default)]
    pub insecure_tls: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusConfig {
    pub enabled: bool,
    /// Requested on the server itself (loopback) through SSH. Never exposed publicly by ServerPilot.
    pub url: String,
    #[serde(default)]
    pub max_workers: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Thresholds {
    pub rpm_spike_factor: f64,
    pub rpm_spike_min: u64,
    pub error_rate_warn: f64,
    pub error_rate_crit: f64,
    pub min_requests_for_rate: u64,
    pub worker_util_warn: f64,
    pub worker_util_crit: f64,
    pub tcp_conn_warn: u64,
    pub tcp_conn_crit: u64,
    pub ip_share_warn: f64,
    pub not_found_per_ip_warn: u64,
    pub error_log_burst_per_min: u64,
    pub probe_timeout_consecutive: u32,
    pub consecutive_samples: u32,
    pub cooldown_secs: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            rpm_spike_factor: 3.0,
            rpm_spike_min: 300,
            error_rate_warn: 0.05,
            error_rate_crit: 0.20,
            min_requests_for_rate: 30,
            worker_util_warn: 0.80,
            worker_util_crit: 0.95,
            tcp_conn_warn: 500,
            tcp_conn_crit: 1500,
            ip_share_warn: 0.30,
            not_found_per_ip_warn: 100,
            error_log_burst_per_min: 50,
            probe_timeout_consecutive: 2,
            consecutive_samples: 2,
            cooldown_secs: 600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub interval_secs: u64,
    pub health_interval_secs: u64,
    pub initial_tail_bytes: u64,
    pub max_bytes_per_cycle: u64,
    pub max_records_per_cycle: u64,
    /// When a source falls further behind than this, ServerPilot skips ahead and records a gap.
    pub max_backlog_bytes: u64,
    pub command_timeout_secs: u64,
    pub records_in_memory: usize,
    pub tcp_ports: Vec<u16>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            interval_secs: 10,
            health_interval_secs: 30,
            initial_tail_bytes: 1024 * 1024,
            max_bytes_per_cycle: 4 * 1024 * 1024,
            max_records_per_cycle: 50_000,
            max_backlog_bytes: 64 * 1024 * 1024,
            command_timeout_secs: 20,
            records_in_memory: 20_000,
            tcp_ports: vec![80, 443],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Retention {
    pub days: u32,
    pub max_mb: u64,
}

impl Default for Retention {
    fn default() -> Self {
        Retention { days: 7, max_mb: 200 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorConfig {
    pub id: String,
    pub profile_id: String,
    pub name: String,
    pub template: String,
    pub server_kind: ServerKind,
    #[serde(default)]
    pub service_name: String,
    #[serde(default)]
    pub service_manager: String, // systemd | sysv | ""
    pub vhosts: Vec<VirtualHostConfig>,
    pub sources: Vec<LogSourceConfig>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    pub probe: ProbeConfig,
    #[serde(default)]
    pub external_probe_url: Option<String>,
    pub status: StatusConfig,
    #[serde(default)]
    pub thresholds: Thresholds,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub retention: Retention,
    /// Read sources with `sudo -n` (or the stored sudo password, if explicitly allowed). Off by default.
    #[serde(default)]
    pub use_sudo: bool,
    #[serde(default)]
    pub use_stored_password_for_sudo: bool,
    /// Server UTC offset for error logs (minutes). `None` = detect with `date +%z` at start.
    #[serde(default)]
    pub tz_offset_min: Option<i32>,
    #[serde(default)]
    pub created: u64,
    #[serde(default)]
    pub updated: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub server_kind: ServerKind,
    pub service_name: &'static str,
    pub log_dir: &'static str,
    pub status_url: &'static str,
    pub default_format: &'static str,
}

pub fn templates() -> Vec<Template> {
    vec![
        Template {
            id: "apache-rhel",
            name: "Apache — RHEL / CentOS",
            description: "httpd service, logs in /var/log/httpd (access_log, error_log, ssl_access_log, ssl_error_log). ssl_request_log is a per-request mod_ssl log that duplicates ssl_access_log, so it is suggested as Disabled.",
            server_kind: ServerKind::Apache,
            service_name: "httpd",
            log_dir: "/var/log/httpd",
            status_url: "http://127.0.0.1/server-status?auto",
            default_format: APACHE_COMBINED,
        },
        Template {
            id: "apache-debian",
            name: "Apache — Ubuntu / Debian",
            description: "apache2 service, logs in /var/log/apache2 (access.log, error.log, other_vhosts_access.log uses the vhost_combined format).",
            server_kind: ServerKind::Apache,
            service_name: "apache2",
            log_dir: "/var/log/apache2",
            status_url: "http://127.0.0.1/server-status?auto",
            default_format: APACHE_COMBINED,
        },
        Template {
            id: "nginx",
            name: "Nginx — Standard",
            description: "nginx service, logs in /var/log/nginx (access.log, error.log), combined format. Worker metrics via stub_status are not parsed in this release.",
            server_kind: ServerKind::Nginx,
            service_name: "nginx",
            log_dir: "/var/log/nginx",
            status_url: "",
            default_format: NGINX_COMBINED,
        },
        Template {
            id: "custom",
            name: "Custom web server",
            description: "Start empty and enter every log path and format manually.",
            server_kind: ServerKind::Custom,
            service_name: "",
            log_dir: "",
            status_url: "",
            default_format: APACHE_COMMON,
        },
    ]
}

fn src(label: &str, path: &str, role: SourceRole, kind: FormatKind, format: &str, vhost: &str) -> LogSourceConfig {
    LogSourceConfig { id: new_id("src"), label: label.into(), path: path.into(), role, format_kind: kind, format: format.into(), vhost_id: vhost.into() }
}

/// A starting configuration for a template. These are suggestions only; every value is editable and
/// discovery results replace them when available.
pub fn from_template(template_id: &str, profile_id: &str, host: &str) -> AppResult<MonitorConfig> {
    let t = templates().into_iter().find(|t| t.id == template_id).ok_or_else(|| AppError::invalid("Unknown template."))?;
    let main = VirtualHostConfig { id: "vh-default".into(), name: "Default (port 80)".into(), server_names: vec![], port: Some(80), dedup_primary: false };
    let tls = VirtualHostConfig { id: "vh-ssl".into(), name: "TLS (port 443)".into(), server_names: vec![], port: Some(443), dedup_primary: false };
    let (vhosts, sources) = match template_id {
        "apache-rhel" => (
            vec![main, tls],
            vec![
                src("access_log", "/var/log/httpd/access_log", SourceRole::Primary, FormatKind::Apache, APACHE_COMBINED, "vh-default"),
                src("ssl_access_log", "/var/log/httpd/ssl_access_log", SourceRole::Primary, FormatKind::Apache, APACHE_COMMON, "vh-ssl"),
                src("ssl_request_log", "/var/log/httpd/ssl_request_log", SourceRole::Disabled, FormatKind::Apache, APACHE_SSL_REQUEST, "vh-ssl"),
                src("error_log", "/var/log/httpd/error_log", SourceRole::Error, FormatKind::Apache, "", "vh-default"),
                src("ssl_error_log", "/var/log/httpd/ssl_error_log", SourceRole::Error, FormatKind::Apache, "", "vh-ssl"),
            ],
        ),
        "apache-debian" => (
            vec![main],
            vec![
                src("access.log", "/var/log/apache2/access.log", SourceRole::Primary, FormatKind::Apache, APACHE_COMBINED, "vh-default"),
                src("other_vhosts_access.log", "/var/log/apache2/other_vhosts_access.log", SourceRole::Disabled, FormatKind::Apache, r#"%v:%p %h %l %u %t "%r" %>s %O "%{Referer}i" "%{User-Agent}i""#, "vh-default"),
                src("error.log", "/var/log/apache2/error.log", SourceRole::Error, FormatKind::Apache, "", "vh-default"),
            ],
        ),
        "nginx" => (
            vec![main],
            vec![
                src("access.log", "/var/log/nginx/access.log", SourceRole::Primary, FormatKind::Nginx, NGINX_COMBINED, "vh-default"),
                src("error.log", "/var/log/nginx/error.log", SourceRole::Error, FormatKind::Nginx, "", "vh-default"),
            ],
        ),
        _ => (vec![main], vec![]),
    };
    Ok(MonitorConfig {
        id: String::new(),
        profile_id: profile_id.into(),
        name: format!("Web monitor — {host}"),
        template: t.id.into(),
        server_kind: t.server_kind,
        service_name: t.service_name.into(),
        service_manager: String::new(),
        vhosts,
        sources,
        trusted_proxies: vec![],
        probe: ProbeConfig { enabled: true, scheme: "http".into(), host: "localhost".into(), port: 80, path: "/".into(), timeout_secs: 10, insecure_tls: false },
        external_probe_url: None,
        status: StatusConfig { enabled: !t.status_url.is_empty(), url: t.status_url.into(), max_workers: None },
        thresholds: Thresholds::default(),
        limits: Limits::default(),
        retention: Retention::default(),
        use_sudo: false,
        use_stored_password_for_sudo: false,
        tz_offset_min: None,
        created: 0,
        updated: 0,
    })
}

/// Absolute remote path made only of safe characters (no shell metacharacters even before quoting).
pub fn valid_remote_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 1024
        && !p.contains("/../")
        && !p.ends_with("/..")
        && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | ':' | '~' | ','))
}

pub fn valid_host_name(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

pub fn valid_probe_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 512 && p.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '\'' | '"' | '`' | '\\' | '$' | ';' | '|' | '&' | '<' | '>'))
}

/// `http(s)://127.0.0.1[:port]/path?query` restricted to loopback hosts.
pub fn valid_status_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://").or_else(|| u.strip_prefix("https://")) else { return false };
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if host_port.starts_with('[') { host_port.split(']').next().unwrap_or("").trim_start_matches('[') } else { host_port.split(':').next().unwrap_or("") };
    let path = &rest[host_port.len()..];
    matches!(host, "127.0.0.1" | "localhost" | "::1") && (path.is_empty() || valid_probe_path(path))
}

pub fn validate(mut c: MonitorConfig) -> AppResult<MonitorConfig> {
    let bad = |m: String| Err(AppError::invalid(m));
    c.name = c.name.trim().chars().take(120).collect();
    if c.name.is_empty() {
        return bad("Monitor name is required.".into());
    }
    if !is_safe_id(&c.profile_id) {
        return bad("Invalid server profile.".into());
    }
    if !c.service_name.is_empty() && !crate::admin::valid_service_name(&c.service_name) {
        return bad(format!("Invalid service name '{}'.", c.service_name));
    }
    if !matches!(c.service_manager.as_str(), "" | "systemd" | "sysv") {
        return bad("Service manager must be systemd or sysv.".into());
    }
    if c.vhosts.is_empty() {
        return bad("At least one virtual host is required.".into());
    }
    for v in &mut c.vhosts {
        if !is_safe_id(&v.id) {
            return bad("Invalid virtual host id.".into());
        }
        v.name = v.name.trim().chars().take(120).collect();
        if v.server_names.iter().any(|n| !valid_host_name(n)) {
            return bad(format!("Invalid server name in virtual host '{}'.", v.name));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in &mut c.sources {
        if s.id.is_empty() {
            s.id = new_id("src");
        }
        if !is_safe_id(&s.id) || !seen.insert(s.id.clone()) {
            return bad("Duplicate or invalid log source id.".into());
        }
        if !valid_remote_path(&s.path) {
            return bad(format!("Log path '{}' must be absolute and contain only letters, digits and / . _ - + @ : ~ ,", s.path));
        }
        if !c.vhosts.iter().any(|v| v.id == s.vhost_id) {
            return bad(format!("Log source '{}' references an unknown virtual host.", s.label));
        }
        s.label = s.label.trim().chars().take(80).collect();
        if matches!(s.role, SourceRole::Primary | SourceRole::Supplementary) {
            CompiledFormat::compile(s.format_kind, &s.format).map_err(|e| AppError::invalid(format!("Source '{}': {e}", s.label)))?;
        }
    }
    let active_paths: Vec<&str> = c.sources.iter().filter(|s| s.role != SourceRole::Disabled).map(|s| s.path.as_str()).collect();
    for (i, p) in active_paths.iter().enumerate() {
        if active_paths[..i].contains(p) {
            return bad(format!("Log file {p} is configured twice; it would be read and counted twice."));
        }
    }
    for t in &c.trusted_proxies {
        if Cidr::parse(t).is_none() {
            return bad(format!("Trusted proxy '{t}' is not a valid IP or CIDR range."));
        }
    }
    if c.probe.enabled {
        if !matches!(c.probe.scheme.as_str(), "http" | "https") || !valid_host_name(&c.probe.host) || !valid_probe_path(&c.probe.path) || c.probe.port == 0 {
            return bad("Health probe needs scheme http/https, a host name, a port and a path starting with /.".into());
        }
        c.probe.timeout_secs = c.probe.timeout_secs.clamp(1, 60);
    }
    if let Some(u) = &c.external_probe_url {
        if u.trim().is_empty() {
            c.external_probe_url = None;
        } else if !(u.starts_with("http://") || u.starts_with("https://")) || u.len() > 512 || u.contains(char::is_whitespace) {
            return bad("External probe URL must be an http(s) URL.".into());
        }
    }
    if c.status.enabled && !valid_status_url(&c.status.url) {
        return bad("Status URL must be an http(s) URL on 127.0.0.1/localhost/::1 (it is requested on the server through SSH).".into());
    }
    let l = &mut c.limits;
    l.interval_secs = l.interval_secs.clamp(2, 3600);
    l.health_interval_secs = l.health_interval_secs.clamp(5, 3600);
    l.initial_tail_bytes = l.initial_tail_bytes.min(64 * 1024 * 1024);
    l.max_bytes_per_cycle = l.max_bytes_per_cycle.clamp(64 * 1024, 32 * 1024 * 1024);
    l.max_records_per_cycle = l.max_records_per_cycle.clamp(100, 500_000);
    l.max_backlog_bytes = l.max_backlog_bytes.max(l.max_bytes_per_cycle);
    l.command_timeout_secs = l.command_timeout_secs.clamp(5, 120);
    l.records_in_memory = l.records_in_memory.clamp(1000, 200_000);
    l.tcp_ports.retain(|p| *p != 0);
    l.tcp_ports.truncate(16);
    c.retention.days = c.retention.days.clamp(1, 365);
    c.retention.max_mb = c.retention.max_mb.clamp(10, 10_240);
    if let Some(o) = c.tz_offset_min {
        if !(-14 * 60..=14 * 60).contains(&o) {
            return bad("Time zone offset must be within ±14 hours.".into());
        }
    }
    Ok(c)
}

pub struct ConfigStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path, lock: Mutex::new(()) }
    }
    pub fn all(&self) -> AppResult<Vec<MonitorConfig>> {
        read_json(&self.path)
    }
    pub fn for_profile(&self, profile_id: &str) -> AppResult<Vec<MonitorConfig>> {
        Ok(self.all()?.into_iter().filter(|c| c.profile_id == profile_id).collect())
    }
    pub fn get(&self, id: &str) -> AppResult<MonitorConfig> {
        self.all()?.into_iter().find(|c| c.id == id).ok_or_else(|| AppError::not_found("Web monitor configuration not found."))
    }
    pub fn save(&self, config: MonitorConfig) -> AppResult<MonitorConfig> {
        let mut c = validate(config)?;
        let _g = self.lock.lock().map_err(lock_err)?;
        let mut all: Vec<MonitorConfig> = read_json(&self.path)?;
        let now = now_secs();
        if c.id.is_empty() {
            c.id = new_id("wm");
            c.created = now;
        } else if !is_safe_id(&c.id) {
            return Err(AppError::invalid("Invalid monitor id."));
        }
        c.updated = now;
        match all.iter_mut().find(|x| x.id == c.id) {
            Some(existing) => {
                c.created = existing.created;
                *existing = c.clone();
            }
            None => all.push(c.clone()),
        }
        write_json(&self.path, &all)?;
        Ok(c)
    }
    pub fn delete(&self, id: &str) -> AppResult<()> {
        let _g = self.lock.lock().map_err(lock_err)?;
        let mut all: Vec<MonitorConfig> = read_json(&self.path)?;
        all.retain(|c| c.id != id);
        write_json(&self.path, &all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_validate_and_persist_per_profile() {
        let dir = tempfile::tempdir().unwrap();
        let store = ConfigStore::new(dir.path().join("webmon.json"));
        for t in ["apache-rhel", "apache-debian", "nginx"] {
            let c = from_template(t, "srv-a", "host-a").unwrap();
            store.save(c).unwrap();
        }
        let b = from_template("apache-rhel", "srv-b", "host-b").unwrap();
        let saved_b = store.save(b).unwrap();
        assert_eq!(store.for_profile("srv-a").unwrap().len(), 3);
        assert_eq!(store.for_profile("srv-b").unwrap().len(), 1);
        let mut edited = saved_b.clone();
        edited.sources[0].path = "/srv/www/logs/access_log".into();
        edited.limits.interval_secs = 0; // clamped
        let e = store.save(edited).unwrap();
        assert_eq!(e.id, saved_b.id);
        assert_eq!(e.created, saved_b.created);
        assert_eq!(store.get(&e.id).unwrap().sources[0].path, "/srv/www/logs/access_log");
        assert_eq!(e.limits.interval_secs, 2);
        store.delete(&e.id).unwrap();
        assert!(store.get(&e.id).is_err());
        let raw = std::fs::read_to_string(dir.path().join("webmon.json")).unwrap();
        assert!(!raw.to_lowercase().contains("password\":\""), "no secrets persisted");
    }

    #[test]
    fn validation_rejects_unsafe_values() {
        let base = from_template("apache-rhel", "srv-a", "h").unwrap();
        let mut c = base.clone();
        c.sources[0].path = "/var/log/httpd/access_log; rm -rf /".into();
        assert!(validate(c).is_err());
        let mut c = base.clone();
        c.sources[0].path = "relative/log".into();
        assert!(validate(c).is_err());
        let mut c = base.clone();
        c.sources[1].path = c.sources[0].path.clone();
        assert!(validate(c).is_err(), "same file twice would double count");
        let mut c = base.clone();
        c.trusted_proxies = vec!["10.0.0.0/33".into()];
        assert!(validate(c).is_err());
        let mut c = base.clone();
        c.status.url = "http://203.0.113.5/server-status?auto".into();
        assert!(validate(c).is_err(), "status endpoint must be loopback");
        let mut c = base.clone();
        c.probe.path = "/$(id)".into();
        assert!(validate(c).is_err());
        let mut c = base.clone();
        c.sources[0].format = "%h %s".into();
        assert!(validate(c).is_err(), "format without timestamp");
        let mut c = base.clone();
        c.service_name = "httpd;reboot".into();
        assert!(validate(c).is_err());
        assert!(validate(base).is_ok());
        assert!(valid_status_url("http://127.0.0.1:8080/server-status?auto"));
        assert!(valid_status_url("http://[::1]/server-status?auto"));
    }
}
