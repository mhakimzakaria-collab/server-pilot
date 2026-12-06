//! Agentless server administration over SSH exec channels. Every command is a constant POSIX `sh`
//! template; the only variable parts are validated, `sh_quote`d arguments. Capabilities (systemd,
//! SysV init, journalctl, ps flavours) are detected at runtime so legacy hosts such as CentOS 7 work.
use crate::error::{AppError, AppResult, lock_err};
use crate::ssh::{ExecOutput, Session, SshHandle, exec, sh_quote};
use crate::storage::new_id;
use crate::terminal::{Emit, Utf8Stream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::oneshot;

const SHORT: Duration = Duration::from_secs(30);

// ------------------------------------------------------------------------------------------------
// Dashboard

const DASHBOARD_SCRIPT: &str = r#"LC_ALL=C; export LC_ALL
echo '@@hostname'; hostname 2>/dev/null || cat /proc/sys/kernel/hostname
echo '@@os'; if [ -r /etc/os-release ]; then ( . /etc/os-release; echo "$PRETTY_NAME" ); elif [ -r /etc/redhat-release ]; then cat /etc/redhat-release; else uname -s; fi
echo '@@kernel'; uname -r
echo '@@arch'; uname -m
echo '@@uptime'; cat /proc/uptime
echo '@@loadavg'; cat /proc/loadavg
echo '@@cpus'; grep -c '^processor' /proc/cpuinfo
echo '@@stat1'; head -n 1 /proc/stat; sleep 1
echo '@@stat2'; head -n 1 /proc/stat
echo '@@meminfo'; grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo
echo '@@df'; df -P -k 2>/dev/null | grep -vE '^(tmpfs|devtmpfs|overlay|shm|none|udev) '
echo '@@net'; tail -n +3 /proc/net/dev
echo '@@ip'; if command -v ip >/dev/null 2>&1; then ip -o addr show 2>/dev/null; else ifconfig -a 2>/dev/null | grep -E 'inet6? '; fi
echo '@@procstates'; for s in /proc/[0-9]*/stat; do cut -d')' -f2 "$s" 2>/dev/null | cut -c2; done | sort | uniq -c
echo '@@top'; ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -n 11 || ps 2>/dev/null | head -n 11
echo '@@end'"#;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DiskUsage {
    pub filesystem: String,
    pub mount: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub available_kb: u64,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetInterface {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRow {
    pub pid: String,
    pub user: String,
    pub cpu: String,
    pub mem: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Dashboard {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub uptime_seconds: u64,
    pub load_average: [f64; 3],
    pub cpu_count: u32,
    pub cpu_percent: Option<f64>,
    pub mem_total_kb: u64,
    pub mem_used_kb: u64,
    pub mem_available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_used_kb: u64,
    pub disks: Vec<DiskUsage>,
    pub interfaces: Vec<NetInterface>,
    pub process_total: u32,
    pub process_running: u32,
    pub process_sleeping: u32,
    pub process_zombie: u32,
    pub top_processes: Vec<ProcessRow>,
    pub collected_at: u64,
}

fn sections(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current = String::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("@@") {
            current = name.trim().to_string();
            map.entry(current.clone()).or_default();
        } else if !current.is_empty() {
            map.entry(current.clone()).or_default().push(line.to_string());
        }
    }
    map
}

fn cpu_times(line: &str) -> Option<(u64, u64)> {
    let nums: Vec<u64> = line.split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    Some((nums.iter().sum(), idle))
}

pub fn parse_dashboard(text: &str) -> Dashboard {
    let s = sections(text);
    let first = |k: &str| s.get(k).and_then(|v| v.first()).map(|l| l.trim().to_string()).unwrap_or_default();
    let mut d = Dashboard {
        hostname: first("hostname"),
        os: first("os"),
        kernel: first("kernel"),
        arch: first("arch"),
        collected_at: crate::storage::now_secs(),
        ..Default::default()
    };
    d.uptime_seconds = first("uptime").split_whitespace().next().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0) as u64;
    let load: Vec<f64> = first("loadavg").split_whitespace().take(3).filter_map(|v| v.parse().ok()).collect();
    if load.len() == 3 {
        d.load_average = [load[0], load[1], load[2]];
    }
    let procs = first("loadavg").split_whitespace().nth(3).unwrap_or("").to_string();
    d.cpu_count = first("cpus").parse().unwrap_or(0);
    if let (Some(a), Some(b)) = (cpu_times(&first("stat1")), cpu_times(&first("stat2"))) {
        let total = b.0.saturating_sub(a.0);
        let idle = b.1.saturating_sub(a.1);
        if total > 0 {
            d.cpu_percent = Some(((total - idle.min(total)) as f64 / total as f64 * 1000.0).round() / 10.0);
        }
    }
    let mut mem: BTreeMap<String, u64> = BTreeMap::new();
    for line in s.get("meminfo").into_iter().flatten() {
        let mut parts = line.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            mem.insert(k.trim_end_matches(':').to_string(), v.parse().unwrap_or(0));
        }
    }
    d.mem_total_kb = mem.get("MemTotal").copied().unwrap_or(0);
    d.mem_available_kb = mem.get("MemAvailable").copied().unwrap_or_else(|| {
        mem.get("MemFree").copied().unwrap_or(0) + mem.get("Buffers").copied().unwrap_or(0) + mem.get("Cached").copied().unwrap_or(0)
    });
    d.mem_used_kb = d.mem_total_kb.saturating_sub(d.mem_available_kb);
    d.swap_total_kb = mem.get("SwapTotal").copied().unwrap_or(0);
    d.swap_used_kb = d.swap_total_kb.saturating_sub(mem.get("SwapFree").copied().unwrap_or(0));
    for line in s.get("df").into_iter().flatten().skip(1) {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 6 {
            let total: u64 = p[1].parse().unwrap_or(0);
            let used: u64 = p[2].parse().unwrap_or(0);
            if total == 0 {
                continue;
            }
            d.disks.push(DiskUsage {
                filesystem: p[0].into(),
                mount: p[5..].join(" "),
                total_kb: total,
                used_kb: used,
                available_kb: p[3].parse().unwrap_or(0),
                percent: p[4].trim_end_matches('%').parse().unwrap_or(0.0),
            });
        }
    }
    let mut addresses: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in s.get("ip").into_iter().flatten() {
        let p: Vec<&str> = line.split_whitespace().collect();
        // `ip -o addr`: "2: eth0    inet 172.17.0.2/16 ..."
        if p.len() >= 4 && p[0].ends_with(':') && (p[2] == "inet" || p[2] == "inet6") {
            addresses.entry(p[1].trim_end_matches(':').to_string()).or_default().push(p[3].to_string());
        }
    }
    for line in s.get("net").into_iter().flatten() {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if v.len() >= 9 {
            let name = name.trim().to_string();
            d.interfaces.push(NetInterface { addresses: addresses.remove(&name).unwrap_or_default(), name, rx_bytes: v[0], tx_bytes: v[8] });
        }
    }
    for line in s.get("procstates").into_iter().flatten() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() == 2 {
            let n: u32 = p[0].parse().unwrap_or(0);
            d.process_total += n;
            match p[1] {
                "R" => d.process_running += n,
                "S" | "D" | "I" => d.process_sleeping += n,
                "Z" => d.process_zombie += n,
                _ => {}
            }
        }
    }
    if d.process_total == 0 {
        d.process_total = procs.split('/').nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    }
    for line in s.get("top").into_iter().flatten().skip(1) {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 5 {
            d.top_processes.push(ProcessRow {
                pid: p[0].into(),
                user: p[1].into(),
                cpu: p[2].into(),
                mem: p[3].into(),
                command: p[4..].join(" "),
            });
        }
    }
    d
}

pub async fn dashboard(handle: &SshHandle) -> AppResult<Dashboard> {
    let out = exec(handle, DASHBOARD_SCRIPT, None, SHORT, 512 * 1024).await?;
    if !out.stdout.contains("@@end") {
        return Err(AppError::new("unsupported", "Server did not return the expected metrics (is /proc available?)."));
    }
    Ok(parse_dashboard(&out.stdout))
}

// ------------------------------------------------------------------------------------------------
// Privilege elevation

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Elevation {
    None,
    Sudo,
}

/// Prefixes a single constant command (no pipes/compound syntax) with `sudo` when requested, so narrow
/// sudoers rules (e.g. only `/sbin/service`) work. With a password, sudo reads it from stdin (`-S`);
/// otherwise `-n` fails fast instead of hanging on a prompt.
pub fn elevate(command: &str, elevation: Elevation, has_password: bool) -> String {
    match (elevation, has_password) {
        (Elevation::None, _) => command.to_string(),
        (Elevation::Sudo, true) => format!("sudo -S -p '' -- {command}"),
        (Elevation::Sudo, false) => format!("sudo -n -- {command}"),
    }
}

pub async fn run_elevated(handle: &SshHandle, command: &str, elevation: Elevation, sudo_password: Option<&str>, timeout: Duration) -> AppResult<ExecOutput> {
    let full = elevate(command, elevation, sudo_password.is_some());
    let stdin = match (elevation, sudo_password) {
        (Elevation::Sudo, Some(p)) => Some(format!("{p}\n").into_bytes()),
        _ => None,
    };
    let mut out = exec(handle, &full, stdin.as_deref(), timeout, 2 * 1024 * 1024).await?;
    if out.stderr.contains("a password is required") || out.stderr.contains("incorrect password") {
        out.stderr.push_str("\n[ServerPilot] sudo needs a password: enable 'Use stored SSH password for sudo' or configure NOPASSWD for this command.");
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------
// Services

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceRow {
    pub name: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub enabled: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceList {
    pub manager: String,
    pub services: Vec<ServiceRow>,
}

pub fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | ':' | '-'))
}

pub async fn detect_service_manager(handle: &SshHandle) -> AppResult<String> {
    let out = exec(
        handle,
        "PATH=\"$PATH:/usr/sbin:/sbin\"; if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then echo systemd; \
         elif [ -d /etc/init.d ] || [ -d /etc/rc.d/init.d ]; then echo sysv; else echo none; fi",
        None,
        SHORT,
        1024,
    )
    .await?;
    Ok(out.stdout.trim().to_string())
}

pub fn parse_systemd_units(units: &str, files: &str) -> Vec<ServiceRow> {
    let mut enabled: BTreeMap<String, String> = BTreeMap::new();
    for line in files.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 2 && p[0].ends_with(".service") {
            enabled.insert(p[0].trim_end_matches(".service").to_string(), p[1].to_string());
        }
    }
    let mut rows: BTreeMap<String, ServiceRow> = BTreeMap::new();
    for line in units.lines() {
        let line = line.trim_start_matches(|c: char| c == '●' || c == '*' || c.is_whitespace());
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() >= 4 && p[0].ends_with(".service") {
            let name = p[0].trim_end_matches(".service").to_string();
            rows.insert(
                name.clone(),
                ServiceRow {
                    enabled: enabled.get(&name).cloned().unwrap_or_default(),
                    name,
                    load: p[1].into(),
                    active: p[2].into(),
                    sub: p[3].into(),
                    description: p[4..].join(" "),
                },
            );
        }
    }
    for (name, state) in enabled {
        if !name.ends_with('@') {
            rows.entry(name.clone()).or_insert(ServiceRow {
                name,
                load: "loaded".into(),
                active: "inactive".into(),
                sub: "dead".into(),
                enabled: state,
                description: String::new(),
            });
        }
    }
    rows.into_values().collect()
}

pub async fn list_services(handle: &SshHandle) -> AppResult<ServiceList> {
    let manager = detect_service_manager(handle).await?;
    match manager.as_str() {
        "systemd" => {
            let units = exec(handle, "LC_ALL=C systemctl list-units --type=service --all --no-legend --no-pager 2>/dev/null", None, SHORT, 2 * 1024 * 1024).await?;
            let files = exec(handle, "LC_ALL=C systemctl list-unit-files --type=service --no-legend --no-pager 2>/dev/null", None, SHORT, 2 * 1024 * 1024).await?;
            Ok(ServiceList { manager, services: parse_systemd_units(&units.stdout, &files.stdout) })
        }
        "sysv" => {
            let out = exec(
                handle,
                "LC_ALL=C; PATH=\"$PATH:/usr/sbin:/sbin\"; export PATH; d=/etc/init.d; [ -d \"$d\" ] || d=/etc/rc.d/init.d; for f in \"$d\"/*; do [ -x \"$f\" ] && basename \"$f\"; done; \
                 echo '@@chkconfig'; command -v chkconfig >/dev/null 2>&1 && chkconfig --list 2>/dev/null",
                None,
                SHORT,
                1024 * 1024,
            )
            .await?;
            let (names, chk) = out.stdout.split_once("@@chkconfig").unwrap_or((&out.stdout, ""));
            let mut enabled: BTreeMap<String, String> = BTreeMap::new();
            for line in chk.lines() {
                let p: Vec<&str> = line.split_whitespace().collect();
                if p.len() >= 2 {
                    let on = p[1..].iter().any(|x| x.ends_with(":on"));
                    enabled.insert(p[0].into(), if on { "enabled" } else { "disabled" }.into());
                }
            }
            let services = names
                .lines()
                .map(str::trim)
                .filter(|n| valid_service_name(n) && !matches!(*n, "functions" | "README" | "rc" | "rcS" | "halt" | "killall"))
                .map(|n| ServiceRow {
                    name: n.into(),
                    load: "init.d".into(),
                    active: "unknown".into(),
                    sub: "query status".into(),
                    enabled: enabled.get(n).cloned().unwrap_or_default(),
                    description: String::new(),
                })
                .collect();
            Ok(ServiceList { manager, services })
        }
        _ => Ok(ServiceList { manager: "none".into(), services: vec![] }),
    }
}

pub async fn service_status(handle: &SshHandle, manager: &str, name: &str) -> AppResult<ExecOutput> {
    if !valid_service_name(name) {
        return Err(AppError::invalid("Invalid service name."));
    }
    let q = sh_quote(name)?;
    let cmd = match manager {
        "systemd" => format!("LC_ALL=C systemctl status --no-pager -l -n 40 -- {q} 2>&1"),
        "sysv" => format!("LC_ALL=C PATH=\"$PATH:/usr/sbin:/sbin\" service {q} status 2>&1"),
        _ => return Err(AppError::new("unsupported", "No supported service manager detected.")),
    };
    exec(handle, &cmd, None, SHORT, 512 * 1024).await
}

pub fn service_action_command(manager: &str, name: &str, action: &str) -> AppResult<String> {
    if !valid_service_name(name) {
        return Err(AppError::invalid("Invalid service name."));
    }
    let q = sh_quote(name)?;
    match (manager, action) {
        ("systemd", "start" | "stop" | "restart" | "reload" | "enable" | "disable") => Ok(format!("systemctl {action} -- {q}")),
        ("sysv", "start" | "stop" | "restart" | "reload") => Ok(format!("service {q} {action}")),
        ("sysv", "enable") => Ok(format!("chkconfig {q} on")),
        ("sysv", "disable") => Ok(format!("chkconfig {q} off")),
        _ => Err(AppError::invalid("Unsupported service action.")),
    }
}

// ------------------------------------------------------------------------------------------------
// Cron

pub const DISABLED_MARKER: &str = "#serverpilot-disabled# ";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CronLine {
    pub index: usize,
    pub raw: String,
    /// "job", "disabled_job", "env", "comment" or "blank".
    pub kind: String,
    pub schedule: String,
    pub command: String,
    pub description: String,
    /// Run-as user (system cron files only: /etc/crontab, /etc/cron.d/*).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

fn field_ok(field: &str, min: u32, max: u32, names: &[&str]) -> bool {
    field.split(',').all(|part| {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if let Some(s) = step {
            if s.parse::<u32>().map(|v| v == 0 || v > max.max(1)).unwrap_or(true) {
                return false;
            }
        }
        let value_ok = |v: &str| {
            v.parse::<u32>().map(|n| n >= min && n <= max).unwrap_or(false) || names.iter().any(|n| n.eq_ignore_ascii_case(v))
        };
        if range == "*" {
            return true;
        }
        match range.split_once('-') {
            Some((a, b)) => value_ok(a) && value_ok(b),
            None => value_ok(range),
        }
    })
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// Validates a crontab job line and splits it into (schedule, command).
pub fn parse_job(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.contains('\n') || line.contains('\r') {
        return None;
    }
    if line.starts_with('@') {
        let (kw, cmd) = line.split_once(char::is_whitespace)?;
        let ok = matches!(kw, "@reboot" | "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly");
        return (ok && !cmd.trim().is_empty()).then(|| (kw.to_string(), cmd.trim().to_string()));
    }
    let f: Vec<&str> = line.split_whitespace().take(5).collect();
    if f.len() != 5 {
        return None;
    }
    let cmd = line.split_whitespace().skip(5).collect::<Vec<_>>();
    if cmd.is_empty() {
        return None;
    }
    let ok = field_ok(f[0], 0, 59, &[])
        && field_ok(f[1], 0, 23, &[])
        && field_ok(f[2], 1, 31, &[])
        && field_ok(f[3], 1, 12, &MONTHS)
        && field_ok(f[4], 0, 7, &DAYS);
    if !ok {
        return None;
    }
    // Preserve the command exactly as written after the 5th field.
    let mut rest = line;
    for _ in 0..5 {
        rest = rest.trim_start();
        rest = &rest[rest.find(char::is_whitespace).unwrap_or(rest.len())..];
    }
    Some((f.join(" "), rest.trim().to_string()))
}

pub fn describe_schedule(schedule: &str) -> String {
    match schedule {
        "@reboot" => "At boot".into(),
        "@hourly" => "Every hour".into(),
        "@daily" | "@midnight" => "Every day at 00:00".into(),
        "@weekly" => "Every Sunday at 00:00".into(),
        "@monthly" => "First day of every month at 00:00".into(),
        "@yearly" | "@annually" => "Every 1 January at 00:00".into(),
        _ => {
            let f: Vec<&str> = schedule.split(' ').collect();
            if f.len() != 5 {
                return String::new();
            }
            let time = match (f[0], f[1]) {
                ("*", "*") => "every minute".to_string(),
                (m, "*") if m.starts_with("*/") => format!("every {} minutes", &m[2..]),
                (m, "*") => format!("at minute {m} of every hour"),
                (m, h) if m.parse::<u32>().is_ok() && h.parse::<u32>().is_ok() => format!("at {:0>2}:{:0>2}", h, m),
                (m, h) => format!("minute {m}, hour {h}"),
            };
            let mut s = time;
            if f[2] != "*" {
                s.push_str(&format!(", day-of-month {}", f[2]));
            }
            if f[3] != "*" {
                s.push_str(&format!(", month {}", f[3]));
            }
            if f[4] != "*" {
                s.push_str(&format!(", weekday {}", f[4]));
            }
            let mut c = s.chars();
            c.next().map(|x| x.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
    }
}

pub fn parse_crontab(content: &str) -> Vec<CronLine> {
    content
        .lines()
        .enumerate()
        .map(|(index, raw)| {
            let trimmed = raw.trim();
            let (kind, schedule, command) = if trimmed.is_empty() {
                ("blank", String::new(), String::new())
            } else if let Some(inner) = raw.strip_prefix(DISABLED_MARKER) {
                match parse_job(inner) {
                    Some((s, c)) => ("disabled_job", s, c),
                    None => ("comment", String::new(), String::new()),
                }
            } else if trimmed.starts_with('#') {
                ("comment", String::new(), String::new())
            } else if let Some((s, c)) = parse_job(trimmed) {
                ("job", s, c)
            } else if trimmed.contains('=') && !trimmed.starts_with(|c: char| c.is_ascii_digit() || c == '*') {
                ("env", String::new(), String::new())
            } else {
                ("invalid", String::new(), String::new())
            };
            CronLine { index, raw: raw.to_string(), kind: kind.into(), description: describe_schedule(&schedule), schedule, command, user: None }
        })
        .collect()
}

pub fn hash_content(content: &str) -> String {
    hex::encode(Sha256::digest(content.as_bytes()))
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "op")]
pub enum CronEdit {
    Add { line: String },
    Update { index: usize, original: String, line: String },
    Delete { index: usize, original: String },
    Toggle { index: usize, original: String },
}

/// Applies one targeted edit, verifying that the line being changed is still exactly what the user saw.
pub fn apply_cron_edit(content: &str, edit: &CronEdit) -> AppResult<String> {
    let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
    let check = |lines: &Vec<String>, index: usize, original: &str| -> AppResult<()> {
        match lines.get(index) {
            Some(l) if l == original => Ok(()),
            _ => Err(AppError::new("conflict", "The crontab changed since it was loaded. Reload and try again.")),
        }
    };
    let validate = |line: &str| -> AppResult<String> {
        let (s, c) = parse_job(line).ok_or_else(|| AppError::invalid("Invalid cron entry. Use 5 schedule fields (or @daily etc.) followed by a command."))?;
        Ok(format!("{s} {c}"))
    };
    match edit {
        CronEdit::Add { line } => lines.push(validate(line)?),
        CronEdit::Update { index, original, line } => {
            check(&lines, *index, original)?;
            let disabled = original.starts_with(DISABLED_MARKER);
            let new = validate(line)?;
            lines[*index] = if disabled { format!("{DISABLED_MARKER}{new}") } else { new };
        }
        CronEdit::Delete { index, original } => {
            check(&lines, *index, original)?;
            lines.remove(*index);
        }
        CronEdit::Toggle { index, original } => {
            check(&lines, *index, original)?;
            lines[*index] = match original.strip_prefix(DISABLED_MARKER) {
                Some(inner) => inner.to_string(),
                None => {
                    parse_job(original).ok_or_else(|| AppError::invalid("Only job lines can be disabled."))?;
                    format!("{DISABLED_MARKER}{original}")
                }
            };
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

// ------------------------------------------------------------------------------------------------
// Logs

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogSource {
    pub path: String,
    pub size: u64,
    pub modified: Option<u64>,
    pub kind: String,
}

pub async fn list_logs(session: &Session) -> AppResult<Vec<LogSource>> {
    let sftp = crate::sftp::sftp_for(session).await?;
    let mut out = Vec::new();
    let mut dirs = vec![("/var/log".to_string(), 0)];
    while let Some((dir, depth)) = dirs.pop() {
        let Ok(entries) = crate::sftp::list(&sftp, &dir).await else { continue };
        for e in entries {
            if e.kind == "dir" && depth < 2 {
                dirs.push((e.path.clone(), depth + 1));
            } else if e.kind == "file" {
                let compressed = e.name.ends_with(".gz") || e.name.ends_with(".xz") || e.name.ends_with(".bz2") || e.name.ends_with(".zip");
                if !compressed && !matches!(e.name.as_str(), "wtmp" | "btmp" | "lastlog" | "faillog") {
                    out.push(LogSource { path: e.path, size: e.size, modified: e.modified, kind: "file".into() });
                }
            }
        }
        if out.len() > 2000 {
            break;
        }
    }
    let journal = exec(&session.handle, "command -v journalctl >/dev/null 2>&1 && echo yes", None, SHORT, 64).await?;
    if journal.stdout.trim() == "yes" {
        out.insert(0, LogSource { path: "journal".into(), size: 0, modified: None, kind: "journal".into() });
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).reverse().then(a.path.cmp(&b.path)));
    Ok(out)
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogQuery {
    pub path: String,
    /// Number of lines to return (bounded).
    pub lines: u32,
    /// Lines to skip from the end (for paging back through large files).
    #[serde(default)]
    pub offset_from_end: u32,
    /// Optional fixed-string search (server-side grep -F).
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub ignore_case: bool,
    /// For journal sources: optional unit filter.
    #[serde(default)]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogChunk {
    pub lines: Vec<crate::logexport::LogLine>,
    pub truncated: bool,
    pub error: Option<String>,
}

/// Builds the read command. File sources produce numbered lines ("N:text") via `grep -n` or an `awk NR`
/// window so the UI and exports carry real line numbers; journal output is unnumbered.
pub fn log_command(q: &LogQuery) -> AppResult<String> {
    let n = q.lines.clamp(1, 20_000) as u64;
    let skip = q.offset_from_end.min(10_000_000) as u64;
    let grep = match q.search.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(format!("grep {}-F -e {}", if q.ignore_case { "-i " } else { "" }, sh_quote(s)?)),
        None => None,
    };
    let window = |source: String| if skip == 0 { format!("{source} | tail -n {n}") } else { format!("{source} | tail -n {} | head -n {n}", n + skip) };
    if q.path == "journal" {
        let unit = match q.unit.as_deref().filter(|u| !u.is_empty()) {
            Some(u) if valid_service_name(u) => format!(" -u {}", sh_quote(u)?),
            Some(_) => return Err(AppError::invalid("Invalid unit name.")),
            None => String::new(),
        };
        let base = format!("journalctl --no-pager -o short-iso{unit} -n {} 2>&1", (n + skip).min(200_000));
        return Ok(match grep {
            Some(g) => format!("LC_ALL=C {}", window(format!("{base} | {g}"))),
            None => format!("LC_ALL=C {}", window(base)),
        });
    }
    if !q.path.starts_with('/') || q.path.contains('\0') {
        return Err(AppError::invalid("Log path must be absolute."));
    }
    let p = sh_quote(&q.path)?;
    Ok(match grep {
        Some(g) => format!("LC_ALL=C; {{ {}; }} 2>&1", window(format!("{} -- {p}", g.replacen("grep ", "grep -n ", 1)))),
        None => format!("LC_ALL=C; {{ t=$(wc -l < {p}) && awk -v s=$((t-{})) -v e=$((t-{skip})) 'NR>s && NR<=e {{print NR\":\"$0}}' {p}; }} 2>&1", n + skip),
    })
}

pub async fn read_log(handle: &SshHandle, q: &LogQuery) -> AppResult<LogChunk> {
    let cmd = log_command(q)?;
    let out = exec(handle, &cmd, None, Duration::from_secs(60), 8 * 1024 * 1024).await?;
    let text = out.stdout;
    let first = text.lines().next().unwrap_or("");
    let error = if first.contains("Permission denied") || first.contains("No such file") || first.contains("cannot open") {
        Some(first.to_string())
    } else {
        None
    };
    let numbered = q.path != "journal";
    let lines = if error.is_some() {
        vec![]
    } else {
        text.lines().map(|l| if numbered { crate::logexport::split_numbered(l) } else { crate::logexport::LogLine { n: None, text: l.to_string() } }).collect()
    };
    Ok(LogChunk { lines, truncated: out.truncated, error })
}

/// Live `tail -F` streams on dedicated exec channels.
#[derive(Default)]
pub struct LogFollowManager {
    follows: Mutex<BTreeMap<String, oneshot::Sender<()>>>,
}

impl LogFollowManager {
    pub async fn start(&self, session: Arc<Session>, path: &str, emit: Emit) -> AppResult<String> {
        let cmd = if path == "journal" {
            "LC_ALL=C journalctl --no-pager -o short-iso -f -n 0 2>&1".to_string()
        } else {
            if !path.starts_with('/') {
                return Err(AppError::invalid("Log path must be absolute."));
            }
            format!("LC_ALL=C tail -n 0 -F -- {} 2>&1", sh_quote(path)?)
        };
        let mut channel = session.handle.channel_open_session().await.map_err(|_| AppError::new("channel_failed", "Unable to open log channel."))?;
        channel.exec(true, cmd).await.map_err(|_| AppError::new("exec_failed", "Unable to start log follow."))?;
        let id = new_id("follow");
        let (stop_tx, mut stop_rx) = oneshot::channel();
        self.follows.lock().map_err(lock_err)?.insert(id.clone(), stop_tx);
        let event_id = id.clone();
        crate::rt::spawn(async move {
            let mut decoder = Utf8Stream::default();
            loop {
                tokio::select! {
                    _ = &mut stop_rx => { let _ = channel.close().await; break; }
                    msg = channel.wait() => match msg {
                        Some(russh::ChannelMsg::Data { data }) | Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                            let text = decoder.push(&data);
                            if !text.is_empty() { emit("log-follow-output", serde_json::json!({"followId": event_id, "data": text})); }
                        }
                        Some(russh::ChannelMsg::Close) | None => break,
                        _ => {}
                    }
                }
            }
            emit("log-follow-closed", serde_json::json!({"followId": event_id}));
        });
        Ok(id)
    }
    pub fn stop(&self, id: &str) -> AppResult<()> {
        if let Some(tx) = self.follows.lock().map_err(lock_err)?.remove(id) {
            let _ = tx.send(());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_validation() {
        assert!(parse_job("*/5 * * * * /usr/bin/true").is_some());
        assert!(parse_job("0 2 * * 1-5 /backup.sh --full > /dev/null 2>&1").is_some());
        assert!(parse_job("0 0 1 jan,jul sun echo hi").is_some());
        assert!(parse_job("@reboot /start.sh").is_some());
        assert!(parse_job("61 * * * * x").is_none());
        assert!(parse_job("* * * *").is_none());
        assert!(parse_job("@sometimes x").is_none());
        assert!(parse_job("*/0 * * * * x").is_none());
        let (s, c) = parse_job("0  3 * * *   tar  czf /b.tgz /etc").unwrap();
        assert_eq!(s, "0 3 * * *");
        assert_eq!(c, "tar  czf /b.tgz /etc");
    }

    #[test]
    fn cron_edits_preserve_unrelated_lines_and_detect_conflicts() {
        let content = "MAILTO=root\n# nightly\n0 2 * * * /backup.sh\n";
        let toggled = apply_cron_edit(content, &CronEdit::Toggle { index: 2, original: "0 2 * * * /backup.sh".into() }).unwrap();
        assert_eq!(toggled, format!("MAILTO=root\n# nightly\n{DISABLED_MARKER}0 2 * * * /backup.sh\n"));
        let parsed = parse_crontab(&toggled);
        assert_eq!(parsed[2].kind, "disabled_job");
        assert_eq!(parsed[0].kind, "env");
        assert_eq!(parsed[1].kind, "comment");
        let back = apply_cron_edit(&toggled, &CronEdit::Toggle { index: 2, original: parsed[2].raw.clone() }).unwrap();
        assert_eq!(back, content);
        assert_eq!(
            apply_cron_edit(content, &CronEdit::Delete { index: 2, original: "something else".into() }).unwrap_err().code,
            "conflict"
        );
        assert!(apply_cron_edit(content, &CronEdit::Add { line: "bad".into() }).is_err());
        let added = apply_cron_edit(content, &CronEdit::Add { line: "@daily /x".into() }).unwrap();
        assert!(added.ends_with("@daily /x\n") && added.starts_with("MAILTO=root\n# nightly\n"));
    }

    #[test]
    fn schedule_descriptions() {
        assert_eq!(describe_schedule("30 2 * * *"), "At 02:30");
        assert_eq!(describe_schedule("*/5 * * * *"), "Every 5 minutes");
        assert_eq!(describe_schedule("@reboot"), "At boot");
    }

    #[test]
    fn service_names_and_commands_are_validated() {
        assert!(valid_service_name("httpd"));
        assert!(valid_service_name("getty@tty1"));
        assert!(!valid_service_name("x; reboot"));
        assert!(!valid_service_name("--help"));
        assert_eq!(service_action_command("systemd", "httpd", "restart").unwrap(), "systemctl restart -- 'httpd'");
        assert_eq!(service_action_command("sysv", "httpd", "enable").unwrap(), "chkconfig 'httpd' on");
        assert!(service_action_command("systemd", "httpd", "mask").is_err());
    }

    #[test]
    fn systemd_parsing_merges_unit_files() {
        let units = "● crond.service loaded active running Command Scheduler\nsshd.service loaded active running OpenSSH server daemon\n";
        let files = "crond.service enabled\nsshd.service enabled\nhttpd.service disabled\ngetty@.service static\n";
        let rows = parse_systemd_units(units, files);
        assert_eq!(rows.len(), 3);
        let httpd = rows.iter().find(|r| r.name == "httpd").unwrap();
        assert_eq!(httpd.active, "inactive");
        assert_eq!(rows.iter().find(|r| r.name == "crond").unwrap().description, "Command Scheduler");
    }

    #[test]
    fn log_commands_quote_paths_and_patterns() {
        let q = LogQuery { path: "/var/log/a b'c".into(), lines: 100, offset_from_end: 0, search: Some("x'; rm -rf /".into()), ignore_case: true, unit: None };
        let cmd = log_command(&q).unwrap();
        assert_eq!(cmd, "LC_ALL=C; { grep -n -i -F -e 'x'\\''; rm -rf /' -- '/var/log/a b'\\''c' | tail -n 100; } 2>&1");
        let q2 = LogQuery { path: "/var/log/messages".into(), lines: 50, offset_from_end: 100, search: None, ignore_case: false, unit: None };
        assert_eq!(log_command(&q2).unwrap(), "LC_ALL=C; { t=$(wc -l < '/var/log/messages') && awk -v s=$((t-150)) -v e=$((t-100)) 'NR>s && NR<=e {print NR\":\"$0}' '/var/log/messages'; } 2>&1");
        assert!(log_command(&LogQuery { path: "relative".into(), ..q2.clone() }).is_err());
        let j = LogQuery { path: "journal".into(), unit: Some("sshd".into()), ..q2 };
        assert!(log_command(&j).unwrap().contains("journalctl --no-pager -o short-iso -u 'sshd'"));
    }

    #[test]
    fn dashboard_parser_handles_proc_output() {
        let sample = "@@hostname\nweb01\n@@os\nCentOS Linux 7 (Core)\n@@kernel\n3.10.0-1160.el7.x86_64\n@@arch\nx86_64\n@@uptime\n3600.5 100.0\n@@loadavg\n0.10 0.20 0.30 1/150 999\n@@cpus\n2\n@@stat1\ncpu  100 0 100 800 0 0 0 0 0 0\n@@stat2\ncpu  150 0 150 900 0 0 0 0 0 0\n@@meminfo\nMemTotal: 2000 kB\nMemFree: 500 kB\nMemAvailable: 1000 kB\nSwapTotal: 100 kB\nSwapFree: 50 kB\n@@df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 1000 400 600 40% /\n@@net\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n@@ip\n2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\n@@procstates\n      3 R\n     90 S\n      1 Z\n@@top\n  PID USER %CPU %MEM COMMAND\n    1 root 0.0 0.1 systemd\n@@end\n";
        let d = parse_dashboard(sample);
        assert_eq!(d.hostname, "web01");
        assert_eq!(d.uptime_seconds, 3600);
        assert_eq!(d.cpu_percent, Some(50.0));
        assert_eq!(d.mem_used_kb, 1000);
        assert_eq!(d.swap_used_kb, 50);
        assert_eq!(d.disks[0].mount, "/");
        assert_eq!(d.interfaces[0].addresses, vec!["10.0.0.5/24"]);
        assert_eq!(d.process_total, 94);
        assert_eq!(d.process_zombie, 1);
        assert_eq!(d.top_processes[0].command, "systemd");
    }
}
