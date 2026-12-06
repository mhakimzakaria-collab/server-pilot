//! Web server health sampling over SSH: service state, local HTTP probe (with Host/SNI), optional Apache
//! mod_status (`?auto`), process count/CPU/RSS, TCP connection states from /proc/net/tcp{,6}, and system
//! pressure (load, CPU, memory). One fixed command template per sample; every section is bounded.
//! Works on CentOS 7 (coreutils, procps, curl 7.29); no Python or modern utilities required.
use super::config::{MonitorConfig, ServerKind, valid_host_name, valid_probe_path, valid_status_url};
use super::remote::Remote;
use crate::error::{AppError, AppResult};
use crate::ssh::sh_quote;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub ok: bool,
    pub kind: String, // ok | http_error | timeout | refused | tls | dns | empty_reply | unavailable | error
    pub http_code: Option<u16>,
    pub time_ms: Option<f64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModStatus {
    pub busy_workers: Option<u64>,
    pub idle_workers: Option<u64>,
    pub total_accesses: Option<u64>,
    pub total_kbytes: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub req_per_sec: Option<f64>,
    pub bytes_per_sec: Option<f64>,
    pub scoreboard: BTreeMap<String, u64>,
    pub scoreboard_slots: u64,
    pub max_workers: Option<u32>,
    /// busy / MaxRequestWorkers, only when the limit is known (configured or discovered). Never guessed.
    pub utilization: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProcStats {
    pub count: u64,
    pub cpu_percent: f64,
    pub rss_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TcpStats {
    pub total: u64,
    pub by_state: BTreeMap<String, u64>,
    pub top_remotes: Vec<(String, u64)>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SystemStats {
    pub load1: f64,
    pub cpu_count: u64,
    pub cpu_percent: Option<f64>,
    pub mem_used_percent: Option<f64>,
    pub swap_used_percent: Option<f64>,
    #[serde(default)]
    pub cpu_jiffies: (u64, u64),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct HealthSample {
    pub ts: i64,
    pub ssh_ok: bool,
    pub service_active: Option<bool>,
    pub service_detail: String,
    pub probe: Option<ProbeResult>,
    pub external_probe: Option<ProbeResult>,
    pub status: Option<ModStatus>,
    pub status_error: Option<String>,
    pub processes: Option<ProcStats>,
    pub tcp: Option<TcpStats>,
    pub tcp_error: Option<String>,
    pub system: Option<SystemStats>,
}

pub fn process_name(c: &MonitorConfig) -> String {
    if !c.service_name.is_empty() {
        return c.service_name.clone();
    }
    match c.server_kind {
        ServerKind::Nginx => "nginx".into(),
        _ => "httpd".into(),
    }
}

fn curl_probe_command(c: &MonitorConfig) -> AppResult<String> {
    let p = &c.probe;
    if !matches!(p.scheme.as_str(), "http" | "https") || !valid_host_name(&p.host) || !valid_probe_path(&p.path) {
        return Err(AppError::invalid("Invalid probe settings."));
    }
    let url = format!("{}://{}:{}{}", p.scheme, p.host, p.port, p.path);
    let is_ip = p.host.parse::<std::net::IpAddr>().is_ok() || p.host.starts_with('[');
    let resolve = if is_ip || p.host == "localhost" { String::new() } else { format!(" --resolve {}", sh_quote(&format!("{}:{}:127.0.0.1", p.host, p.port))?) };
    Ok(format!(
        "curl -sS -o /dev/null -w '%{{http_code}} %{{time_total}}' --noproxy '*' --max-time {t}{k}{resolve} {u} 2>&1; echo \" rc=$?\"",
        t = p.timeout_secs,
        k = if p.insecure_tls { " -k" } else { "" },
        u = sh_quote(&url)?
    ))
}

/// Builds the single health command. All interpolated values are validated and quoted.
pub fn health_command(c: &MonitorConfig) -> AppResult<String> {
    let svc = if c.service_name.is_empty() { None } else { Some(sh_quote(&c.service_name)?) };
    if !c.service_name.is_empty() && !crate::admin::valid_service_name(&c.service_name) {
        return Err(AppError::invalid("Invalid service name."));
    }
    let svc_cmd = match (&svc, c.service_manager.as_str()) {
        (None, _) => "echo unknown".to_string(),
        (Some(s), "systemd") => format!("systemctl is-active {s} 2>&1"),
        (Some(s), "sysv") => format!("service {s} status >/dev/null 2>&1 && echo active || echo \"inactive rc=$?\""),
        (Some(s), _) => format!(
            "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl is-active {s} 2>&1; else service {s} status >/dev/null 2>&1 && echo active || echo \"inactive rc=$?\"; fi"
        ),
    };
    let pname = process_name(c);
    let proc_cmd = if crate::admin::valid_service_name(&pname) { format!("ps -C {} -o pcpu=,rss= 2>/dev/null | head -n 5000", sh_quote(&pname)?) } else { "true".into() };
    let status_cmd = if c.status.enabled && valid_status_url(&c.status.url) {
        let u = sh_quote(&c.status.url)?;
        format!("if command -v curl >/dev/null 2>&1; then curl -s -S --noproxy '*' -m 5 -w '\\n@@status_code %{{http_code}}\\n' {u} 2>&1 | head -c 262144; elif command -v wget >/dev/null 2>&1; then wget -q -T 5 -O - {u} 2>&1 | head -c 262144; else echo '@@nocurl'; fi")
    } else {
        "echo '@@disabled'".into()
    };
    let probe_cmd = if c.probe.enabled { format!("if command -v curl >/dev/null 2>&1; then {}; else echo '@@nocurl'; fi", curl_probe_command(c)?) } else { "echo '@@disabled'".into() };
    Ok(format!(
        "PATH=\"$PATH:/usr/sbin:/sbin\"; LC_ALL=C; export LC_ALL; \
         echo @@svc; {svc_cmd}; \
         echo @@proc; {proc_cmd}; \
         echo @@sys; cat /proc/loadavg 2>/dev/null; head -n 1 /proc/stat 2>/dev/null; grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null; echo \"ncpu $(grep -c '^processor' /proc/cpuinfo 2>/dev/null)\"; \
         echo @@status; {status_cmd}; \
         echo @@probe; {probe_cmd}; \
         echo @@tcp; if [ -r /proc/net/tcp ]; then cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | head -c 6000000; else echo '@@notcp'; fi; echo @@end"
    ))
}

fn sections(text: &str) -> HashMap<&str, &str> {
    let mut map = HashMap::new();
    let mut name: Option<&str> = None;
    let mut start = 0;
    let mut idx = 0;
    for line in text.split_inclusive('\n') {
        let t = line.trim_end();
        if let Some(n) = t.strip_prefix("@@").filter(|n| matches!(*n, "svc" | "proc" | "sys" | "status" | "probe" | "tcp" | "end")) {
            if let Some(prev) = name {
                map.insert(prev, &text[start..idx]);
            }
            name = Some(n);
            start = idx + line.len();
        }
        idx += line.len();
    }
    if let Some(prev) = name {
        map.insert(prev, &text[start..]);
    }
    map
}

pub fn parse_mod_status(body: &str, max_workers: Option<u32>) -> Result<ModStatus, String> {
    let mut s = ModStatus::default();
    let mut seen = false;
    for line in body.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim();
        match k.trim() {
            "BusyWorkers" => {
                s.busy_workers = v.parse().ok();
                seen = true;
            }
            "IdleWorkers" => s.idle_workers = v.parse().ok(),
            "Total Accesses" => s.total_accesses = v.parse().ok(),
            "Total kBytes" => s.total_kbytes = v.parse().ok(),
            "Uptime" => s.uptime_secs = v.parse().ok(),
            "ReqPerSec" => s.req_per_sec = v.parse().ok(),
            "BytesPerSec" => s.bytes_per_sec = v.parse().ok(),
            "Scoreboard" => {
                for ch in v.chars() {
                    let name = match ch {
                        '_' => "waiting",
                        'S' => "starting",
                        'R' => "reading",
                        'W' => "sending",
                        'K' => "keepalive",
                        'D' => "dns",
                        'C' => "closing",
                        'L' => "logging",
                        'G' => "graceful",
                        'I' => "idle_cleanup",
                        '.' => "open_slot",
                        _ => "other",
                    };
                    *s.scoreboard.entry(name.into()).or_default() += 1;
                    s.scoreboard_slots += 1;
                }
            }
            _ => {}
        }
    }
    if !seen {
        let l = body.to_ascii_lowercase();
        let hint = if l.contains("forbidden") || l.contains("403") {
            "access to the status endpoint is forbidden from localhost (check 'Require local' in server-status.conf)"
        } else if l.contains("not found") || l.contains("404") {
            "the status endpoint was not found (mod_status loaded but no <Location /server-status> handler)"
        } else if l.contains("<html") {
            "the endpoint returned HTML, not machine-readable '?auto' output"
        } else if l.contains("couldn't connect") || l.contains("connection refused") || l.contains("failed to connect") {
            "nothing is listening at the status URL"
        } else {
            "no BusyWorkers field in the response"
        };
        return Err(format!("mod_status not usable: {hint}."));
    }
    s.max_workers = max_workers;
    if let (Some(b), Some(m)) = (s.busy_workers, max_workers.filter(|m| *m > 0)) {
        s.utilization = Some(b as f64 / m as f64);
    }
    Ok(s)
}

pub fn parse_probe(text: &str) -> Option<ProbeResult> {
    let t = text.trim();
    if t.contains("@@disabled") {
        return None;
    }
    if t.contains("@@nocurl") {
        return Some(ProbeResult { ok: false, kind: "unavailable".into(), detail: "curl is not installed on the server; local probe unavailable".into(), ..Default::default() });
    }
    let rc: i32 = t.rsplit("rc=").next().and_then(|v| v.trim().parse().ok()).unwrap_or(-1);
    let body = t.rsplit_once(" rc=").map(|(b, _)| b).unwrap_or(t);
    // curl prints "<code> <time>" via -w even on failure (code 000); errors from -sS precede it.
    let tail = body.lines().last().unwrap_or("").trim();
    let mut parts = tail.rsplitn(2, ' ');
    let time_s: Option<f64> = parts.next().and_then(|v| v.parse().ok());
    let code_part = parts.next().unwrap_or("");
    let code: Option<u16> = code_part.chars().rev().take(3).collect::<String>().chars().rev().collect::<String>().parse().ok().filter(|c| *c > 0);
    let detail: String = body.lines().filter(|l| l.starts_with("curl:")).collect::<Vec<_>>().join(" ").chars().take(300).collect();
    let kind = match rc {
        0 => match code {
            Some(c) if c < 500 => "ok",
            Some(_) => "http_error",
            None => "error",
        },
        28 => "timeout",
        7 => "refused",
        6 => "dns",
        35 | 51 | 58 | 59 | 60 | 77 | 83 | 90 | 91 => "tls",
        52 => "empty_reply",
        56 | 55 => "connection_reset",
        _ => "error",
    };
    Some(ProbeResult { ok: kind == "ok", kind: kind.into(), http_code: code, time_ms: time_s.map(|s| s * 1000.0), detail: if detail.is_empty() { format!("curl exit {rc}") } else { detail } })
}

const TCP_STATES: [&str; 12] = ["UNKNOWN", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING"];

fn hex_ip(h: &str) -> Option<String> {
    match h.len() {
        8 => {
            let v = u32::from_str_radix(h, 16).ok()?;
            Some(std::net::Ipv4Addr::from(v.swap_bytes()).to_string())
        }
        32 => {
            let mut bytes = [0u8; 16];
            for w in 0..4 {
                let word = u32::from_str_radix(&h[w * 8..w * 8 + 8], 16).ok()?.swap_bytes();
                bytes[w * 4..w * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            let ip = std::net::Ipv6Addr::from(bytes);
            Some(ip.to_ipv4_mapped().map(|v| v.to_string()).unwrap_or_else(|| ip.to_string()))
        }
        _ => None,
    }
}

/// Counts non-LISTEN sockets whose *local* port is one of `ports`, by state, plus top remote addresses.
pub fn parse_proc_net_tcp(text: &str, ports: &[u16], truncated: bool) -> TcpStats {
    let mut s = TcpStats { truncated, ..Default::default() };
    let mut remotes: HashMap<String, u64> = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || !f[0].ends_with(':') {
            continue;
        }
        let (Some((_, lport)), Some((rip, _))) = (f[1].split_once(':'), f[2].split_once(':')) else { continue };
        let Ok(lport) = u16::from_str_radix(lport, 16) else { continue };
        let st = usize::from_str_radix(f[3], 16).unwrap_or(0);
        if st == 10 || !ports.contains(&lport) {
            continue;
        }
        let name = TCP_STATES.get(st).copied().unwrap_or("UNKNOWN");
        *s.by_state.entry(name.into()).or_default() += 1;
        s.total += 1;
        if matches!(st, 1 | 3) {
            if let Some(ip) = hex_ip(rip) {
                *remotes.entry(ip).or_default() += 1;
            }
        }
    }
    let mut v: Vec<(String, u64)> = remotes.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(15);
    s.top_remotes = v;
    s
}

fn parse_sys(text: &str, prev: Option<&SystemStats>) -> Option<SystemStats> {
    let mut s = SystemStats::default();
    let mut mem: HashMap<&str, u64> = HashMap::new();
    let mut have = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        if f[0] == "cpu" {
            let vals: Vec<u64> = f[1..].iter().filter_map(|v| v.parse().ok()).collect();
            let total: u64 = vals.iter().sum();
            let idle = vals.get(3).copied().unwrap_or(0) + vals.get(4).copied().unwrap_or(0);
            s.cpu_jiffies = (total, idle);
        } else if f[0] == "ncpu" {
            s.cpu_count = f.get(1).and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if f[0].ends_with(':') {
            mem.insert(f[0].trim_end_matches(':'), f.get(1).and_then(|v| v.parse().ok()).unwrap_or(0));
        } else if f.len() >= 3 && f[0].contains('.') {
            s.load1 = f[0].parse().unwrap_or(0.0);
            have = true;
        }
    }
    if let Some(p) = prev {
        let (t0, i0) = p.cpu_jiffies;
        let (t1, i1) = s.cpu_jiffies;
        if t1 > t0 && i1 >= i0 {
            s.cpu_percent = Some(100.0 * (1.0 - (i1 - i0) as f64 / (t1 - t0) as f64));
        }
    }
    if let Some(&total) = mem.get("MemTotal").filter(|t| **t > 0) {
        let avail = mem.get("MemAvailable").copied().unwrap_or_else(|| mem.get("MemFree").copied().unwrap_or(0) + mem.get("Buffers").copied().unwrap_or(0) + mem.get("Cached").copied().unwrap_or(0));
        s.mem_used_percent = Some(100.0 * (1.0 - avail as f64 / total as f64));
        have = true;
    }
    if let Some(&st) = mem.get("SwapTotal").filter(|t| **t > 0) {
        s.swap_used_percent = Some(100.0 * (1.0 - mem.get("SwapFree").copied().unwrap_or(0) as f64 / st as f64));
    }
    have.then_some(s)
}

pub fn parse_health(text: &str, c: &MonitorConfig, prev: Option<&HealthSample>, truncated: bool, now: i64) -> HealthSample {
    let sec = sections(text);
    let mut h = HealthSample { ts: now, ssh_ok: true, ..Default::default() };
    if let Some(svc) = sec.get("svc") {
        let t = svc.trim();
        h.service_detail = t.chars().take(200).collect();
        h.service_active = match t.lines().next().unwrap_or("") {
            "active" | "reloading" => Some(true),
            "unknown" if c.service_name.is_empty() => None,
            "" => None,
            _ => Some(false),
        };
    }
    if let Some(p) = sec.get("proc") {
        let mut ps = ProcStats::default();
        for line in p.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 2 {
                if let (Ok(cpu), Ok(rss)) = (f[0].parse::<f64>(), f[1].parse::<u64>()) {
                    ps.count += 1;
                    ps.cpu_percent += cpu;
                    ps.rss_kb += rss;
                }
            }
        }
        h.processes = Some(ps);
    }
    h.system = sec.get("sys").and_then(|s| parse_sys(s, prev.and_then(|p| p.system.as_ref())));
    if let Some(st) = sec.get("status") {
        let t = st.trim();
        if t.contains("@@disabled") {
        } else if t.contains("@@nocurl") {
            h.status_error = Some("Neither curl nor wget is available on the server.".into());
        } else {
            let (body, code) = match t.rsplit_once("@@status_code ") {
                Some((b, c)) => (b, c.trim().parse::<u16>().ok()),
                None => (t, None),
            };
            match parse_mod_status(body, c.status.max_workers) {
                Ok(s) => h.status = Some(s),
                Err(e) => h.status_error = Some(match code {
                    Some(code) if code != 200 => format!("{e} (HTTP {code})"),
                    _ => e,
                }),
            }
        }
    }
    h.probe = sec.get("probe").and_then(|p| parse_probe(p));
    if let Some(t) = sec.get("tcp") {
        if t.contains("@@notcp") {
            h.tcp_error = Some("/proc/net/tcp is not readable on this server.".into());
        } else {
            h.tcp = Some(parse_proc_net_tcp(t, &c.limits.tcp_ports, truncated));
        }
    }
    h
}

pub async fn sample(remote: &dyn Remote, c: &MonitorConfig, prev: Option<&HealthSample>, now: i64) -> AppResult<HealthSample> {
    let cmd = health_command(c)?;
    let timeout = Duration::from_secs(c.limits.command_timeout_secs.max(c.probe.timeout_secs + 10));
    let out = remote.run(&cmd, timeout, 8 * 1024 * 1024).await?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_health(&text, c, prev, out.truncated, now))
}

/// Probe from this PC (public reachability as seen from the operator's network, not from the server).
pub async fn external_probe(url: &str, timeout_secs: u64) -> ProbeResult {
    let client = match reqwest::Client::builder().timeout(Duration::from_secs(timeout_secs.clamp(1, 60))).redirect(reqwest::redirect::Policy::limited(3)).build() {
        Ok(c) => c,
        Err(e) => return ProbeResult { ok: false, kind: "error".into(), detail: e.to_string(), ..Default::default() },
    };
    let started = std::time::Instant::now();
    match client.get(url).header("User-Agent", "ServerPilot-WebMonitor/1 (health probe)").send().await {
        Ok(r) => {
            let code = r.status().as_u16();
            ProbeResult { ok: code < 500, kind: if code < 500 { "ok" } else { "http_error" }.into(), http_code: Some(code), time_ms: Some(started.elapsed().as_secs_f64() * 1000.0), detail: String::new() }
        }
        Err(e) => {
            let kind = if e.is_timeout() { "timeout" } else if e.is_connect() { "refused" } else { "error" };
            ProbeResult { ok: false, kind: kind.into(), http_code: None, time_ms: Some(started.elapsed().as_secs_f64() * 1000.0), detail: e.to_string().chars().take(300).collect() }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::config::from_template;

    const STATUS_AUTO: &str = "127.0.0.1\nServerVersion: Apache/2.4.6 (CentOS)\nServerMPM: prefork\nTotal Accesses: 123456\nTotal kBytes: 987654\nUptime: 86400\nReqPerSec: 1.42889\nBytesPerSec: 11705.6\nBusyWorkers: 240\nIdleWorkers: 16\nScoreboard: WWWWKKKK____RR..\n";

    #[test]
    fn mod_status_parsing_and_no_invented_utilization() {
        let s = parse_mod_status(STATUS_AUTO, None).unwrap();
        assert_eq!(s.busy_workers, Some(240));
        assert_eq!(s.idle_workers, Some(16));
        assert_eq!(s.total_accesses, Some(123456));
        assert_eq!(s.scoreboard["sending"], 4);
        assert_eq!(s.scoreboard["keepalive"], 4);
        assert_eq!(s.scoreboard["open_slot"], 2);
        assert_eq!(s.scoreboard_slots, 16);
        assert_eq!(s.utilization, None, "limit unknown → no utilization");
        let s = parse_mod_status(STATUS_AUTO, Some(256)).unwrap();
        assert!((s.utilization.unwrap() - 240.0 / 256.0).abs() < 1e-9);
        assert!(parse_mod_status("<html><title>403 Forbidden</title></html>", None).unwrap_err().contains("forbidden"));
        assert!(parse_mod_status("<html>404 Not Found</html>", None).unwrap_err().contains("not found"));
    }

    #[test]
    fn probe_output_classification() {
        assert_eq!(parse_probe("200 0.012345 rc=0").unwrap().kind, "ok");
        let p = parse_probe("503 1.5 rc=0").unwrap();
        assert_eq!((p.kind.as_str(), p.http_code, p.ok), ("http_error", Some(503), false));
        let p = parse_probe("curl: (28) Operation timed out after 10001 milliseconds with 0 bytes received\n000 10.001 rc=28").unwrap();
        assert_eq!((p.kind.as_str(), p.http_code), ("timeout", None));
        assert!(p.detail.contains("timed out"));
        assert_eq!(parse_probe("curl: (7) Failed connect to localhost:80; Connection refused\n000 0.001 rc=7").unwrap().kind, "refused");
        assert_eq!(parse_probe("curl: (60) Peer's certificate issuer has been marked as not trusted\n000 0.2 rc=60").unwrap().kind, "tls");
        assert_eq!(parse_probe("@@nocurl").unwrap().kind, "unavailable");
        assert!(parse_probe("@@disabled").is_none());
    }

    #[test]
    fn proc_net_tcp_counts_ports_states_and_remotes() {
        // local 0.0.0.0:80 LISTEN; two ESTABLISHED from 10.0.0.1 to :80; one TIME_WAIT on :443; one :22 ignored.
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n\
   1: 0100007F:0050 0100000A:C350 01 00000000:00000000 00:00000000 00000000    48        0 2\n\
   2: 0100007F:0050 0100000A:C351 01 00000000:00000000 00:00000000 00000000    48        0 3\n\
   3: 0100007F:01BB 0200000A:C352 06 00000000:00000000 00:00000000 00000000     0        0 0\n\
   4: 0100007F:0016 0300000A:C353 01 00000000:00000000 00:00000000 00000000     0        0 4\n";
        // IPv6 ESTABLISHED on :443 from 2001:db8::1 (little-endian words) and an IPv4-mapped peer.
        let v6 = "  sl  local_address                         remote_address                        st\n\
   0: 00000000000000000000000000000000:01BB B80D0120000000000000000001000000:D431 01 0\n\
   1: 00000000000000000000000000000000:01BB 0000000000000000FFFF00000100000A:D432 03 0\n";
        let s = parse_proc_net_tcp(&format!("{v4}{v6}"), &[80, 443], false);
        assert_eq!(s.total, 5);
        assert_eq!(s.by_state["ESTABLISHED"], 3);
        assert_eq!(s.by_state["TIME_WAIT"], 1);
        assert_eq!(s.by_state["SYN_RECV"], 1);
        assert!(!s.by_state.contains_key("LISTEN"));
        assert_eq!(s.top_remotes[0], ("10.0.0.1".to_string(), 3), "IPv4 + IPv4-mapped v6 peers merge");
        assert!(s.top_remotes.iter().any(|(ip, _)| ip == "2001:db8::1"));
    }

    #[test]
    fn health_command_is_quoted_and_full_sample_parses() {
        let mut c = from_template("apache-rhel", "srv-a", "h").unwrap();
        c.status.max_workers = Some(256);
        let cmd = health_command(&c).unwrap();
        assert!(cmd.contains("systemctl is-active 'httpd'") || cmd.contains("is-active 'httpd'"));
        assert!(cmd.contains("'http://127.0.0.1/server-status?auto'"));
        c.probe.host = "shop.example.com".into();
        c.probe.scheme = "https".into();
        c.probe.port = 443;
        assert!(health_command(&c).unwrap().contains("--resolve 'shop.example.com:443:127.0.0.1'"), "SNI/Host preserved while connecting locally");
        let text = format!(
            "@@svc\nactive\n@@proc\n 1.5 20480\n 0.5 10240\n@@sys\n0.52 0.40 0.30 1/200 999\ncpu  100 0 100 700 100 0 0 0\nMemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 50 kB\nncpu 4\n@@status\n{STATUS_AUTO}\n@@status_code 200\n@@probe\n200 0.05 rc=0\n@@tcp\n   1: 0100007F:01BB 0100000A:C350 01 0\n@@end\n"
        );
        let h = parse_health(&text, &c, None, false, 1);
        assert_eq!(h.service_active, Some(true));
        assert_eq!(h.processes.as_ref().unwrap().count, 2);
        assert_eq!(h.processes.as_ref().unwrap().rss_kb, 30720);
        let sys = h.system.as_ref().unwrap();
        assert_eq!(sys.cpu_count, 4);
        assert!((sys.mem_used_percent.unwrap() - 75.0).abs() < 1e-6);
        assert!(sys.cpu_percent.is_none(), "CPU% needs two samples");
        assert!((h.status.as_ref().unwrap().utilization.unwrap() - 240.0 / 256.0).abs() < 1e-9);
        assert!(h.probe.as_ref().unwrap().ok);
        assert_eq!(h.tcp.as_ref().unwrap().total, 1);
        let text2 = text.replace("cpu  100 0 100 700 100", "cpu  200 0 200 1300 200");
        let h2 = parse_health(&text2, &c, Some(&h), false, 2);
        assert!((h2.system.unwrap().cpu_percent.unwrap() - 100.0 * (1.0 - 700.0 / 900.0)).abs() < 1e-6);
        let h3 = parse_health("@@svc\ninactive\n@@status\n<html>403 Forbidden</html>\n@@status_code 403\n@@tcp\n@@notcp\n@@end\n", &c, None, false, 3);
        assert_eq!(h3.service_active, Some(false));
        assert!(h3.status_error.unwrap().contains("HTTP 403"));
        assert!(h3.tcp_error.is_some());
    }
}
