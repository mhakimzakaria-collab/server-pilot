//! Web availability diagnosis: correlates SSH, service state, probes, workers, TCP, request/error rates,
//! system pressure and error-log evidence into findings with explicit evidence, confidence and missing
//! signals. Rules are deterministic; a cause (PHP, database, network) is only *suggested* when the logs
//! contain supporting evidence, and never asserted as the root cause.
use super::aggregate::Summary;
use super::config::Thresholds;
use super::health::HealthSample;
use super::tail::{SourceState, SourceStatus};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub code: String,
    pub title: String,
    pub severity: String,   // info | warning | critical
    pub confidence: String, // low | medium | high
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Diagnosis {
    pub generated_at: i64,
    pub state: String,
    pub headline: String,
    pub findings: Vec<Finding>,
    pub missing_signals: Vec<String>,
    pub signals: Vec<(String, String)>,
}

pub struct DiagnosisInput<'a> {
    pub now: i64,
    pub ssh_connected: bool,
    pub health: &'a [HealthSample],
    pub recent: &'a Summary,
    pub baseline: &'a Summary,
    pub baseline_minutes: u64,
    pub sources: &'a [SourceState],
    pub thresholds: &'a Thresholds,
    pub has_duration_field: bool,
    pub status_enabled: bool,
    pub probe_enabled: bool,
    pub external_configured: bool,
    pub service_configured: bool,
    pub tcp_ports: &'a [u16],
}

fn f(code: &str, title: &str, severity: &str, confidence: &str, evidence: Vec<String>) -> Finding {
    Finding { code: code.into(), title: title.into(), severity: severity.into(), confidence: confidence.into(), evidence }
}

fn pct(v: f64) -> String {
    format!("{:.1}%", v * 100.0)
}

pub fn diagnose(i: &DiagnosisInput) -> Diagnosis {
    let t = i.thresholds;
    let mut findings: Vec<Finding> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut signals: Vec<(String, String)> = Vec::new();
    let latest = i.health.last();
    let fresh = latest.filter(|h| i.now - h.ts <= 180);
    let cats = |name: &str| i.recent.error_categories.iter().find(|(c, _)| c == name).map(|(_, n)| *n).unwrap_or(0);

    signals.push(("SSH".into(), if i.ssh_connected { "connected".into() } else { "not connected".into() }));
    if !i.ssh_connected {
        findings.push(f("ssh_unreachable", "SSH session is not connected", "critical", "high", vec!["No live SSH session for this server; no server-side signals can be collected.".into()]));
    }
    if latest.is_none() {
        missing.push("No health sample collected yet (service state, probe, workers, TCP).".into());
    } else if fresh.is_none() {
        missing.push(format!("Latest health sample is stale ({}s old); it is not used as current evidence.", i.now - latest.map(|h| h.ts).unwrap_or(i.now)));
    }

    // Service and probes.
    let mut web_down = false;
    if let Some(h) = fresh {
        match h.service_active {
            Some(true) => signals.push(("Service".into(), "active".into())),
            Some(false) => {
                signals.push(("Service".into(), "inactive".into()));
                findings.push(f("service_stopped", "Web server service is not running", "critical", "high", vec![format!("Service manager reports: {}", h.service_detail.lines().next().unwrap_or(""))]));
                web_down = true;
            }
            None => {
                if !i.service_configured {
                    missing.push("Service name not configured: service state unknown.".into());
                }
            }
        }
        match &h.probe {
            Some(p) => {
                signals.push(("Local HTTP probe".into(), format!("{}{}{}", p.kind, p.http_code.map(|c| format!(" HTTP {c}")).unwrap_or_default(), p.time_ms.map(|m| format!(" in {m:.0} ms")).unwrap_or_default())));
                let timeouts = i.health.iter().rev().take(5).take_while(|s| s.probe.as_ref().is_some_and(|p| p.kind == "timeout")).count();
                match p.kind.as_str() {
                    "timeout" if h.service_active != Some(false) => {
                        web_down = true;
                        findings.push(f(
                            "http_timeout",
                            "Web server is running but HTTP requests time out",
                            "critical",
                            if timeouts >= 2 { "high" } else { "medium" },
                            vec![format!("Local probe timed out ({timeouts} consecutive sample(s)); {}", p.detail), "The service process is up, so requests are accepted but not answered in time (queued, workers busy, or a slow backend).".into()],
                        ));
                    }
                    "refused" if h.service_active != Some(false) => {
                        web_down = true;
                        findings.push(f("http_refused", "Nothing accepts connections on the probed port", "critical", "high", vec![format!("Local probe: connection refused ({})", p.detail)]));
                    }
                    "http_error" => findings.push(f("http_5xx_probe", "Local probe returns a server error", "warning", "high", vec![format!("Local probe answered HTTP {}", p.http_code.unwrap_or(0))])),
                    "tls" => findings.push(f("tls_problem", "Local HTTPS probe failed TLS verification", "warning", "medium", vec![p.detail.clone(), "The site may still be reachable; check the certificate or enable 'insecure TLS' for the local probe only.".into()])),
                    "unavailable" => missing.push("curl is not available on the server: no local HTTP probe.".into()),
                    _ => {}
                }
            }
            None => {
                if i.probe_enabled {
                    missing.push("Local HTTP probe result missing.".into());
                } else {
                    missing.push("Local HTTP probe disabled: HTTP availability on the server is not measured.".into());
                }
            }
        }
        match &h.external_probe {
            Some(e) => {
                signals.push(("Probe from this PC".into(), format!("{}{}", e.kind, e.http_code.map(|c| format!(" HTTP {c}")).unwrap_or_default())));
                let local_ok = h.probe.as_ref().is_some_and(|p| p.ok);
                if !e.ok && local_ok {
                    findings.push(f(
                        "external_only_failure",
                        "Site answers on the server but not from this PC",
                        "warning",
                        "medium",
                        vec![format!("Local probe OK, external probe: {} {}", e.kind, e.detail), "Points to network path, firewall, DNS, load balancer or upstream — not to Apache itself. This PC is a single vantage point.".into()],
                    ));
                }
            }
            None => {
                if !i.external_configured {
                    missing.push("External probe not configured: public reachability is not measured (a local probe success does not prove internet availability).".into());
                }
            }
        }
        // Workers.
        match &h.status {
            Some(s) => {
                let busy = s.busy_workers.unwrap_or(0);
                let idle = s.idle_workers.unwrap_or(0);
                signals.push(("Apache workers".into(), format!("{busy} busy / {idle} idle{}", s.max_workers.map(|m| format!(" (limit {m})")).unwrap_or_default())));
                let mut ev = vec![format!("mod_status: BusyWorkers {busy}, IdleWorkers {idle}")];
                if cats("worker_limit") > 0 {
                    ev.push(format!("Error log: {} 'server reached MaxRequestWorkers' message(s) in the last 5 min", cats("worker_limit")));
                }
                if let Some(u) = s.utilization {
                    ev.push(format!("Utilization {} of the configured limit", pct(u)));
                    if u >= t.worker_util_crit {
                        findings.push(f("worker_saturation", "Apache workers are saturated", "critical", "high", ev));
                    } else if u >= t.worker_util_warn {
                        findings.push(f("worker_high", "Apache worker utilization is high", "warning", "high", ev));
                    }
                } else if idle == 0 && s.scoreboard.get("open_slot").copied().unwrap_or(0) == 0 && busy > 0 {
                    ev.push("No idle workers and no open scoreboard slots (MaxRequestWorkers unknown, so utilization is not computed).".into());
                    findings.push(f("worker_saturation", "All Apache worker slots appear busy", "critical", "medium", ev));
                } else if cats("worker_limit") > 0 {
                    findings.push(f("worker_saturation", "Apache reported reaching MaxRequestWorkers", "critical", "high", ev));
                }
                if s.max_workers.is_none() {
                    missing.push("MaxRequestWorkers not known: worker utilization % is not computed (set it in the monitor configuration).".into());
                }
            }
            None => {
                if cats("worker_limit") > 0 {
                    findings.push(f("worker_saturation", "Apache reported reaching MaxRequestWorkers", "critical", "high", vec![format!("Error log: {} worker-limit message(s) in the last 5 min", cats("worker_limit"))]));
                }
                missing.push(match (&h.status_error, i.status_enabled) {
                    (Some(e), _) => format!("Worker metrics unavailable: {e}"),
                    (None, false) => "mod_status disabled in this monitor: worker saturation cannot be measured directly.".into(),
                    (None, true) => "Worker metrics unavailable.".into(),
                });
            }
        }
        // TCP.
        match &h.tcp {
            Some(tcp) => {
                signals.push(("TCP connections".into(), format!("{} on ports {:?}", tcp.total, i.tcp_ports)));
                let syn = tcp.by_state.get("SYN_RECV").copied().unwrap_or(0);
                let mut ev = vec![format!("{} sockets on ports {:?}: {}", tcp.total, i.tcp_ports, tcp.by_state.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", "))];
                if let Some((ip, n)) = tcp.top_remotes.first() {
                    ev.push(format!("Most connections from one address: {ip} ({n})"));
                }
                if tcp.total >= t.tcp_conn_crit {
                    findings.push(f("tcp_pressure", "Very high TCP connection count", "critical", "high", ev));
                } else if tcp.total >= t.tcp_conn_warn {
                    findings.push(f("tcp_pressure", "High TCP connection count", "warning", "high", ev));
                } else if syn >= 100 {
                    findings.push(f("syn_backlog", "Many half-open (SYN_RECV) connections", "warning", "medium", ev));
                }
            }
            None => missing.push(h.tcp_error.clone().unwrap_or_else(|| "TCP connection states unavailable.".into())),
        }
        // System pressure.
        if let Some(sys) = &h.system {
            signals.push(("System".into(), format!("load {:.2} on {} CPU(s){}{}", sys.load1, sys.cpu_count, sys.cpu_percent.map(|c| format!(", CPU {c:.0}%")).unwrap_or_default(), sys.mem_used_percent.map(|m| format!(", memory {m:.0}%")).unwrap_or_default())));
            let mut ev = vec![];
            if sys.cpu_percent.is_some_and(|c| c >= 90.0) {
                ev.push(format!("CPU {:.0}%", sys.cpu_percent.unwrap_or(0.0)));
            }
            if sys.cpu_count > 0 && sys.load1 > 2.0 * sys.cpu_count as f64 {
                ev.push(format!("Load {:.2} > 2 × {} CPUs", sys.load1, sys.cpu_count));
            }
            if !ev.is_empty() {
                findings.push(f("cpu_pressure", "High CPU pressure", "warning", "high", ev));
            }
            let mut mev = vec![];
            if sys.mem_used_percent.is_some_and(|m| m >= 90.0) {
                mev.push(format!("Memory {:.0}% used", sys.mem_used_percent.unwrap_or(0.0)));
            }
            if sys.swap_used_percent.is_some_and(|s| s >= 50.0) {
                mev.push(format!("Swap {:.0}% used", sys.swap_used_percent.unwrap_or(0.0)));
            }
            if cats("memory") > 0 {
                mev.push(format!("Error log: {} out-of-memory message(s)", cats("memory")));
            }
            if !mev.is_empty() {
                findings.push(f("memory_pressure", "High memory pressure", "warning", "high", mev));
            }
        }
    }

    // Traffic and errors (from logs).
    let r = i.recent;
    signals.push(("Requests (last 5 min)".into(), format!("{} ({:.0}/min)", r.requests, r.rpm)));
    if r.requests >= t.min_requests_for_rate {
        if let Some(er) = r.error_rate {
            let ev = vec![format!("{} of {} requests returned 5xx ({})", r.status[5], r.requests, pct(er)), r.top_error_paths.first().map(|p| format!("Top error URL: {} ({} × 5xx)", p.path, p.e5)).unwrap_or_default()];
            if er >= t.error_rate_crit {
                findings.push(f("server_errors", "Elevated server errors (5xx)", "critical", "high", ev));
            } else if er >= t.error_rate_warn {
                findings.push(f("server_errors", "Elevated server errors (5xx)", "warning", "high", ev));
            }
        }
    }
    if i.baseline_minutes >= 30 && i.baseline.requests > 0 {
        let base_rpm = i.baseline.requests as f64 / i.baseline_minutes as f64;
        signals.push(("Baseline".into(), format!("{base_rpm:.0}/min over previous {} min", i.baseline_minutes)));
        if r.rpm >= (base_rpm * t.rpm_spike_factor).max(t.rpm_spike_min as f64) {
            let mut ev = vec![format!("{:.0} req/min now vs {:.0} req/min baseline ({:.1}×)", r.rpm, base_rpm, r.rpm / base_rpm.max(0.01))];
            if let Some(ip) = r.top_ips.first() {
                ev.push(format!("Top client {} sent {} ({})", ip.ip, ip.requests, pct(ip.share)));
            }
            findings.push(f("traffic_spike", "Request volume increased sharply", "warning", "high", ev));
        }
    } else {
        missing.push("Less than 30 minutes of baseline traffic: request-spike comparison not available yet.".into());
    }
    if let Some(ip) = r.top_ips.first() {
        if ip.share >= t.ip_share_warn && r.requests >= t.min_requests_for_rate {
            findings.push(f("ip_concentration", "Traffic concentrated on one client address", "warning", "medium", vec![format!("{} sent {} of {} requests ({}) in the last 5 min", ip.ip, ip.requests, r.requests, pct(ip.share)), "High volume alone does not mean the client is malicious (it may be a proxy, NAT gateway, monitor or crawler).".into()]));
        }
    }
    if r.error_lines >= t.error_log_burst_per_min * 5 {
        findings.push(f("error_burst", "Error log burst", "warning", "high", vec![format!("{} error-log lines in the last 5 min: {}", r.error_lines, r.error_categories.iter().take(5).map(|(c, n)| format!("{c} {n}")).collect::<Vec<_>>().join(", "))]));
    }

    // Backend dependency: only with error-log evidence.
    let backend_ev: Vec<String> = [("database", "database errors (e.g. 'Too many connections', 'MySQL server has gone away', SQLSTATE)"), ("upstream", "upstream timeouts/failures"), ("php_fatal", "PHP fatal errors"), ("memory", "PHP/process out-of-memory errors"), ("timeout", "timeout messages")]
        .iter()
        .filter(|(c, _)| cats(c) > 0)
        .map(|(c, d)| format!("{} × {d}", cats(c)))
        .collect();
    if !backend_ev.is_empty() {
        let corroborated = web_down || r.error_rate.is_some_and(|e| e >= t.error_rate_warn) || findings.iter().any(|f| f.code.starts_with("worker"));
        let mut ev = backend_ev;
        if let (Some(d), Some(b)) = (&r.duration, &i.baseline.duration) {
            if d.p95_ms > b.p95_ms.saturating_mul(2) && d.p95_ms >= 1000 {
                ev.push(format!("Response time p95 {} ms vs {} ms baseline", d.p95_ms, b.p95_ms));
            }
        }
        ev.push("These log messages are supporting evidence only; they do not prove the backend is the root cause.".into());
        findings.push(f("backend_bottleneck", "Potential backend dependency bottleneck (PHP / database)", if corroborated { "warning" } else { "info" }, if corroborated { "medium" } else { "low" }, ev));
    }
    if !i.has_duration_field {
        missing.push("Response duration is not in the configured log format (%D or $request_time): latency is Not Available.".into());
    }
    let bad: Vec<String> = i.sources.iter().filter(|s| matches!(s.status, SourceStatus::Missing | SourceStatus::PermissionDenied | SourceStatus::Error)).map(|s| format!("{}: {}", s.label, s.last_error.clone().unwrap_or_default())).collect();
    if !bad.is_empty() {
        findings.push(f("source_failure", "Some log sources cannot be read", "warning", "high", bad));
    }

    let rank = |s: &str| match s {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    };
    findings.sort_by(|a, b| rank(&b.severity).cmp(&rank(&a.severity)));
    let has = |c: &str| findings.iter().any(|f| f.code == c);
    let state = if !i.ssh_connected {
        "ssh_unreachable"
    } else if has("service_stopped") {
        "apache_stopped"
    } else if has("http_timeout") {
        "apache_running_http_timeout"
    } else if has("http_refused") {
        "ssh_reachable_web_unreachable"
    } else if has("worker_saturation") || has("worker_high") {
        "high_worker_utilization"
    } else if has("tcp_pressure") || has("syn_backlog") {
        "high_connection_pressure"
    } else if has("server_errors") || has("http_5xx_probe") {
        "elevated_server_errors"
    } else if has("backend_bottleneck") && findings.iter().any(|f| f.code == "backend_bottleneck" && f.severity == "warning") {
        "potential_backend_bottleneck"
    } else if has("external_only_failure") {
        "ssh_reachable_web_unreachable"
    } else if fresh.is_none() || (fresh.is_some_and(|h| h.probe.is_none() && h.status.is_none()) && r.requests == 0) {
        "insufficient_evidence"
    } else if findings.iter().any(|f| f.severity != "info") {
        "degraded"
    } else {
        "healthy"
    };
    let headline = match state {
        "healthy" => "No problem detected in the available signals".to_string(),
        "insufficient_evidence" => "Insufficient evidence to diagnose".to_string(),
        _ => findings.first().map(|f| f.title.clone()).unwrap_or_default(),
    };
    Diagnosis { generated_at: i.now, state: state.into(), headline, findings, missing_signals: missing, signals }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::aggregate::{Summary, TopIp};
    use crate::webmon::health::{ModStatus, ProbeResult, TcpStats};

    fn input<'a>(h: &'a [HealthSample], recent: &'a Summary, base: &'a Summary, t: &'a Thresholds) -> DiagnosisInput<'a> {
        DiagnosisInput { now: 1000, ssh_connected: true, health: h, recent, baseline: base, baseline_minutes: 60, sources: &[], thresholds: t, has_duration_field: false, status_enabled: true, probe_enabled: true, external_configured: false, service_configured: true, tcp_ports: &[80, 443] }
    }

    fn probe(kind: &str, code: Option<u16>) -> Option<ProbeResult> {
        Some(ProbeResult { ok: kind == "ok", kind: kind.into(), http_code: code, time_ms: Some(10.0), detail: String::new() })
    }

    #[test]
    fn distinguishes_stopped_timeout_saturation_and_healthy() {
        let t = Thresholds::default();
        let s = Summary::default();
        let stopped = vec![HealthSample { ts: 990, ssh_ok: true, service_active: Some(false), service_detail: "inactive".into(), probe: probe("refused", None), ..Default::default() }];
        assert_eq!(diagnose(&input(&stopped, &s, &s, &t)).state, "apache_stopped");

        let timeout = vec![
            HealthSample { ts: 960, ssh_ok: true, service_active: Some(true), probe: probe("timeout", None), ..Default::default() },
            HealthSample { ts: 990, ssh_ok: true, service_active: Some(true), probe: probe("timeout", None), status: Some(ModStatus { busy_workers: Some(256), idle_workers: Some(0), max_workers: Some(256), utilization: Some(1.0), ..Default::default() }), ..Default::default() },
        ];
        let d = diagnose(&input(&timeout, &s, &s, &t));
        assert_eq!(d.state, "apache_running_http_timeout");
        assert!(d.findings.iter().any(|f| f.code == "http_timeout" && f.confidence == "high"));
        assert!(d.findings.iter().any(|f| f.code == "worker_saturation"));
        assert!(!d.findings.iter().any(|f| f.code == "backend_bottleneck"), "no PHP/DB claim without log evidence");

        let healthy = vec![HealthSample { ts: 990, ssh_ok: true, service_active: Some(true), probe: probe("ok", Some(200)), tcp: Some(TcpStats { total: 10, ..Default::default() }), ..Default::default() }];
        let d = diagnose(&input(&healthy, &s, &s, &t));
        assert_eq!(d.state, "healthy");
        assert!(d.missing_signals.iter().any(|m| m.contains("External probe not configured")));
        assert!(d.missing_signals.iter().any(|m| m.contains("Not Available")));

        let d = diagnose(&input(&[], &s, &s, &t));
        assert_eq!(d.state, "insufficient_evidence");
    }

    #[test]
    fn backend_evidence_is_only_suggested_and_spikes_need_baseline() {
        let t = Thresholds::default();
        let healthy = vec![HealthSample { ts: 990, ssh_ok: true, service_active: Some(true), probe: probe("ok", Some(200)), ..Default::default() }];
        let mut recent = Summary { requests: 1000, rpm: 2000.0, ..Default::default() };
        recent.status = [0, 0, 700, 0, 0, 300];
        recent.error_rate = Some(0.3);
        recent.error_categories = vec![("database".into(), 40)];
        recent.top_ips = vec![TopIp { ip: "203.0.113.1".into(), requests: 600, share: 0.6, ..Default::default() }];
        let base = Summary { requests: 6000, ..Default::default() }; // 100/min
        let d = diagnose(&input(&healthy, &recent, &base, &t));
        assert_eq!(d.state, "elevated_server_errors");
        let b = d.findings.iter().find(|f| f.code == "backend_bottleneck").unwrap();
        assert_eq!(b.confidence, "medium");
        assert!(b.evidence.iter().any(|e| e.contains("do not prove")));
        assert!(d.findings.iter().any(|f| f.code == "traffic_spike"));
        let c = d.findings.iter().find(|f| f.code == "ip_concentration").unwrap();
        assert!(c.evidence.iter().any(|e| e.contains("does not mean the client is malicious")));
        let mut i = input(&healthy, &recent, &base, &t);
        i.baseline_minutes = 10;
        let d = diagnose(&i);
        assert!(!d.findings.iter().any(|f| f.code == "traffic_spike"));
        assert!(d.missing_signals.iter().any(|m| m.contains("baseline")));
    }

    #[test]
    fn external_failure_with_local_success() {
        let t = Thresholds::default();
        let s = Summary::default();
        let h = vec![HealthSample { ts: 990, ssh_ok: true, service_active: Some(true), probe: probe("ok", Some(200)), external_probe: probe("timeout", None), ..Default::default() }];
        let mut i = input(&h, &s, &s, &t);
        i.external_configured = true;
        let d = diagnose(&i);
        assert_eq!(d.state, "ssh_reachable_web_unreachable");
        assert!(d.findings[0].evidence.iter().any(|e| e.contains("not to Apache itself")));
    }
}
