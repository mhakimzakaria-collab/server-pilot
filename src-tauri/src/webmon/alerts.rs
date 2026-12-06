//! Deterministic local alerts with consecutive-sample requirements, cooldown, acknowledgement and history.
//! Alerts never trigger any action on the server (no blocking, no restarts, no configuration changes).
use super::aggregate::Summary;
use super::config::Thresholds;
use super::health::HealthSample;
use super::tail::{SourceState, SourceStatus};
use crate::storage::new_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    pub id: String,
    pub monitor_id: String,
    pub rule: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub first_ts: i64,
    pub last_ts: i64,
    pub resolved_ts: Option<i64>,
    pub acknowledged: bool,
    pub acknowledged_ts: Option<i64>,
}

#[derive(Default, Clone)]
struct RuleState {
    consecutive: u32,
    active: Option<usize>,
    last_fired: Option<i64>,
}

pub struct AlertEngine {
    pub monitor_id: String,
    pub alerts: Vec<Alert>,
    rules: BTreeMap<String, RuleState>,
    pub changed: bool,
}

pub struct Observation<'a> {
    pub now: i64,
    pub ssh_connected: bool,
    pub health: &'a [HealthSample],
    pub recent: &'a Summary,
    pub last_minute_error_lines: u64,
    pub baseline: &'a Summary,
    pub baseline_minutes: u64,
    pub sources: &'a [SourceState],
    pub health_updated: bool,
}

pub const RULES: [(&str, &str); 10] = [
    ("http_timeout", "HTTP timeout"),
    ("http_5xx_spike", "HTTP 5xx spike"),
    ("request_rate_spike", "Request rate spike"),
    ("worker_saturation", "Worker saturation"),
    ("tcp_connections", "High TCP connection count"),
    ("source_failure", "Monitoring source failure"),
    ("ssh_disconnect", "SSH disconnected"),
    ("ip_concentration", "Unusual IP concentration"),
    ("repeated_404", "Repeated 404 pattern"),
    ("error_log_burst", "Error log burst"),
];

impl AlertEngine {
    pub fn new(monitor_id: &str, history: Vec<Alert>) -> Self {
        let mut e = AlertEngine { monitor_id: monitor_id.into(), alerts: history, rules: BTreeMap::new(), changed: false };
        // Alerts left open by a previous run are closed: their condition is re-evaluated from fresh data.
        for a in e.alerts.iter_mut().filter(|a| a.resolved_ts.is_none()) {
            a.resolved_ts = Some(a.last_ts);
            e.changed = true;
        }
        e
    }

    /// `level`: None = condition clear; Some(severity) = condition present this sample.
    fn eval(&mut self, rule: &str, level: Option<&str>, message: String, now: i64, required: u32, cooldown: i64) {
        let st = self.rules.entry(rule.into()).or_default();
        match level {
            None => {
                st.consecutive = 0;
                if let Some(idx) = st.active.take() {
                    if let Some(a) = self.alerts.get_mut(idx) {
                        a.resolved_ts = Some(now);
                        self.changed = true;
                    }
                }
            }
            Some(sev) => {
                st.consecutive += 1;
                if let Some(idx) = st.active {
                    if let Some(a) = self.alerts.get_mut(idx) {
                        a.last_ts = now;
                        a.message = message;
                        if sev == "critical" && a.severity != "critical" {
                            a.severity = "critical".into();
                            a.acknowledged = false;
                        }
                        self.changed = true;
                    }
                    return;
                }
                if st.consecutive < required.max(1) || st.last_fired.is_some_and(|t| now - t < cooldown) {
                    return;
                }
                let title = RULES.iter().find(|(r, _)| *r == rule).map(|(_, t)| *t).unwrap_or(rule);
                self.alerts.push(Alert {
                    id: new_id("al"),
                    monitor_id: self.monitor_id.clone(),
                    rule: rule.into(),
                    severity: sev.into(),
                    title: title.into(),
                    message,
                    first_ts: now,
                    last_ts: now,
                    resolved_ts: None,
                    acknowledged: false,
                    acknowledged_ts: None,
                });
                st.active = Some(self.alerts.len() - 1);
                st.last_fired = Some(now);
                self.changed = true;
            }
        }
        if self.alerts.len() > 1000 {
            let drop = self.alerts.len() - 1000;
            self.alerts.drain(..drop);
            for s in self.rules.values_mut() {
                s.active = s.active.and_then(|i| i.checked_sub(drop));
            }
        }
    }

    pub fn acknowledge(&mut self, id: &str, now: i64) -> bool {
        match self.alerts.iter_mut().find(|a| a.id == id) {
            Some(a) => {
                a.acknowledged = true;
                a.acknowledged_ts = Some(now);
                self.changed = true;
                true
            }
            None => false,
        }
    }

    pub fn evaluate(&mut self, o: &Observation, t: &Thresholds) {
        let now = o.now;
        let n = t.consecutive_samples;
        let cd = t.cooldown_secs as i64;
        self.eval("ssh_disconnect", (!o.ssh_connected).then_some("critical"), "The SSH session for this monitor is closed; collection is paused until it reconnects.".into(), now, 1, cd);
        if !o.ssh_connected {
            return;
        }
        if o.health_updated {
            let h = o.health.last();
            let timeouts = o.health.iter().rev().take_while(|s| s.probe.as_ref().is_some_and(|p| p.kind == "timeout")).count() as u32;
            let probe_msg = h.and_then(|h| h.probe.as_ref()).map(|p| format!("Local probe: {} {}", p.kind, p.detail)).unwrap_or_default();
            self.eval("http_timeout", h.and_then(|h| h.probe.as_ref()).filter(|p| p.kind == "timeout").map(|_| "critical"), format!("{probe_msg} ({timeouts} consecutive)"), now, t.probe_timeout_consecutive, cd);
            let (lvl, msg) = match h.and_then(|h| h.status.as_ref()) {
                Some(s) => match s.utilization {
                    Some(u) if u >= t.worker_util_crit => (Some("critical"), format!("{:.0}% of workers busy ({} / {})", u * 100.0, s.busy_workers.unwrap_or(0), s.max_workers.unwrap_or(0))),
                    Some(u) if u >= t.worker_util_warn => (Some("warning"), format!("{:.0}% of workers busy", u * 100.0)),
                    None if s.idle_workers == Some(0) && s.scoreboard.get("open_slot").copied().unwrap_or(0) == 0 && s.busy_workers.unwrap_or(0) > 0 => (Some("warning"), "No idle workers and no open scoreboard slots".into()),
                    _ => (None, String::new()),
                },
                None => (None, String::new()),
            };
            self.eval("worker_saturation", lvl, msg, now, n, cd);
            let (lvl, msg) = match h.and_then(|h| h.tcp.as_ref()) {
                Some(tcp) if tcp.total >= t.tcp_conn_crit => (Some("critical"), format!("{} TCP connections", tcp.total)),
                Some(tcp) if tcp.total >= t.tcp_conn_warn => (Some("warning"), format!("{} TCP connections", tcp.total)),
                _ => (None, String::new()),
            };
            self.eval("tcp_connections", lvl, msg, now, n, cd);
        }
        let r = o.recent;
        let (lvl, msg) = match r.error_rate {
            Some(e) if r.requests >= t.min_requests_for_rate && e >= t.error_rate_crit => (Some("critical"), format!("{:.1}% 5xx ({} of {} requests, last 5 min)", e * 100.0, r.status[5], r.requests)),
            Some(e) if r.requests >= t.min_requests_for_rate && e >= t.error_rate_warn => (Some("warning"), format!("{:.1}% 5xx ({} of {} requests, last 5 min)", e * 100.0, r.status[5], r.requests)),
            _ => (None, String::new()),
        };
        self.eval("http_5xx_spike", lvl, msg, now, n, cd);
        let spike = if o.baseline_minutes >= 30 && o.baseline.requests > 0 {
            let base = o.baseline.requests as f64 / o.baseline_minutes as f64;
            (r.rpm >= (base * t.rpm_spike_factor).max(t.rpm_spike_min as f64)).then(|| format!("{:.0} req/min vs baseline {:.0} req/min", r.rpm, base))
        } else {
            None
        };
        self.eval("request_rate_spike", spike.as_ref().map(|_| "warning"), spike.unwrap_or_default(), now, n, cd);
        let conc = r.top_ips.first().filter(|ip| ip.share >= t.ip_share_warn && r.requests >= t.min_requests_for_rate.max(50));
        self.eval("ip_concentration", conc.map(|_| "warning"), conc.map(|ip| format!("{} sent {:.0}% of requests in the last 5 min (evidence only; not a maliciousness verdict)", ip.ip, ip.share * 100.0)).unwrap_or_default(), now, n, cd);
        let nf = r.top_ips.iter().filter(|ip| ip.nf >= t.not_found_per_ip_warn).max_by_key(|ip| ip.nf);
        self.eval("repeated_404", nf.map(|_| "warning"), nf.map(|ip| format!("{} received {} × 404 in the last 5 min", ip.ip, ip.nf)).unwrap_or_default(), now, n, cd);
        let burst = o.last_minute_error_lines;
        let lvl = if burst >= t.error_log_burst_per_min * 4 { Some("critical") } else if burst >= t.error_log_burst_per_min { Some("warning") } else { None };
        self.eval("error_log_burst", lvl, format!("{burst} error-log lines in the last full minute"), now, 1, cd);
        let failing: Vec<String> = o.sources.iter().filter(|s| matches!(s.status, SourceStatus::Missing | SourceStatus::PermissionDenied | SourceStatus::Error)).map(|s| format!("{} ({:?})", s.label, s.status)).collect();
        self.eval("source_failure", (!failing.is_empty()).then_some("warning"), failing.join(", "), now, n, cd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::health::ProbeResult;

    fn obs<'a>(now: i64, h: &'a [HealthSample], r: &'a Summary, b: &'a Summary) -> Observation<'a> {
        Observation { now, ssh_connected: true, health: h, recent: r, last_minute_error_lines: 0, baseline: b, baseline_minutes: 60, sources: &[], health_updated: true }
    }

    #[test]
    fn consecutive_samples_cooldown_resolution_and_ack() {
        let t = Thresholds { consecutive_samples: 2, cooldown_secs: 600, ..Default::default() };
        let mut e = AlertEngine::new("wm-1", vec![]);
        let base = Summary::default();
        let mut bad = Summary { requests: 100, ..Default::default() };
        bad.status[5] = 30;
        bad.error_rate = Some(0.3);
        let good = Summary { requests: 100, error_rate: Some(0.0), ..Default::default() };
        e.evaluate(&obs(100, &[], &bad, &base), &t);
        assert!(e.alerts.is_empty(), "one sample is not enough");
        e.evaluate(&obs(110, &[], &bad, &base), &t);
        assert_eq!(e.alerts.len(), 1);
        assert_eq!(e.alerts[0].severity, "critical");
        e.evaluate(&obs(120, &[], &bad, &base), &t);
        assert_eq!(e.alerts.len(), 1, "an active alert is updated, not duplicated");
        assert_eq!(e.alerts[0].last_ts, 120);
        assert!(e.acknowledge(&e.alerts[0].id.clone(), 125));
        e.evaluate(&obs(130, &[], &good, &base), &t);
        assert_eq!(e.alerts[0].resolved_ts, Some(130));
        e.evaluate(&obs(140, &[], &bad, &base), &t);
        e.evaluate(&obs(150, &[], &bad, &base), &t);
        assert_eq!(e.alerts.len(), 1, "cooldown suppresses re-firing (flapping)");
        e.evaluate(&obs(800, &[], &bad, &base), &t);
        assert_eq!(e.alerts.len(), 2, "after cooldown it fires again");
    }

    #[test]
    fn probe_timeouts_and_ssh_disconnect() {
        let t = Thresholds::default();
        let mut e = AlertEngine::new("wm-1", vec![]);
        let s = Summary::default();
        let to = HealthSample { probe: Some(ProbeResult { kind: "timeout".into(), ..Default::default() }), ..Default::default() };
        let h1 = vec![to.clone()];
        e.evaluate(&obs(10, &h1, &s, &s), &t);
        assert!(e.alerts.iter().all(|a| a.rule != "http_timeout"));
        let h2 = vec![to.clone(), to];
        e.evaluate(&obs(20, &h2, &s, &s), &t);
        assert!(e.alerts.iter().any(|a| a.rule == "http_timeout" && a.severity == "critical"));
        let mut o = obs(30, &h2, &s, &s);
        o.ssh_connected = false;
        e.evaluate(&o, &t);
        assert!(e.alerts.iter().any(|a| a.rule == "ssh_disconnect"));
        let reopened = AlertEngine::new("wm-1", e.alerts.clone());
        assert!(reopened.alerts.iter().all(|a| a.resolved_ts.is_some()), "stale open alerts are closed on restart");
    }
}
