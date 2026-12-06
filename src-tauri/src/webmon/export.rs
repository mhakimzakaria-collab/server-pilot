//! Formula-injection-safe CSV exports for the Web Monitor. Every export starts with metadata rows (server,
//! monitor, UTC generation time, window, completeness) so a file is never mistaken for complete data.
use super::aggregate::{IpInvestigation, Point, StoredRecord, Summary};
use super::alerts::Alert;
use super::history::Gap;
use crate::export::csv_line;
use crate::metrics::iso_utc;

pub struct Meta<'a> {
    pub server: &'a str,
    pub monitor: &'a str,
    pub window: String,
    pub completeness: String,
}

fn head(kind: &str, m: &Meta) -> String {
    let mut s = String::new();
    for (k, v) in [
        ("export", kind.to_string()),
        ("server", m.server.to_string()),
        ("monitor", m.monitor.to_string()),
        ("generated_utc", iso_utc(crate::storage::now_secs())),
        ("window", m.window.clone()),
        ("completeness", m.completeness.clone()),
        ("redaction", "sensitive query parameters and opaque path tokens are redacted; raw log lines are not exported".to_string()),
    ] {
        s.push_str(&csv_line(&[format!("# {k}"), v]));
    }
    s.push_str("\r\n");
    s
}

fn ts(t: i64) -> String {
    if t <= 0 { String::new() } else { iso_utc(t as u64) }
}

fn o<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map(|x| x.to_string()).unwrap_or_default()
}

pub fn requests_csv(m: &Meta, records: &[&StoredRecord]) -> String {
    let mut s = head("requests", m);
    s.push_str(&csv_line(&["time_utc", "client_ip", "peer_ip", "forwarded_used", "method", "path", "query_redacted", "protocol", "status", "bytes", "duration_ms", "referer", "user_agent", "vhost", "source"].map(String::from)));
    for r in records {
        let x = &r.rec;
        s.push_str(&csv_line(&[
            ts(x.ts),
            o(&x.client),
            o(&x.peer),
            x.forwarded_used.to_string(),
            o(&x.method),
            o(&x.path),
            o(&x.query),
            o(&x.protocol),
            o(&x.status),
            o(&x.bytes),
            x.duration_us.map(|d| format!("{:.3}", d as f64 / 1000.0)).unwrap_or_else(|| "n/a".into()),
            o(&x.referer),
            o(&x.user_agent),
            r.vhost.clone(),
            r.source_id.clone(),
        ]));
    }
    s
}

pub fn ips_csv(m: &Meta, inv: &IpInvestigation) -> String {
    let mut s = head("ip_investigation", m);
    s.push_str(&csv_line(&["ip", "requests", "requests_per_min", "first_seen_utc", "last_seen_utc", "2xx", "3xx", "4xx", "5xx", "404", "401_403", "distinct_paths", "max_in_10s", "share", "top_user_agent", "labels", "evidence"].map(String::from)));
    for r in &inv.rows {
        s.push_str(&csv_line(&[
            r.ip.clone(),
            r.requests.to_string(),
            format!("{:.2}", r.rpm),
            ts(r.first_seen),
            ts(r.last_seen),
            r.status[2].to_string(),
            r.status[3].to_string(),
            r.status[4].to_string(),
            r.status[5].to_string(),
            r.not_found.to_string(),
            r.auth_failures.to_string(),
            r.distinct_paths.to_string(),
            r.max_10s.to_string(),
            format!("{:.4}", r.share),
            r.top_ua.clone(),
            r.labels.iter().map(|l| l.label.clone()).collect::<Vec<_>>().join("; "),
            r.labels.iter().map(|l| l.evidence.clone()).collect::<Vec<_>>().join("; "),
        ]));
    }
    s
}

pub fn series_csv(m: &Meta, summary: &Summary, gaps: &[Gap]) -> String {
    let mut s = head("traffic_per_minute", m);
    s.push_str(&csv_line(&["minute_utc", "requests", "2xx", "3xx", "4xx", "5xx", "peak_rps", "avg_duration_ms", "error_log_lines", "partial"].map(String::from)));
    let row = |p: &Point| csv_line(&[ts(p.ts), p.requests.to_string(), p.s2.to_string(), p.s3.to_string(), p.s4.to_string(), p.s5.to_string(), p.peak_rps.to_string(), p.avg_ms.map(|v| format!("{v:.2}")).unwrap_or_else(|| "n/a".into()), p.error_lines.to_string(), p.partial.to_string()]);
    for p in &summary.series {
        s.push_str(&row(p));
    }
    if !gaps.is_empty() {
        s.push_str("\r\n");
        s.push_str(&csv_line(&["# monitoring_gap_from_utc".to_string(), "gap_to_utc".to_string(), "note".to_string()]));
        for g in gaps {
            s.push_str(&csv_line(&[ts(g.from), ts(g.to), "no data collected (monitoring offline) — not zero traffic".into()]));
        }
    }
    s
}

pub fn alerts_csv(m: &Meta, alerts: &[Alert]) -> String {
    let mut s = head("alerts", m);
    s.push_str(&csv_line(&["first_utc", "last_utc", "resolved_utc", "severity", "rule", "title", "message", "acknowledged"].map(String::from)));
    for a in alerts {
        s.push_str(&csv_line(&[ts(a.first_ts), ts(a.last_ts), a.resolved_ts.map(ts).unwrap_or_default(), a.severity.clone(), a.rule.clone(), a.title.clone(), a.message.clone(), a.acknowledged.to_string()]));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::parse::AccessRecord;

    #[test]
    fn csv_is_formula_safe_and_timestamped() {
        let rec = StoredRecord {
            source_id: "s".into(),
            vhost: "vh".into(),
            rec: AccessRecord { ts: 1_800_000_000, tz_offset_min: 0, client: Some("1.2.3.4".into()), peer: None, forwarded_used: false, method: Some("GET".into()), path: Some("/=cmd|' /C calc'!A0".into()), query: Some("password=[redacted]".into()), protocol: None, status: Some(200), bytes: Some(1), referer: None, user_agent: Some("@evil".into()), duration_us: None, vhost: None },
        };
        let m = Meta { server: "u@h:22", monitor: "m", window: "w".into(), completeness: "sampled: in-memory ring".into() };
        let csv = requests_csv(&m, &[&rec]);
        assert!(csv.contains("# generated_utc"));
        assert!(csv.contains("sampled: in-memory ring"));
        assert!(csv.contains(",'@evil,"), "leading @ neutralised: {csv}");
        assert!(csv.contains("n/a"), "missing duration exported as n/a, not 0");
        assert!(csv.contains("password=[redacted]"));
        let gaps = vec![Gap { from: 1_800_000_000, to: 1_800_000_120 }];
        let csv = series_csv(&m, &Summary::default(), &gaps);
        assert!(csv.contains("not zero traffic"));
    }
}
