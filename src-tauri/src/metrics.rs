//! Local metrics history. Samples are recorded only while monitoring runs (dashboard refreshes or the
//! per-session background sampler) — nothing is back-filled or interpolated. Network throughput is derived
//! from counter deltas over elapsed time; counter resets and gaps produce no rate rather than a fake one.
use crate::admin::Dashboard;
use crate::error::{AppError, AppResult, lock_err};
use crate::ssh::Session;
use crate::terminal::Emit;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;

/// Samples further apart than this are treated as a gap (no rate, chart line breaks).
pub const MAX_RATE_GAP_SECS: u64 = 600;
const RETENTION_SECS: u64 = 7 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub ts: u64,
    pub cpu_percent: Option<f64>,
    pub mem_percent: Option<f64>,
    pub mem_used_kb: u64,
    pub mem_total_kb: u64,
    pub swap_percent: Option<f64>,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub root_disk_percent: Option<f64>,
    pub max_disk_percent: Option<f64>,
    /// Cumulative interface counters (sum over non-loopback interfaces) at sample time.
    pub rx_total: u64,
    pub tx_total: u64,
    /// Derived from the previous sample; `None` for the first sample, after a gap, or after a counter reset.
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
}

pub fn sample_from(d: &Dashboard, prev: Option<&Sample>) -> Sample {
    let pct = |used: u64, total: u64| (total > 0).then(|| (used as f64 / total as f64 * 1000.0).round() / 10.0);
    let (rx_total, tx_total) = d.interfaces.iter().filter(|i| i.name != "lo").fold((0u64, 0u64), |a, i| (a.0 + i.rx_bytes, a.1 + i.tx_bytes));
    let ts = d.collected_at;
    let (rx_bps, tx_bps) = match prev {
        Some(p) if ts > p.ts && ts - p.ts <= MAX_RATE_GAP_SECS && rx_total >= p.rx_total && tx_total >= p.tx_total => {
            let dt = (ts - p.ts) as f64;
            (Some((rx_total - p.rx_total) as f64 / dt), Some((tx_total - p.tx_total) as f64 / dt))
        }
        _ => (None, None),
    };
    Sample {
        ts,
        cpu_percent: d.cpu_percent,
        mem_percent: pct(d.mem_used_kb, d.mem_total_kb),
        mem_used_kb: d.mem_used_kb,
        mem_total_kb: d.mem_total_kb,
        swap_percent: pct(d.swap_used_kb, d.swap_total_kb),
        load1: d.load_average[0],
        load5: d.load_average[1],
        load15: d.load_average[2],
        root_disk_percent: d.disks.iter().find(|x| x.mount == "/").map(|x| x.percent),
        max_disk_percent: d.disks.iter().map(|x| x.percent).fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v)))),
        rx_total,
        tx_total,
        rx_bps,
        tx_bps,
    }
}

pub struct MetricsStore {
    dir: PathBuf,
    last: Mutex<BTreeMap<String, Sample>>,
    write: Mutex<()>,
}

pub fn server_key(host: &str, port: u16) -> String {
    let safe: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    format!("{safe}_{port}")
}

impl MetricsStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, last: Mutex::new(BTreeMap::new()), write: Mutex::new(()) }
    }
    fn file(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.jsonl"))
    }

    fn previous(&self, key: &str) -> Option<Sample> {
        if let Some(s) = self.last.lock().ok()?.get(key).cloned() {
            return Some(s);
        }
        let text = std::fs::read_to_string(self.file(key)).ok()?;
        text.lines().rev().find_map(|l| serde_json::from_str(l).ok())
    }

    /// Records a dashboard snapshot and returns the stored sample (with derived rates).
    pub fn record(&self, key: &str, d: &Dashboard) -> AppResult<Sample> {
        let _g = self.write.lock().map_err(lock_err)?;
        let prev = self.previous(key);
        if let Some(p) = &prev {
            if d.collected_at <= p.ts {
                return Ok(p.clone()); // clock went backwards or duplicate second: keep history monotonic
            }
        }
        let sample = sample_from(d, prev.as_ref());
        std::fs::create_dir_all(&self.dir).map_err(|e| AppError::internal(format!("Cannot create metrics folder: {e}")))?;
        let line = serde_json::to_string(&sample).map_err(|e| AppError::internal(e.to_string()))?;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(self.file(key)).map_err(|e| AppError::internal(e.to_string()))?;
        writeln!(f, "{line}").map_err(|e| AppError::internal(e.to_string()))?;
        self.last.lock().map_err(lock_err)?.insert(key.into(), sample.clone());
        Ok(sample)
    }

    pub fn load(&self, key: &str, from: u64, to: u64) -> Vec<Sample> {
        let text = std::fs::read_to_string(self.file(key)).unwrap_or_default();
        text.lines().filter_map(|l| serde_json::from_str::<Sample>(l).ok()).filter(|s| s.ts >= from && s.ts <= to).collect()
    }

    pub fn range(&self, key: &str) -> Option<(u64, u64, usize)> {
        let all = self.load(key, 0, u64::MAX);
        Some((all.first()?.ts, all.last()?.ts, all.len()))
    }

    /// Drops samples older than the retention window (rewrites the file atomically).
    pub fn prune(&self, key: &str, now: u64) -> AppResult<usize> {
        let _g = self.write.lock().map_err(lock_err)?;
        let all = self.load(key, 0, u64::MAX);
        let keep: Vec<_> = all.iter().filter(|s| s.ts + RETENTION_SECS >= now).collect();
        if keep.len() == all.len() {
            return Ok(0);
        }
        let body: String = keep.iter().filter_map(|s| serde_json::to_string(s).ok()).map(|l| l + "\n").collect();
        crate::storage::atomic_write(&self.file(key), body.as_bytes())?;
        Ok(all.len() - keep.len())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Averages samples into at most `max_points` buckets (for charting long windows). Gaps are preserved:
/// a bucket with no samples is simply absent.
pub fn downsample(samples: &[Sample], max_points: usize) -> Vec<Sample> {
    if samples.len() <= max_points || max_points == 0 {
        return samples.to_vec();
    }
    let (first, last) = (samples[0].ts, samples[samples.len() - 1].ts);
    let span = (last - first).max(1);
    let width = span.div_ceil(max_points as u64).max(1);
    let mut out: Vec<Sample> = Vec::new();
    let mut bucket: Vec<&Sample> = Vec::new();
    let mut bucket_idx = 0u64;
    let avg = |v: Vec<f64>| (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64);
    let flush = |bucket: &mut Vec<&Sample>, out: &mut Vec<Sample>| {
        if bucket.is_empty() {
            return;
        }
        let last = bucket[bucket.len() - 1];
        out.push(Sample {
            ts: last.ts,
            cpu_percent: avg(bucket.iter().filter_map(|s| s.cpu_percent).collect()),
            mem_percent: avg(bucket.iter().filter_map(|s| s.mem_percent).collect()),
            mem_used_kb: last.mem_used_kb,
            mem_total_kb: last.mem_total_kb,
            swap_percent: avg(bucket.iter().filter_map(|s| s.swap_percent).collect()),
            load1: avg(bucket.iter().map(|s| s.load1).collect()).unwrap_or(0.0),
            load5: avg(bucket.iter().map(|s| s.load5).collect()).unwrap_or(0.0),
            load15: avg(bucket.iter().map(|s| s.load15).collect()).unwrap_or(0.0),
            root_disk_percent: avg(bucket.iter().filter_map(|s| s.root_disk_percent).collect()),
            max_disk_percent: avg(bucket.iter().filter_map(|s| s.max_disk_percent).collect()),
            rx_total: last.rx_total,
            tx_total: last.tx_total,
            rx_bps: avg(bucket.iter().filter_map(|s| s.rx_bps).collect()),
            tx_bps: avg(bucket.iter().filter_map(|s| s.tx_bps).collect()),
        });
        bucket.clear();
    };
    for s in samples {
        let idx = (s.ts - first) / width;
        if idx != bucket_idx {
            flush(&mut bucket, &mut out);
            bucket_idx = idx;
        }
        bucket.push(s);
    }
    flush(&mut bucket, &mut out);
    out
}

// ------------------------------------------------------------------------------------------------
// Background sampler (one per session, explicit start/stop).

#[derive(Default)]
pub struct Monitors {
    running: Mutex<BTreeMap<String, (u64, oneshot::Sender<()>)>>,
}

impl Monitors {
    pub fn start(&self, session: Arc<Session>, store: Arc<MetricsStore>, interval_secs: u64, emit: Emit) -> AppResult<()> {
        let interval = interval_secs.clamp(5, 3600);
        let sid = session.info.session_id.clone();
        self.stop(&sid);
        let (tx, mut rx) = oneshot::channel();
        self.running.lock().map_err(lock_err)?.insert(sid.clone(), (interval, tx));
        let key = server_key(&session.info.host, session.info.port);
        crate::rt::spawn(async move {
            loop {
                match crate::admin::dashboard(&session.handle).await {
                    Ok(d) => {
                        if let Ok(sample) = store.record(&key, &d) {
                            emit("metrics-sample", serde_json::json!({ "sessionId": sid, "sample": sample, "dashboard": d }));
                        }
                    }
                    Err(e) => {
                        emit("metrics-error", serde_json::json!({ "sessionId": sid, "error": e }));
                        if session.is_closed() {
                            break;
                        }
                    }
                }
                tokio::select! {
                    _ = &mut rx => break,
                    _ = tokio::time::sleep(Duration::from_secs(interval)) => {}
                }
            }
            emit("metrics-stopped", serde_json::json!({ "sessionId": sid }));
        });
        Ok(())
    }
    pub fn stop(&self, session_id: &str) {
        if let Ok(mut m) = self.running.lock() {
            if let Some((_, tx)) = m.remove(session_id) {
                let _ = tx.send(());
            }
        }
    }
    pub fn status(&self, session_id: &str) -> Option<u64> {
        self.running.lock().ok()?.get(session_id).map(|(i, _)| *i)
    }
}

// ------------------------------------------------------------------------------------------------
// CSV exports

pub fn tz_label() -> String {
    "UTC".into()
}

pub fn iso_utc(ts: u64) -> String {
    // Civil-from-days (Howard Hinnant) to avoid a date crate.
    let days = (ts / 86_400) as i64;
    let secs = ts % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, (secs % 3600) / 60, secs % 60)
}

fn f(v: Option<f64>) -> String {
    v.map(|x| format!("{x:.2}")).unwrap_or_default()
}

pub fn snapshot_rows(d: &Dashboard, identity: &str) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut push = |section: &str, item: &str, metric: &str, value: String, unit: &str| rows.push(vec![section.into(), item.into(), metric.into(), value, unit.into()]);
    let ts = iso_utc(d.collected_at);
    push("server", "", "connection", identity.into(), "");
    push("server", "", "collected_at", ts, "ISO-8601 UTC");
    push("server", "", "hostname", d.hostname.clone(), "");
    push("server", "", "os", d.os.clone(), "");
    push("server", "", "kernel", d.kernel.clone(), "");
    push("server", "", "arch", d.arch.clone(), "");
    push("uptime", "", "uptime", d.uptime_seconds.to_string(), "seconds");
    push("load", "", "load1", format!("{:.2}", d.load_average[0]), "");
    push("load", "", "load5", format!("{:.2}", d.load_average[1]), "");
    push("load", "", "load15", format!("{:.2}", d.load_average[2]), "");
    push("cpu", "", "cores", d.cpu_count.to_string(), "count");
    push("cpu", "", "utilization", f(d.cpu_percent), "percent");
    push("memory", "", "total", d.mem_total_kb.to_string(), "KiB");
    push("memory", "", "used", d.mem_used_kb.to_string(), "KiB");
    push("memory", "", "available", d.mem_available_kb.to_string(), "KiB");
    push("swap", "", "total", d.swap_total_kb.to_string(), "KiB");
    push("swap", "", "used", d.swap_used_kb.to_string(), "KiB");
    push("processes", "", "total", d.process_total.to_string(), "count");
    push("processes", "", "running", d.process_running.to_string(), "count");
    push("processes", "", "zombie", d.process_zombie.to_string(), "count");
    for disk in &d.disks {
        push("filesystem", &disk.mount, "device", disk.filesystem.clone(), "");
        push("filesystem", &disk.mount, "size", disk.total_kb.to_string(), "KiB");
        push("filesystem", &disk.mount, "used", disk.used_kb.to_string(), "KiB");
        push("filesystem", &disk.mount, "available", disk.available_kb.to_string(), "KiB");
        push("filesystem", &disk.mount, "use", format!("{:.0}", disk.percent), "percent");
    }
    for i in &d.interfaces {
        push("network", &i.name, "addresses", i.addresses.join(" "), "");
        push("network", &i.name, "rx_total", i.rx_bytes.to_string(), "bytes (since boot)");
        push("network", &i.name, "tx_total", i.tx_bytes.to_string(), "bytes (since boot)");
    }
    rows
}

pub const HISTORY_HEADER: [&str; 15] = [
    "timestamp_utc", "unix_time", "cpu_percent", "mem_percent", "mem_used_kib", "mem_total_kib", "swap_percent", "load1", "load5", "load15",
    "root_disk_percent", "max_disk_percent", "rx_bytes_per_sec", "tx_bytes_per_sec", "server",
];

pub fn history_row(s: &Sample, server: &str) -> Vec<String> {
    vec![
        iso_utc(s.ts), s.ts.to_string(), f(s.cpu_percent), f(s.mem_percent), s.mem_used_kb.to_string(), s.mem_total_kb.to_string(), f(s.swap_percent),
        format!("{:.2}", s.load1), format!("{:.2}", s.load5), format!("{:.2}", s.load15), f(s.root_disk_percent), f(s.max_disk_percent), f(s.rx_bps), f(s.tx_bps),
        server.into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::{DiskUsage, NetInterface};
    fn dash(ts: u64, rx: u64, tx: u64) -> Dashboard {
        Dashboard {
            collected_at: ts,
            mem_total_kb: 1000,
            mem_used_kb: 250,
            cpu_percent: Some(12.5),
            disks: vec![DiskUsage { mount: "/".into(), percent: 40.0, ..Default::default() }, DiskUsage { mount: "/data".into(), percent: 91.0, ..Default::default() }],
            interfaces: vec![
                NetInterface { name: "lo".into(), rx_bytes: 999_999, tx_bytes: 999_999, addresses: vec![] },
                NetInterface { name: "eth0".into(), rx_bytes: rx, tx_bytes: tx, addresses: vec![] },
            ],
            ..Default::default()
        }
    }
    #[test]
    fn rates_come_from_deltas_and_handle_resets_and_gaps() {
        let s1 = sample_from(&dash(1000, 10_000, 5_000), None);
        assert_eq!((s1.rx_bps, s1.tx_bps), (None, None), "first sample has no rate");
        assert_eq!(s1.rx_total, 10_000, "loopback excluded");
        let s2 = sample_from(&dash(1010, 30_000, 6_000), Some(&s1));
        assert_eq!((s2.rx_bps, s2.tx_bps), (Some(2000.0), Some(100.0)));
        let reset = sample_from(&dash(1020, 100, 50), Some(&s2));
        assert_eq!(reset.rx_bps, None, "counter reset (reboot) yields no rate");
        let gap = sample_from(&dash(1020 + MAX_RATE_GAP_SECS + 1, 200, 60), Some(&reset));
        assert_eq!(gap.rx_bps, None, "gap yields no rate");
        assert_eq!(s2.mem_percent, Some(25.0));
        assert_eq!((s2.root_disk_percent, s2.max_disk_percent), (Some(40.0), Some(91.0)));
    }
    #[test]
    fn store_records_monotonic_history_and_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let store = MetricsStore::new(dir.path().join("metrics"));
        store.record("h_22", &dash(1000, 0, 0)).unwrap();
        store.record("h_22", &dash(1005, 500, 0)).unwrap();
        store.record("h_22", &dash(1003, 900, 0)).unwrap(); // older timestamp ignored
        let all = store.load("h_22", 0, u64::MAX);
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].rx_bps, Some(100.0));
        // A fresh store instance continues from the file (rates across restarts).
        let store2 = MetricsStore::new(dir.path().join("metrics"));
        store2.record("h_22", &dash(1010, 1000, 0)).unwrap();
        assert_eq!(store2.load("h_22", 0, u64::MAX)[2].rx_bps, Some(100.0));
        assert_eq!(store2.range("h_22").unwrap(), (1000, 1010, 3));
        assert_eq!(store2.prune("h_22", 1006 + RETENTION_SECS).unwrap(), 2);
    }
    #[test]
    fn downsampling_bounds_points_and_keeps_order() {
        let mut prev = None;
        let samples: Vec<Sample> = (0..5000).map(|i| { let s = sample_from(&dash(i * 5, i * 1000, 0), prev.as_ref()); prev = Some(s.clone()); s }).collect();
        let ds = downsample(&samples, 500);
        assert!(ds.len() <= 501 && ds.len() >= 400, "{}", ds.len());
        assert!(ds.windows(2).all(|w| w[0].ts < w[1].ts));
        assert!((ds[10].rx_bps.unwrap() - 200.0).abs() < 1e-9);
    }
    #[test]
    fn iso_timestamps_and_csv_rows() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_794_700_800), "2026-11-15T00:00:00Z");
        let rows = snapshot_rows(&dash(1_794_700_800, 1, 2), "admin@web:22");
        assert!(rows.iter().any(|r| r[0] == "filesystem" && r[1] == "/data" && r[2] == "use" && r[3] == "91"));
        assert!(rows.iter().any(|r| r[2] == "collected_at" && r[3] == "2026-11-15T00:00:00Z"));
        assert_eq!(history_row(&sample_from(&dash(5, 1, 1), None), "x").len(), HISTORY_HEADER.len());
    }
}
