//! Local monitoring history: append-only JSON Lines, one file per monitor, kind and UTC day
//! (`webmon/<monitor>/{traffic,health,events}-YYYYMMDD.jsonl`) plus `alerts.json`.
//!
//! JSON Lines (not SQLite) keeps the existing storage architecture (metrics history uses the same scheme), needs
//! no native dependency, and makes retention trivial (delete whole day files). Only aggregated, redacted data
//! is stored: per-minute counts, top-200 IPs/paths per minute, health samples, events. Raw log lines are never
//! persisted. Missing minutes are gaps and are reported as such — never interpolated.
use super::aggregate::{MinuteBucket, Summary, summarise};
use super::alerts::Alert;
use super::health::HealthSample;
use super::parse::civil_from_days;
use crate::error::{AppError, AppResult, lock_err};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEvent {
    pub ts: i64,
    pub kind: String, // collector_started | collector_stopped | ssh_lost | rotation | truncation | skipped | source_error
    pub source: Option<String>,
    pub detail: String,
}

pub struct History {
    root: PathBuf,
    write: Mutex<()>,
}

pub fn day_key(ts: i64) -> String {
    let (y, m, d) = civil_from_days(ts.div_euclid(86400));
    format!("{y:04}{m:02}{d:02}")
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gap {
    pub from: i64,
    pub to: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryResult {
    pub summary: Summary,
    pub gaps: Vec<Gap>,
    pub health: Vec<HealthSample>,
    pub events: Vec<HistoryEvent>,
    pub alerts: Vec<Alert>,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub minutes_recorded: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageUsage {
    pub bytes: u64,
    pub files: u64,
    pub oldest_day: Option<String>,
}

impl History {
    pub fn new(root: PathBuf) -> Self {
        History { root, write: Mutex::new(()) }
    }
    fn dir(&self, monitor: &str) -> AppResult<PathBuf> {
        if !crate::storage::is_safe_id(monitor) {
            return Err(AppError::invalid("Invalid monitor id."));
        }
        Ok(self.root.join(monitor))
    }

    fn append<T: Serialize>(&self, monitor: &str, kind: &str, ts: i64, items: &[T]) -> AppResult<()> {
        if items.is_empty() {
            return Ok(());
        }
        let _g = self.write.lock().map_err(lock_err)?;
        let dir = self.dir(monitor)?;
        std::fs::create_dir_all(&dir).map_err(|e| AppError::internal(format!("Cannot create history folder: {e}")))?;
        let mut body = String::new();
        for it in items {
            body.push_str(&serde_json::to_string(it).map_err(|e| AppError::internal(e.to_string()))?);
            body.push('\n');
        }
        let path = dir.join(format!("{kind}-{}.jsonl", day_key(ts)));
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&path).map_err(|e| AppError::internal(e.to_string()))?;
        f.write_all(body.as_bytes()).map_err(|e| AppError::internal(e.to_string()))
    }

    pub fn append_minutes(&self, monitor: &str, buckets: &[MinuteBucket]) -> AppResult<()> {
        // Group by day so a batch crossing midnight lands in the right files.
        let mut by_day: std::collections::BTreeMap<String, Vec<MinuteBucket>> = Default::default();
        for b in buckets {
            by_day.entry(day_key(b.ts)).or_default().push(b.persisted());
        }
        for v in by_day.values() {
            self.append(monitor, "traffic", v[0].ts, v)?;
        }
        Ok(())
    }
    pub fn append_health(&self, monitor: &str, h: &HealthSample) -> AppResult<()> {
        self.append(monitor, "health", h.ts, std::slice::from_ref(h))
    }
    pub fn append_event(&self, monitor: &str, e: &HistoryEvent) -> AppResult<()> {
        self.append(monitor, "events", e.ts, std::slice::from_ref(e))
    }

    pub fn save_alerts(&self, monitor: &str, alerts: &[Alert]) -> AppResult<()> {
        let dir = self.dir(monitor)?;
        std::fs::create_dir_all(&dir).map_err(|e| AppError::internal(e.to_string()))?;
        crate::storage::write_json(&dir.join("alerts.json"), &alerts.to_vec())
    }
    pub fn load_alerts(&self, monitor: &str) -> Vec<Alert> {
        self.dir(monitor).ok().and_then(|d| crate::storage::read_json::<Vec<Alert>>(&d.join("alerts.json")).ok()).unwrap_or_default()
    }

    fn day_files(&self, monitor: &str, kind: &str) -> Vec<(String, PathBuf)> {
        let Ok(dir) = self.dir(monitor) else { return vec![] };
        let prefix = format!("{kind}-");
        let mut v: Vec<(String, PathBuf)> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        let day = name.strip_prefix(&prefix)?.strip_suffix(".jsonl")?.to_string();
                        (day.len() == 8 && day.chars().all(|c| c.is_ascii_digit())).then(|| (day, e.path()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    fn load<T: DeserializeOwned>(&self, monitor: &str, kind: &str, from: i64, to: i64, ts: impl Fn(&T) -> i64) -> Vec<T> {
        let (lo, hi) = (day_key(from), day_key(to));
        let mut out = Vec::new();
        for (day, path) in self.day_files(monitor, kind) {
            if day < lo || day > hi {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            out.extend(text.lines().filter_map(|l| serde_json::from_str::<T>(l).ok()).filter(|x| {
                let t = ts(x);
                t >= from && t <= to
            }));
        }
        out
    }

    pub fn minutes(&self, monitor: &str, from: i64, to: i64) -> Vec<MinuteBucket> {
        self.load::<MinuteBucket>(monitor, "traffic", from, to, |b| b.ts)
    }
    pub fn health(&self, monitor: &str, from: i64, to: i64) -> Vec<HealthSample> {
        self.load::<HealthSample>(monitor, "health", from, to, |h| h.ts)
    }
    pub fn events(&self, monitor: &str, from: i64, to: i64) -> Vec<HistoryEvent> {
        self.load::<HistoryEvent>(monitor, "events", from, to, |e| e.ts)
    }

    pub fn query(&self, monitor: &str, from: i64, to: i64, vhost: Option<&str>, top: usize) -> HistoryResult {
        let mut minutes = self.minutes(monitor, from, to);
        minutes.retain(|b| vhost.is_none_or(|v| b.vhost == v));
        minutes.sort_by_key(|b| b.ts);
        let gaps = find_gaps(minutes.iter().map(|b| b.ts), from, to);
        let mut recorded: Vec<i64> = minutes.iter().map(|b| b.ts).collect();
        recorded.dedup();
        let summary = summarise(minutes.iter(), from, to, top, false);
        let mut health = self.health(monitor, from, to);
        health.sort_by_key(|h| h.ts);
        if health.len() > 2000 {
            let step = health.len().div_ceil(2000);
            health = health.into_iter().step_by(step).collect();
        }
        let alerts = self.load_alerts(monitor).into_iter().filter(|a| a.first_ts <= to && a.resolved_ts.unwrap_or(i64::MAX) >= from).collect();
        HistoryResult { first: recorded.first().copied(), last: recorded.last().copied(), minutes_recorded: recorded.len() as u64, summary, gaps, health, events: self.events(monitor, from, to), alerts }
    }

    pub fn usage(&self, monitor: &str) -> StorageUsage {
        let mut u = StorageUsage { bytes: 0, files: 0, oldest_day: None };
        let Ok(dir) = self.dir(monitor) else { return u };
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    u.bytes += m.len();
                    u.files += 1;
                }
            }
        }
        u.oldest_day = ["traffic", "health", "events"].iter().filter_map(|k| self.day_files(monitor, k).first().map(|d| d.0.clone())).min();
        u
    }

    /// Deletes day files older than `days`, then the oldest days until the monitor uses at most `max_mb`.
    pub fn enforce_retention(&self, monitor: &str, days: u32, max_mb: u64, now: i64) -> AppResult<u64> {
        let _g = self.write.lock().map_err(lock_err)?;
        let cutoff = day_key(now - days as i64 * 86400);
        let mut removed = 0;
        let mut all: Vec<(String, PathBuf)> = ["traffic", "health", "events"].iter().flat_map(|k| self.day_files(monitor, k)).collect();
        all.sort();
        for (day, p) in &all {
            if *day < cutoff && std::fs::remove_file(p).is_ok() {
                removed += 1;
            }
        }
        let size = |v: &[(String, PathBuf)]| v.iter().filter_map(|(_, p)| std::fs::metadata(p).ok()).map(|m| m.len()).sum::<u64>();
        let mut left: Vec<(String, PathBuf)> = all.into_iter().filter(|(_, p)| p.exists()).collect();
        let limit = max_mb * 1024 * 1024;
        while size(&left) > limit && left.len() > 1 {
            let oldest = left[0].0.clone();
            if oldest == day_key(now) {
                break; // never delete the current day
            }
            for (_, p) in left.iter().filter(|(d, _)| *d == oldest) {
                if std::fs::remove_file(p).is_ok() {
                    removed += 1;
                }
            }
            left.retain(|(d, _)| *d != oldest);
        }
        Ok(removed)
    }

    pub fn delete_monitor(&self, monitor: &str) -> AppResult<()> {
        let dir = self.dir(monitor)?;
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| AppError::internal(e.to_string()))?;
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Minutes in [from, to] with no recorded bucket, merged into intervals. Gaps are reported, never filled.
pub fn find_gaps(recorded: impl Iterator<Item = i64>, from: i64, to: i64) -> Vec<Gap> {
    let set: std::collections::BTreeSet<i64> = recorded.collect();
    let mut gaps: Vec<Gap> = Vec::new();
    let mut m = from.div_euclid(60) * 60;
    let end = to.div_euclid(60) * 60;
    let mut count = 0;
    while m <= end && count < 600_000 {
        if !set.contains(&m) {
            match gaps.last_mut() {
                Some(g) if g.to == m => g.to = m + 60,
                _ => gaps.push(Gap { from: m, to: m + 60 }),
            }
        }
        m += 60;
        count += 1;
    }
    gaps
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::aggregate::MinuteBucket;

    #[test]
    fn day_files_query_gaps_and_retention() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::new(dir.path().to_path_buf());
        let day0 = 1_800_000_000 - 1_800_000_000 % 86400;
        let mut buckets = vec![];
        for m in [0, 1, 2, 5, 6] {
            let mut b = MinuteBucket::new(day0 + m * 60, "vh");
            b.requests = 10;
            b.status[2] = 10;
            buckets.push(b);
        }
        h.append_minutes("wm-1", &buckets).unwrap();
        let r = h.query("wm-1", day0, day0 + 7 * 60 - 1, None, 10);
        assert_eq!(r.summary.requests, 50);
        assert_eq!(r.minutes_recorded, 5);
        assert_eq!(r.gaps.len(), 1);
        assert_eq!((r.gaps[0].from, r.gaps[0].to), (day0 + 180, day0 + 300), "minutes 3-4 are a gap, not zeros");
        // Old day files are removed by age; the quota keeps the newest days.
        let old = day0 - 10 * 86400;
        h.append_minutes("wm-1", &[MinuteBucket::new(old, "vh")]).unwrap();
        h.append_event("wm-1", &HistoryEvent { ts: old, kind: "collector_started".into(), source: None, detail: String::new() }).unwrap();
        assert_eq!(h.usage("wm-1").oldest_day, Some(day_key(old)));
        let removed = h.enforce_retention("wm-1", 7, 200, day0 + 3600).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(h.usage("wm-1").oldest_day, Some(day_key(day0)));
        assert!(h.dir("../escape").is_err());
    }

    #[test]
    fn quota_deletes_oldest_days_first() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::new(dir.path().to_path_buf());
        let now = 1_800_000_000;
        for d in 1..=3 {
            let ts = now - d * 86400;
            let mut b = MinuteBucket::new(ts - ts % 60, "vh");
            for i in 0..3000 {
                b.paths.insert(format!("/padding/{i}/{}", "x".repeat(200)), Default::default());
            }
            h.append_minutes("wm-q", &[b]).unwrap();
        }
        // Each day is ~40 KB after top-200 truncation; force a tiny quota via max_mb=0 → clamp to keep one day.
        let before = h.usage("wm-q").files;
        h.enforce_retention("wm-q", 30, 0, now).unwrap();
        let after = h.usage("wm-q");
        assert!(after.files < before);
        assert_eq!(after.oldest_day, Some(day_key(now - 86400)), "newest day kept");
    }
}
