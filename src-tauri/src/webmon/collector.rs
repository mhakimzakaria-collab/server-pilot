//! Collector lifecycle: one background task per monitor (never duplicated), started on the Tauri/Tokio
//! runtime through `rt::spawn` (never from a thread without a reactor — see the Phase 2 crash analysis).
//!
//! A cycle polls each enabled source (bounded bytes/records, timeout), parses and aggregates, samples
//! health on its own interval, evaluates alerts, closes complete minutes into history and emits a small
//! `webmon-update` event. No lock is held across an await. If the SSH session drops, the collector pauses
//! (`waiting_for_ssh`) and resumes from the same byte offsets when a session for the profile is back.
use super::aggregate::{Aggregator, LIVE_MINUTES, MinuteBucket, minute_of};
use super::alerts::{AlertEngine, Observation};
use super::config::{MonitorConfig, SourceRole};
use super::health::HealthSample;
use super::history::{History, HistoryEvent};
use super::parse::{CompiledFormat, parse_access, parse_error};
use super::remote::Remote;
use super::tail::{ReadLimits, SourceEvent, SourceState, SourceStatus, poll};
use crate::error::{AppError, AppResult, lock_err};
use crate::terminal::Emit;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type RemoteFactory = Arc<dyn Fn() -> Option<Arc<dyn Remote>> + Send + Sync>;

const CLOSE_GRACE_SECS: i64 = 120;

pub struct LiveMonitor {
    pub config: MonitorConfig,
    pub state: String,
    pub started_at: i64,
    pub last_cycle_at: Option<i64>,
    pub last_error: Option<String>,
    pub agg: Aggregator,
    pub sources: Vec<SourceState>,
    pub health: VecDeque<HealthSample>,
    pub alerts: AlertEngine,
    pub events: VecDeque<HistoryEvent>,
    pub ssh_connected: bool,
    pub tz_offset: Option<i32>,
    pub clock_skew: i64,
    pub cycles: u64,
    pub cycle_ms: u64,
    pub records_total: u64,
    pub rejected_total: u64,
    pub next_close: Option<i64>,
    pub online_since: Option<i64>,
    pub last_persisted: i64,
    pub degraded: BTreeSet<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorStatus {
    pub monitor_id: String,
    pub profile_id: String,
    pub name: String,
    pub running: bool,
    pub state: String,
    pub started_at: Option<i64>,
    pub last_cycle_at: Option<i64>,
    pub last_error: Option<String>,
    pub ssh_connected: bool,
    pub sources: Vec<SourceState>,
    pub cycles: u64,
    pub cycle_ms: u64,
    pub records_total: u64,
    pub rejected_total: u64,
    pub late_records: u64,
    pub ring_size: usize,
    pub ring_capacity: usize,
    pub ring_oldest: Option<i64>,
    pub data_through: Option<i64>,
    pub tz_offset_min: Option<i32>,
    pub clock_skew_secs: i64,
    pub health: Option<HealthSample>,
    pub active_alerts: usize,
    pub stale: bool,
}

impl LiveMonitor {
    pub fn status(&self, now: i64) -> MonitorStatus {
        let interval = self.config.limits.interval_secs as i64;
        MonitorStatus {
            monitor_id: self.config.id.clone(),
            profile_id: self.config.profile_id.clone(),
            name: self.config.name.clone(),
            running: !matches!(self.state.as_str(), "stopped"),
            state: self.state.clone(),
            started_at: Some(self.started_at),
            last_cycle_at: self.last_cycle_at,
            last_error: self.last_error.clone(),
            ssh_connected: self.ssh_connected,
            sources: self.sources.clone(),
            cycles: self.cycles,
            cycle_ms: self.cycle_ms,
            records_total: self.records_total,
            rejected_total: self.rejected_total,
            late_records: self.agg.late_records,
            ring_size: self.agg.records.len(),
            ring_capacity: self.agg.records_cap,
            ring_oldest: self.agg.records.front().map(|r| r.rec.ts),
            data_through: self.agg.max_event_ts,
            tz_offset_min: self.tz_offset,
            clock_skew_secs: self.clock_skew,
            health: self.health.back().cloned(),
            active_alerts: self.alerts.alerts.iter().filter(|a| a.resolved_ts.is_none()).count(),
            stale: self.last_cycle_at.is_none_or(|t| now - t > 3 * interval + 30) || !self.ssh_connected,
        }
    }

    fn event(&mut self, history: &History, kind: &str, source: Option<String>, detail: String, now: i64) {
        let e = HistoryEvent { ts: now, kind: kind.into(), source, detail };
        let _ = history.append_event(&self.config.id, &e);
        self.events.push_back(e);
        while self.events.len() > 500 {
            self.events.pop_front();
        }
    }

    /// Health samples in the last `secs` seconds (oldest first).
    pub fn health_since(&self, since: i64) -> Vec<HealthSample> {
        self.health.iter().filter(|h| h.ts >= since).cloned().collect()
    }
}

struct Handle {
    live: Arc<Mutex<LiveMonitor>>,
    stop: tokio::sync::watch::Sender<bool>,
    join: Option<crate::rt::JoinHandle<()>>,
}

pub struct Collectors {
    running: Mutex<HashMap<String, Handle>>,
    pub history: Arc<History>,
    sem: Arc<tokio::sync::Semaphore>,
}

fn now_i() -> i64 {
    crate::storage::now_secs() as i64
}

impl Collectors {
    pub fn new(history: Arc<History>) -> Self {
        Collectors { running: Mutex::new(HashMap::new()), history, sem: Arc::new(tokio::sync::Semaphore::new(4)) }
    }

    pub fn live(&self, monitor_id: &str) -> Option<Arc<Mutex<LiveMonitor>>> {
        self.running.lock().ok()?.get(monitor_id).map(|h| h.live.clone())
    }

    pub fn running_ids(&self) -> Vec<String> {
        self.running.lock().map(|m| m.keys().cloned().collect()).unwrap_or_default()
    }

    /// Starts a collector. If one is already running for this monitor it is returned unchanged.
    pub fn start(&self, config: MonitorConfig, factory: RemoteFactory, emit: Emit) -> AppResult<bool> {
        let mut map = self.running.lock().map_err(lock_err)?;
        if let Some(h) = map.get(&config.id) {
            if h.join.as_ref().is_some_and(|j| !is_finished(j)) {
                return Ok(false);
            }
        }
        let now = now_i();
        let last_persisted = self.history.minutes(&config.id, now - 2 * 86400, now + 86400).iter().map(|b| b.ts).max().unwrap_or(i64::MIN);
        let sources = config.sources.iter().filter(|s| s.role != SourceRole::Disabled).map(|s| SourceState::new(&s.id, &s.label, &s.path, &format!("{:?}", s.role).to_lowercase())).collect();
        let live = Arc::new(Mutex::new(LiveMonitor {
            agg: Aggregator::new(config.limits.records_in_memory),
            alerts: AlertEngine::new(&config.id, self.history.load_alerts(&config.id)),
            config: config.clone(),
            state: "starting".into(),
            started_at: now,
            last_cycle_at: None,
            last_error: None,
            sources,
            health: VecDeque::new(),
            events: VecDeque::new(),
            ssh_connected: false,
            tz_offset: config.tz_offset_min,
            clock_skew: 0,
            cycles: 0,
            cycle_ms: 0,
            records_total: 0,
            rejected_total: 0,
            next_close: None,
            online_since: None,
            last_persisted,
            degraded: BTreeSet::new(),
        }));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let join = crate::rt::spawn(run(live.clone(), self.history.clone(), factory, rx, emit, self.sem.clone()));
        map.insert(config.id.clone(), Handle { live, stop: tx, join: Some(join) });
        Ok(true)
    }

    /// Signals the collector to stop and waits (bounded) for it to finish. The live state is dropped.
    pub async fn stop(&self, monitor_id: &str) -> bool {
        let handle = self.running.lock().ok().and_then(|mut m| m.remove(monitor_id));
        let Some(mut h) = handle else { return false };
        let _ = h.stop.send(true);
        if let Some(j) = h.join.take() {
            let abort = j.abort_handle_opt();
            if tokio::time::timeout(Duration::from_secs(15), j).await.is_err() {
                if let Some(a) = abort {
                    a.abort();
                }
            }
        }
        true
    }

    pub async fn stop_for_profile(&self, profile_id: &str) -> usize {
        let ids: Vec<String> = self
            .running
            .lock()
            .map(|m| m.iter().filter(|(_, h)| h.live.lock().map(|l| l.config.profile_id == profile_id).unwrap_or(false)).map(|(k, _)| k.clone()).collect())
            .unwrap_or_default();
        for id in &ids {
            self.stop(id).await;
        }
        ids.len()
    }

    pub fn with_live<T>(&self, monitor_id: &str, f: impl FnOnce(&mut LiveMonitor) -> T) -> AppResult<T> {
        let live = self.live(monitor_id).ok_or_else(|| AppError::new("not_running", "Monitoring is not running for this configuration. Start it to see live data."))?;
        let mut g = live.lock().map_err(lock_err)?;
        Ok(f(&mut g))
    }
}

fn is_finished(j: &crate::rt::JoinHandle<()>) -> bool {
    match j {
        tauri::async_runtime::JoinHandle::Tokio(h) => h.is_finished(),
    }
}

trait AbortOpt {
    fn abort_handle_opt(&self) -> Option<tokio::task::AbortHandle>;
}
impl AbortOpt for crate::rt::JoinHandle<()> {
    fn abort_handle_opt(&self) -> Option<tokio::task::AbortHandle> {
        match self {
            tauri::async_runtime::JoinHandle::Tokio(h) => Some(h.abort_handle()),
        }
    }
}

async fn sleep_or_stop(rx: &mut tokio::sync::watch::Receiver<bool>, d: Duration) -> bool {
    if *rx.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(d) => *rx.borrow(),
        r = rx.changed() => r.is_err() || *rx.borrow(),
    }
}

struct Compiled {
    formats: HashMap<String, CompiledFormat>,
    roles: HashMap<String, (SourceRole, String, super::parse::FormatKind)>,
    dedup: HashMap<String, bool>,
    trusted: Vec<super::net::Cidr>,
}

fn compile(c: &MonitorConfig) -> Compiled {
    let mut formats = HashMap::new();
    let mut roles = HashMap::new();
    for s in &c.sources {
        roles.insert(s.id.clone(), (s.role, s.vhost_id.clone(), s.format_kind));
        if matches!(s.role, SourceRole::Primary | SourceRole::Supplementary) {
            if let Ok(f) = CompiledFormat::compile(s.format_kind, &s.format) {
                formats.insert(s.id.clone(), f);
            }
        }
    }
    Compiled { formats, roles, dedup: c.vhosts.iter().map(|v| (v.id.clone(), v.dedup_primary)).collect(), trusted: c.trusted_proxies.iter().filter_map(|t| super::net::Cidr::parse(t)).collect() }
}

async fn run(live: Arc<Mutex<LiveMonitor>>, history: Arc<History>, factory: RemoteFactory, mut stop: tokio::sync::watch::Receiver<bool>, emit: Emit, sem: Arc<tokio::sync::Semaphore>) {
    let (config, monitor_id) = match live.lock() {
        Ok(l) => (l.config.clone(), l.config.id.clone()),
        Err(_) => return,
    };
    let compiled = compile(&config);
    let lim = ReadLimits {
        initial_tail_bytes: config.limits.initial_tail_bytes,
        max_bytes: config.limits.max_bytes_per_cycle,
        max_records: config.limits.max_records_per_cycle,
        max_backlog: config.limits.max_backlog_bytes,
        timeout: Duration::from_secs(config.limits.command_timeout_secs),
    };
    let interval = Duration::from_secs(config.limits.interval_secs);
    let mut backoff: HashMap<String, (u32, i64)> = HashMap::new();
    let mut last_health: i64 = 0;
    let mut last_retention: i64 = 0;
    let mut first_ts_by_source: HashMap<String, i64> = HashMap::new();
    let mut first_cycle_done = false;
    crate::diag::info("webmon", &format!("collector start monitor={monitor_id}"));
    if let Ok(mut l) = live.lock() {
        let detail = format!("{} sources, interval {}s", l.sources.len(), config.limits.interval_secs);
        l.event(&history, "collector_started", None, detail, now_i());
    }
    let _ = history.enforce_retention(&monitor_id, config.retention.days, config.retention.max_mb, now_i());
    loop {
        if *stop.borrow() {
            break;
        }
        let remote = factory().filter(|r| !r.is_closed());
        let Some(remote) = remote else {
            let now = now_i();
            let mut changed = false;
            if let Ok(mut l) = live.lock() {
                if l.ssh_connected || l.state == "starting" {
                    l.ssh_connected = false;
                    l.state = "waiting_for_ssh".into();
                    l.event(&history, "ssh_lost", None, "No open SSH session for this server; collection paused.".into(), now);
                    let t = l.config.thresholds.clone();
                    let empty = super::aggregate::Summary::default();
                    let obs = Observation { now, ssh_connected: false, health: &[], recent: &empty, last_minute_error_lines: 0, baseline: &empty, baseline_minutes: 0, sources: &[], health_updated: false };
                    l.alerts.evaluate(&obs, &t);
                    changed = l.alerts.changed;
                    l.alerts.changed = false;
                    if changed {
                        let _ = history.save_alerts(&monitor_id, &l.alerts.alerts);
                    }
                }
            }
            emit("webmon-update", serde_json::json!({ "monitorId": monitor_id, "state": "waiting_for_ssh" }));
            let _ = changed;
            if sleep_or_stop(&mut stop, Duration::from_secs(5)).await {
                break;
            }
            continue;
        };
        let cycle_start = Instant::now();
        let now = now_i();
        let (need_tz, reconnected) = match live.lock() {
            Ok(mut l) => {
                let re = !l.ssh_connected;
                if re {
                    l.ssh_connected = true;
                    l.state = "running".into();
                    if l.cycles > 0 {
                        l.event(&history, "ssh_restored", None, "SSH session available again; resuming from stored offsets.".into(), now);
                    }
                }
                (l.tz_offset.is_none() || l.cycles == 0, re)
            }
            Err(_) => break,
        };
        let _ = reconnected;
        if need_tz {
            if let Ok(o) = remote.run("date +'%s %z'", Duration::from_secs(10), 128).await {
                let t = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let mut it = t.split_whitespace();
                let server_now: Option<i64> = it.next().and_then(|v| v.parse().ok());
                let z = it.next().unwrap_or("");
                if let Ok(mut l) = live.lock() {
                    if let Some(sn) = server_now {
                        l.clock_skew = sn - now_i();
                    }
                    if l.tz_offset.is_none() && z.len() == 5 {
                        let sign = if z.starts_with('-') { -1 } else { 1 };
                        l.tz_offset = Some(sign * (z[1..3].parse::<i32>().unwrap_or(0) * 60 + z[3..5].parse::<i32>().unwrap_or(0)));
                    }
                }
            }
        }
        // Poll sources.
        let mut states: Vec<SourceState> = live.lock().map(|l| l.sources.clone()).unwrap_or_default();
        let tz = live.lock().ok().and_then(|l| l.tz_offset).unwrap_or(0);
        let mut more = false;
        let mut lost = false;
        let mut parsed_access: Vec<(String, String, bool, bool, super::parse::AccessRecord)> = vec![];
        let mut parsed_errors: Vec<(String, String, super::parse::ErrorRecord)> = vec![];
        let mut partial_marks: Vec<(i64, i64, String)> = vec![];
        let mut events: Vec<(String, Option<String>, String)> = vec![];
        for st in states.iter_mut() {
            if *stop.borrow() {
                break;
            }
            if let Some((_, until)) = backoff.get(&st.source_id) {
                if now < *until {
                    continue;
                }
            }
            let Some((role, vhost, kind)) = compiled.roles.get(&st.source_id).cloned() else { continue };
            let before_last = st.last_record_ts;
            let res = {
                let _permit = sem.acquire().await;
                poll(remote.as_ref(), st, lim).await
            };
            match res {
                Err(e) => {
                    if remote.is_closed() || e.code == "disconnected" || e.code == "channel_failed" {
                        lost = true;
                        break;
                    }
                    let fails = backoff.get(&st.source_id).map(|b| b.0).unwrap_or(0) + 1;
                    let delay = (5i64 << fails.min(6)).min(300);
                    backoff.insert(st.source_id.clone(), (fails, now + delay));
                    st.status = SourceStatus::Error;
                    st.last_error = Some(format!("{} (retry in {delay}s)", e.message));
                    st.last_error_at = Some(now as u64);
                    events.push(("source_error".into(), Some(st.label.clone()), e.message.clone()));
                }
                Ok(r) => {
                    if matches!(st.status, SourceStatus::Ok | SourceStatus::Lagging) {
                        backoff.remove(&st.source_id);
                    } else {
                        let fails = backoff.get(&st.source_id).map(|b| b.0).unwrap_or(0) + 1;
                        backoff.insert(st.source_id.clone(), (fails, now + (5i64 << fails.min(5)).min(120)));
                    }
                    more |= r.more_pending;
                    let mut gap_from: Option<i64> = None;
                    for ev in &r.events {
                        let (kind_s, detail) = match ev {
                            SourceEvent::Started { offset, size } => ("source_started", format!("reading from byte {offset} of {size} (bounded initial tail)")),
                            SourceEvent::Rotated { recovered_bytes, old_file_found } => {
                                if !old_file_found {
                                    gap_from = gap_from.or(before_last);
                                }
                                ("rotation", format!("log rotated; {} bytes recovered from the old file{}", recovered_bytes, if *old_file_found { "" } else { " (old file not found: possible gap)" }))
                            }
                            SourceEvent::Truncated { .. } => {
                                gap_from = gap_from.or(before_last);
                                ("truncation", "file truncated in place (copytruncate); lines written since the last read may be missing".into())
                            }
                            SourceEvent::Skipped { bytes } => {
                                gap_from = gap_from.or(before_last);
                                ("skipped", format!("{bytes} bytes skipped (backlog larger than the limit) — counts for this period are incomplete"))
                            }
                            SourceEvent::OverlongLine { bytes } => ("overlong_line", format!("one line of {bytes}+ bytes skipped")),
                        };
                        events.push((kind_s.into(), Some(st.label.clone()), detail));
                    }
                    let mut first_new: Option<i64> = None;
                    for line in &r.lines {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match role {
                            SourceRole::Error => match parse_error(kind, line, tz) {
                                Some(e) => {
                                    st.records_parsed += 1;
                                    st.last_record_ts = Some(e.ts);
                                    parsed_errors.push((st.source_id.clone(), vhost.clone(), e));
                                }
                                None => st.records_rejected += 1,
                            },
                            SourceRole::Primary | SourceRole::Supplementary => match compiled.formats.get(&st.source_id).map(|f| parse_access(f, line, &compiled.trusted)) {
                                Some(Ok(rec)) => {
                                    st.records_parsed += 1;
                                    st.last_record_ts = Some(rec.ts);
                                    first_new = first_new.or(Some(rec.ts));
                                    parsed_access.push((st.source_id.clone(), vhost.clone(), role == SourceRole::Primary, compiled.dedup.get(&vhost).copied().unwrap_or(false), rec));
                                }
                                Some(Err(e)) => {
                                    st.records_rejected += 1;
                                    let super::parse::ParseError::Malformed(m) = e;
                                    st.last_parse_error = Some(m.to_string());
                                }
                                None => st.records_rejected += 1,
                            },
                            SourceRole::Disabled => {}
                        }
                    }
                    if role == SourceRole::Primary {
                        if let Some(f) = first_new {
                            first_ts_by_source.entry(st.source_id.clone()).or_insert(f);
                        }
                    }
                    if let (Some(from), Some(to)) = (gap_from, first_new.or(Some(now))) {
                        partial_marks.push((from, to, vhost.clone()));
                    } else if gap_from.is_none() && r.events.iter().any(|e| matches!(e, SourceEvent::Truncated { .. } | SourceEvent::Skipped { .. })) {
                        partial_marks.push((now - 60, now, vhost.clone()));
                    }
                }
            }
        }
        // Health sample.
        let due = now - last_health >= config.limits.health_interval_secs as i64;
        let mut health_updated = false;
        let mut new_health: Option<HealthSample> = None;
        if !lost && due && (config.probe.enabled || config.status.enabled || !config.service_name.is_empty() || !config.limits.tcp_ports.is_empty()) {
            let prev = live.lock().ok().and_then(|l| l.health.back().cloned());
            let r = {
                let _permit = sem.acquire().await;
                super::health::sample(remote.as_ref(), &config, prev.as_ref(), now).await
            };
            match r {
                Ok(mut h) => {
                    if let Some(url) = &config.external_probe_url {
                        h.external_probe = Some(super::health::external_probe(url, config.probe.timeout_secs).await);
                    }
                    new_health = Some(h);
                }
                Err(e) => {
                    if remote.is_closed() {
                        lost = true;
                    } else {
                        events.push(("health_error".into(), None, e.message));
                    }
                }
            }
            last_health = now;
            health_updated = new_health.is_some();
        }
        // Apply results under the lock (no awaits below).
        let elapsed = cycle_start.elapsed().as_millis() as u64;
        let (to_persist, alerts_changed) = {
            let Ok(mut l) = live.lock() else { break };
            let lref = &mut *l;
            for st in &states {
                if let Some(slot) = lref.sources.iter_mut().find(|s| s.source_id == st.source_id) {
                    *slot = st.clone();
                }
            }
            for (k, s, d) in events {
                lref.event(&history, &k, s, d, now);
            }
            let n_access = parsed_access.len() as u64;
            for (sid, vh, primary, dedup, rec) in parsed_access {
                lref.agg.add_access(&sid, &vh, primary, dedup, rec);
            }
            for (sid, vh, e) in parsed_errors {
                lref.agg.add_error(&sid, &vh, e);
            }
            lref.records_total += n_access;
            lref.rejected_total = lref.sources.iter().map(|s| s.records_rejected).sum();
            for (from, to, vh) in partial_marks {
                let mut m = minute_of(from);
                while m <= minute_of(to) && m <= minute_of(now) + 60 {
                    lref.agg.mark_partial(m, &vh);
                    lref.degraded.insert(m);
                    m += 60;
                }
            }
            if lref.sources.iter().any(|s| s.role == "primary" && matches!(s.status, SourceStatus::Missing | SourceStatus::PermissionDenied | SourceStatus::Error)) {
                lref.degraded.insert(minute_of(now + lref.clock_skew));
            }
            if let Some(h) = new_health {
                let _ = history.append_health(&lref.config.id, &h);
                lref.health.push_back(h);
                while lref.health.len() > 720 {
                    lref.health.pop_front();
                }
            }
            if lost {
                lref.ssh_connected = false;
            }
            lref.cycles += 1;
            lref.cycle_ms = elapsed;
            lref.last_cycle_at = Some(now);
            // First cycle: history starts where every primary source has data (the bounded tails overlap).
            if !first_cycle_done {
                first_cycle_done = true;
                let start = first_ts_by_source.values().copied().max().map(minute_of).unwrap_or(minute_of(now + lref.clock_skew));
                let start = start.max(minute_of(now) - LIVE_MINUTES * 60 + 3600);
                lref.online_since = Some(start);
                lref.next_close = Some(start);
                if !first_ts_by_source.is_empty() {
                    for v in lref.config.vhosts.clone() {
                        lref.agg.mark_partial(start, &v.id);
                    }
                }
            }
            // Close complete minutes (server clock) into history; empty minutes while online are observed zeros.
            let server_now = now + lref.clock_skew;
            let close_upto = minute_of(server_now - CLOSE_GRACE_SECS) - 60;
            let mut out: Vec<MinuteBucket> = vec![];
            if !lost {
                if let Some(mut m) = lref.next_close {
                    let vhosts: Vec<String> = lref.config.vhosts.iter().filter(|v| lref.config.sources.iter().any(|s| s.vhost_id == v.id && matches!(s.role, SourceRole::Primary | SourceRole::Supplementary))).map(|v| v.id.clone()).collect();
                    let mut guard = 0;
                    while m <= close_upto && guard < 2000 {
                        guard += 1;
                        if m > lref.last_persisted {
                            for vh in &vhosts {
                                let mut b = lref.agg.buckets.get(&(m, vh.clone())).cloned().unwrap_or_else(|| MinuteBucket::new(m, vh));
                                if lref.degraded.contains(&m) {
                                    b.partial = true;
                                }
                                out.push(b);
                            }
                        }
                        m += 60;
                    }
                    lref.next_close = Some(m);
                    lref.agg.persisted_through = m;
                }
            }
            if let Some(last) = out.iter().map(|b| b.ts).max() {
                lref.last_persisted = last;
            }
            let pt = lref.agg.persisted_through;
            lref.agg.buckets.retain(|(m, _), _| *m >= pt || *m >= minute_of(now) - LIVE_MINUTES * 60);
            lref.degraded.retain(|m| *m >= minute_of(now) - LIVE_MINUTES * 60);
            // Alerts.
            let t = lref.config.thresholds.clone();
            let recent = lref.agg.summary(server_now - 300, server_now, None, 20);
            let base_from = server_now - 3900;
            let baseline = lref.agg.summary(base_from, server_now - 301, None, 1);
            let baseline_minutes = lref.agg.buckets.keys().map(|(m, _)| *m).filter(|m| *m >= base_from && *m < server_now - 300).collect::<BTreeSet<_>>().len() as u64;
            let last_min = minute_of(server_now) - 60;
            let last_minute_error_lines: u64 = lref.agg.buckets.iter().filter(|((m, _), _)| *m == last_min).map(|(_, b)| b.error_lines).sum();
            let health: Vec<HealthSample> = lref.health.iter().rev().take(10).rev().cloned().collect();
            let sources = lref.sources.clone();
            let obs = Observation { now: server_now, ssh_connected: !lost, health: &health, recent: &recent, last_minute_error_lines, baseline: &baseline, baseline_minutes, sources: &sources, health_updated };
            lref.alerts.evaluate(&obs, &t);
            let changed = lref.alerts.changed;
            lref.alerts.changed = false;
            if changed {
                let _ = history.save_alerts(&lref.config.id, &lref.alerts.alerts);
            }
            if lost {
                lref.state = "waiting_for_ssh".into();
            }
            (out, changed)
        };
        if !to_persist.is_empty() {
            if let Err(e) = history.append_minutes(&monitor_id, &to_persist) {
                if let Ok(mut l) = live.lock() {
                    l.last_error = Some(format!("History write failed: {}", e.message));
                }
            }
        }
        if now - last_retention > 3600 {
            let _ = history.enforce_retention(&monitor_id, config.retention.days, config.retention.max_mb, now);
            last_retention = now;
        }
        emit("webmon-update", serde_json::json!({ "monitorId": monitor_id, "state": if lost { "waiting_for_ssh" } else { "running" }, "alertsChanged": alerts_changed }));
        let pause = if more && !lost { Duration::from_millis(300) } else { interval };
        if sleep_or_stop(&mut stop, pause).await {
            break;
        }
    }
    if let Ok(mut l) = live.lock() {
        l.state = "stopped".into();
        l.event(&history, "collector_stopped", None, "monitoring stopped".into(), now_i());
    }
    crate::diag::info("webmon", &format!("collector stop monitor={monitor_id}"));
    emit("webmon-update", serde_json::json!({ "monitorId": monitor_id, "state": "stopped" }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webmon::config::{LogSourceConfig, from_template};
    use crate::webmon::parse::{APACHE_COMBINED, FormatKind};
    use crate::webmon::remote::LocalShell;
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn msys(p: &std::path::Path) -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        if s.len() > 2 && s.as_bytes()[1] == b':' { format!("/{}{}", s[..1].to_ascii_lowercase(), &s[2..]) } else { s }
    }

    fn clf(ts: i64) -> String {
        let (y, m, d) = crate::webmon::parse::civil_from_days(ts.div_euclid(86400));
        let s = ts.rem_euclid(86400);
        const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        format!("{d:02}/{}/{y}:{:02}:{:02}:{:02} +0000", M[m as usize - 1], s / 3600, (s / 60) % 60, s % 60)
    }

    /// Lifecycle against a real shell: start, ingest, no duplicate collectors, pause on "SSH loss", resume from
    /// the same offsets (no double counting), stop cleanly. Also runs on a plain thread without a runtime
    /// for the spawn (Phase 2 crash regression).
    #[test]
    fn lifecycle_start_ingest_pause_resume_stop() {
        let Some(shell) = LocalShell::find() else {
            eprintln!("SKIPPED: no POSIX bash found");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access_log");
        let now = now_i();
        {
            let mut f = std::fs::File::create(&log).unwrap();
            for i in 0..50 {
                writeln!(f, r#"198.51.100.{} - - [{}] "GET /page{} HTTP/1.1" 200 512 "-" "Mozilla/5.0 Chrome/120""#, i % 5, clf(now - 30), i % 3).unwrap();
            }
        }
        let history = Arc::new(History::new(dir.path().join("hist")));
        let collectors = Arc::new(Collectors::new(history.clone()));
        let mut c = from_template("custom", "srv-test", "local").unwrap();
        c.id = "wm-test".into();
        c.sources = vec![LogSourceConfig { id: "s1".into(), label: "access_log".into(), path: msys(&log), role: SourceRole::Primary, format_kind: FormatKind::Apache, format: APACHE_COMBINED.into(), vhost_id: "vh-default".into() }];
        c.probe.enabled = false;
        c.status.enabled = false;
        c.limits.interval_secs = 1;
        c.limits.tcp_ports = vec![];
        c.tz_offset_min = Some(0);
        let connected = Arc::new(AtomicBool::new(true));
        let shell: Arc<dyn Remote> = Arc::new(shell);
        let conn = connected.clone();
        let factory: RemoteFactory = Arc::new(move || conn.load(Ordering::SeqCst).then(|| shell.clone()));
        let emitted = Arc::new(Mutex::new(0usize));
        let em = emitted.clone();
        let emit: Emit = Arc::new(move |_e: &str, _p: serde_json::Value| {
            *em.lock().unwrap() += 1;
        });
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _enter = rt.enter();
        // Start from a context like a sync command thread: rt::spawn must not panic.
        let started = std::thread::spawn({
            let collectors = collectors.clone();
            let (c, f, e) = (c.clone(), factory.clone(), emit.clone());
            move || collectors.start(c, f, e).unwrap()
        })
        .join()
        .expect("start from a non-runtime thread must not panic");
        assert!(started);
        assert!(!collectors.start(c.clone(), factory.clone(), emit.clone()).unwrap(), "duplicate collector refused");
        let wait = |pred: &dyn Fn(&LiveMonitor) -> bool| {
            for _ in 0..100 {
                if collectors.with_live("wm-test", |l| pred(l)).unwrap_or(false) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        };
        assert!(wait(&|l| l.records_total == 50), "initial ingest");
        let s = collectors.with_live("wm-test", |l| l.agg.summary(now - 300, now + 5, None, 5)).unwrap();
        assert_eq!(s.requests, 50);
        assert_eq!(s.unique_ips, 5);
        // SSH lost → paused; lines appended meanwhile are read after "reconnect", exactly once.
        connected.store(false, Ordering::SeqCst);
        assert!(wait(&|l| l.state == "waiting_for_ssh"));
        {
            let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
            for _ in 0..7 {
                writeln!(f, r#"203.0.113.9 - - [{}] "GET /x HTTP/1.1" 503 0 "-" "curl/8""#, clf(now - 5)).unwrap();
            }
        }
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(collectors.with_live("wm-test", |l| l.records_total).unwrap(), 50, "nothing read while disconnected");
        connected.store(true, Ordering::SeqCst);
        assert!(wait(&|l| l.records_total == 57 && l.state == "running"), "resumed from stored offset");
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(collectors.with_live("wm-test", |l| l.records_total).unwrap(), 57, "no double counting after resume");
        let ev: Vec<String> = collectors.with_live("wm-test", |l| l.events.iter().map(|e| e.kind.clone()).collect()).unwrap();
        assert!(ev.contains(&"ssh_lost".to_string()) && ev.contains(&"ssh_restored".to_string()), "{ev:?}");
        let alerts = collectors.with_live("wm-test", |l| l.alerts.alerts.clone()).unwrap();
        assert!(alerts.iter().any(|a| a.rule == "ssh_disconnect" && a.resolved_ts.is_some()));
        assert!(rt.block_on(collectors.stop("wm-test")));
        assert!(collectors.live("wm-test").is_none());
        assert!(!rt.block_on(collectors.stop("wm-test")), "second stop is a no-op");
        assert!(*emitted.lock().unwrap() > 0);
        let evs = history.events("wm-test", now - 60, now_i() + 5);
        assert!(evs.iter().any(|e| e.kind == "collector_stopped"));
        // Restart works (fresh state; history protected against re-persisting minutes).
        assert!(collectors.start(c, factory, emit).unwrap());
        assert!(rt.block_on(collectors.stop("wm-test")));
    }

    #[test]
    fn rapid_start_stop_and_switching_never_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let history = Arc::new(History::new(dir.path().join("hist")));
        let collectors = Collectors::new(history);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _g = rt.enter();
        let factory: RemoteFactory = Arc::new(|| None); // no SSH session: collectors wait
        let emit: Emit = Arc::new(|_e: &str, _p: serde_json::Value| {});
        let mk = |id: &str| {
            let mut c = from_template("apache-rhel", "srv-x", "h").unwrap();
            c.id = id.into();
            c
        };
        for _ in 0..20 {
            assert!(collectors.start(mk("wm-a"), factory.clone(), emit.clone()).unwrap());
            assert!(!collectors.start(mk("wm-a"), factory.clone(), emit.clone()).unwrap());
            assert!(collectors.start(mk("wm-b"), factory.clone(), emit.clone()).unwrap());
            assert_eq!(collectors.running_ids().len(), 2);
            assert!(rt.block_on(collectors.stop("wm-a")));
            assert!(rt.block_on(collectors.stop("wm-b")));
            assert!(collectors.running_ids().is_empty());
        }
        assert!(collectors.start(mk("wm-c"), factory.clone(), emit.clone()).unwrap());
        assert_eq!(rt.block_on(collectors.stop_for_profile("srv-x")), 1);
        assert!(collectors.with_live("wm-c", |_| ()).is_err(), "stopped collectors expose no live state");
    }
}
