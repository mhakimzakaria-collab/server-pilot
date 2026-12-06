//! In-memory aggregation: per-minute buckets (by event time and virtual host), a bounded ring of recent
//! redacted records for investigation, and evidence-based IP labels.
//!
//! Counting rules (documented in docs/WEB_MONITOR_ARCHITECTURE.md):
//! * Only `primary` sources add to request totals. `supplementary` sources are parsed and counted
//!   separately (`supplementary`) so mirrored logs are never double counted.
//! * With `dedupPrimary` on a vhost, a record whose fingerprint (second, client, method, path, query, status,
//!   bytes, UA) was already seen *from another primary source* within 5 s is dropped and counted in
//!   `duplicates`. Identical requests in the same log are always kept. This is best effort: logs carry no
//!   request id, so two genuinely identical requests on two sources in the same second would collapse.
use super::parse::{AccessRecord, ErrorRecord, ua_family};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

pub const LIVE_MINUTES: i64 = 180;
pub const MAX_IPS_PER_MINUTE: usize = 5000;
pub const MAX_PATHS_PER_MINUTE: usize = 2000;
pub const PERSIST_TOP: usize = 200;
const DUR_BOUNDS_MS: [u64; 11] = [10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IpCounts {
    pub n: u64,
    pub e4: u64,
    pub e5: u64,
    pub nf: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PathCounts {
    pub n: u64,
    pub e4: u64,
    pub e5: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MinuteBucket {
    pub ts: i64,
    pub vhost: String,
    pub requests: u64,
    pub status: [u64; 6],
    pub bytes: u64,
    pub dur_count: u64,
    pub dur_sum_us: u64,
    pub dur_max_us: u64,
    pub dur_hist: [u64; 12],
    pub ips: BTreeMap<String, IpCounts>,
    pub ip_overflow: u64,
    pub paths: BTreeMap<String, PathCounts>,
    pub path_overflow: u64,
    pub uas: BTreeMap<String, u64>,
    pub methods: BTreeMap<String, u64>,
    pub error_lines: u64,
    pub error_categories: BTreeMap<String, u64>,
    pub supplementary: u64,
    pub duplicates: u64,
    pub peak_rps: u32,
    /// True when this minute may be incomplete (first minute of a bounded tail, skipped data, failing source).
    pub partial: bool,
    #[serde(default)]
    pub unique_ips: u64,
    #[serde(default)]
    pub truncated_lists: bool,
    #[serde(skip)]
    pub secs: Vec<u32>,
}

impl MinuteBucket {
    pub fn new(ts: i64, vhost: &str) -> Self {
        MinuteBucket {
            ts,
            vhost: vhost.into(),
            requests: 0,
            status: [0; 6],
            bytes: 0,
            dur_count: 0,
            dur_sum_us: 0,
            dur_max_us: 0,
            dur_hist: [0; 12],
            ips: BTreeMap::new(),
            ip_overflow: 0,
            paths: BTreeMap::new(),
            path_overflow: 0,
            uas: BTreeMap::new(),
            methods: BTreeMap::new(),
            error_lines: 0,
            error_categories: BTreeMap::new(),
            supplementary: 0,
            duplicates: 0,
            peak_rps: 0,
            partial: false,
            unique_ips: 0,
            truncated_lists: false,
            secs: vec![0; 60],
        }
    }

    fn add(&mut self, r: &AccessRecord) {
        self.requests += 1;
        let class = r.status.map(|s| (s / 100) as usize).filter(|c| (1..=5).contains(c)).unwrap_or(0);
        self.status[class] += 1;
        self.bytes += r.bytes.unwrap_or(0);
        if let Some(d) = r.duration_us {
            self.dur_count += 1;
            self.dur_sum_us += d;
            self.dur_max_us = self.dur_max_us.max(d);
            let ms = d / 1000;
            let idx = DUR_BOUNDS_MS.iter().position(|b| ms <= *b).unwrap_or(DUR_BOUNDS_MS.len());
            self.dur_hist[idx] += 1;
        }
        if self.secs.len() != 60 {
            self.secs = vec![0; 60];
        }
        let s = (r.ts - self.ts).clamp(0, 59) as usize;
        self.secs[s] += 1;
        self.peak_rps = self.peak_rps.max(self.secs[s]);
        let e4 = class == 4;
        let e5 = class == 5;
        let nf = r.status == Some(404);
        let ip = r.client.clone().unwrap_or_else(|| "(unknown)".into());
        if let Some(c) = self.ips.get_mut(&ip) {
            bump_ip(c, e4, e5, nf);
        } else if self.ips.len() < MAX_IPS_PER_MINUTE {
            let mut c = IpCounts::default();
            bump_ip(&mut c, e4, e5, nf);
            self.ips.insert(ip, c);
        } else {
            self.ip_overflow += 1;
        }
        let path = r.path.clone().unwrap_or_else(|| "(none)".into());
        if let Some(p) = self.paths.get_mut(&path) {
            bump_path(p, e4, e5);
        } else if self.paths.len() < MAX_PATHS_PER_MINUTE {
            let mut p = PathCounts::default();
            bump_path(&mut p, e4, e5);
            self.paths.insert(path, p);
        } else {
            self.path_overflow += 1;
        }
        *self.uas.entry(ua_family(r.user_agent.as_deref()).into()).or_default() += 1;
        if let Some(m) = &r.method {
            if self.methods.len() < 32 || self.methods.contains_key(m) {
                *self.methods.entry(m.clone()).or_default() += 1;
            }
        }
    }

    /// Copy suitable for persistence: top lists truncated (flagged), unique-IP count recorded.
    pub fn persisted(&self) -> MinuteBucket {
        let mut b = self.clone();
        b.unique_ips = self.ips.len() as u64;
        if b.ips.len() > PERSIST_TOP {
            let mut v: Vec<_> = b.ips.into_iter().collect();
            v.sort_by(|a, b| b.1.n.cmp(&a.1.n));
            v.truncate(PERSIST_TOP);
            b.ips = v.into_iter().collect();
            b.truncated_lists = true;
        }
        if b.paths.len() > PERSIST_TOP {
            let mut v: Vec<_> = b.paths.into_iter().collect();
            v.sort_by(|a, b| b.1.n.cmp(&a.1.n));
            v.truncate(PERSIST_TOP);
            b.paths = v.into_iter().collect();
            b.truncated_lists = true;
        }
        b.truncated_lists |= self.ip_overflow > 0 || self.path_overflow > 0;
        b
    }
}

fn bump_ip(c: &mut IpCounts, e4: bool, e5: bool, nf: bool) {
    c.n += 1;
    c.e4 += e4 as u64;
    c.e5 += e5 as u64;
    c.nf += nf as u64;
}
fn bump_path(c: &mut PathCounts, e4: bool, e5: bool) {
    c.n += 1;
    c.e4 += e4 as u64;
    c.e5 += e5 as u64;
}

pub fn minute_of(ts: i64) -> i64 {
    ts.div_euclid(60) * 60
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRecord {
    pub source_id: String,
    pub vhost: String,
    #[serde(flatten)]
    pub rec: AccessRecord,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredError {
    pub source_id: String,
    pub vhost: String,
    #[serde(flatten)]
    pub rec: ErrorRecord,
}

#[derive(Default)]
struct Dedup {
    order: VecDeque<(i64, u64)>,
    seen: HashMap<u64, String>,
}

impl Dedup {
    /// True if this fingerprint was already seen from a *different* source within the window.
    fn check(&mut self, ts: i64, fp: u64, source: &str) -> bool {
        while let Some(&(t, h)) = self.order.front() {
            if t < ts - 5 || self.order.len() > 200_000 {
                self.order.pop_front();
                self.seen.remove(&h);
            } else {
                break;
            }
        }
        match self.seen.get(&fp) {
            Some(src) if src != source => true,
            Some(_) => false,
            None => {
                self.seen.insert(fp, source.to_string());
                self.order.push_back((ts, fp));
                false
            }
        }
    }
}

fn fingerprint(r: &AccessRecord) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (r.ts, &r.client, &r.method, &r.path, &r.query, r.status, r.bytes, &r.user_agent).hash(&mut h);
    h.finish()
}

pub struct Aggregator {
    pub buckets: BTreeMap<(i64, String), MinuteBucket>,
    pub records: VecDeque<StoredRecord>,
    pub errors: VecDeque<StoredError>,
    pub records_cap: usize,
    dedup: HashMap<String, Dedup>,
    pub max_event_ts: Option<i64>,
    pub late_records: u64,
    pub persisted_through: i64,
}

impl Aggregator {
    pub fn new(records_cap: usize) -> Self {
        Aggregator {
            buckets: BTreeMap::new(),
            records: VecDeque::new(),
            errors: VecDeque::new(),
            records_cap,
            dedup: HashMap::new(),
            max_event_ts: None,
            late_records: 0,
            persisted_through: i64::MIN,
        }
    }

    fn bucket(&mut self, ts: i64, vhost: &str) -> &mut MinuteBucket {
        let m = minute_of(ts);
        self.buckets.entry((m, vhost.to_string())).or_insert_with(|| MinuteBucket::new(m, vhost))
    }

    /// Adds one access record. Returns false when it was suppressed as a cross-source duplicate.
    pub fn add_access(&mut self, source_id: &str, vhost: &str, primary: bool, dedup: bool, rec: AccessRecord) -> bool {
        if minute_of(rec.ts) < self.persisted_through {
            self.late_records += 1;
        }
        if !primary {
            self.bucket(rec.ts, vhost).supplementary += 1;
            return true;
        }
        if dedup && self.dedup.entry(vhost.to_string()).or_default().check(rec.ts, fingerprint(&rec), source_id) {
            self.bucket(rec.ts, vhost).duplicates += 1;
            return false;
        }
        self.max_event_ts = Some(self.max_event_ts.map_or(rec.ts, |m| m.max(rec.ts)));
        self.bucket(rec.ts, vhost).add(&rec);
        self.records.push_back(StoredRecord { source_id: source_id.into(), vhost: vhost.into(), rec });
        while self.records.len() > self.records_cap {
            self.records.pop_front();
        }
        true
    }

    pub fn add_error(&mut self, source_id: &str, vhost: &str, rec: ErrorRecord) {
        let b = self.bucket(rec.ts, vhost);
        b.error_lines += 1;
        *b.error_categories.entry(rec.category.clone()).or_default() += 1;
        self.errors.push_back(StoredError { source_id: source_id.into(), vhost: vhost.into(), rec });
        while self.errors.len() > 2000 {
            self.errors.pop_front();
        }
    }

    pub fn mark_partial(&mut self, ts: i64, vhost: &str) {
        self.bucket(ts, vhost).partial = true;
    }

    /// Drops buckets older than the live window.
    pub fn evict(&mut self, now: i64) {
        let cutoff = minute_of(now) - LIVE_MINUTES * 60;
        self.buckets.retain(|(m, _), _| *m >= cutoff);
    }

    pub fn summary(&self, from: i64, to: i64, vhost: Option<&str>, top: usize) -> Summary {
        summarise(self.buckets.values().filter(|b| b.ts + 60 > from && b.ts <= to && vhost.is_none_or(|v| b.vhost == v)), from, to, top, true)
    }
}

// ------------------------------------------------------------------------------------------------
// Summaries (shared by live and historical views)

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TopIp {
    pub ip: String,
    pub requests: u64,
    pub e4: u64,
    pub e5: u64,
    pub nf: u64,
    pub share: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TopPath {
    pub path: String,
    pub requests: u64,
    pub e4: u64,
    pub e5: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Point {
    pub ts: i64,
    pub requests: u64,
    pub s2: u64,
    pub s3: u64,
    pub s4: u64,
    pub s5: u64,
    pub error_lines: u64,
    pub peak_rps: u32,
    pub partial: bool,
    pub avg_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DurationStats {
    pub count: u64,
    pub avg_ms: f64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub from: i64,
    pub to: i64,
    pub requests: u64,
    pub status: [u64; 6],
    pub error_rate: Option<f64>,
    pub client_error_rate: Option<f64>,
    pub rps: f64,
    pub rpm: f64,
    pub peak_rps: u32,
    pub bytes: u64,
    pub unique_ips: u64,
    pub unique_ips_capped: bool,
    pub duration: Option<DurationStats>,
    pub top_ips: Vec<TopIp>,
    pub top_paths: Vec<TopPath>,
    pub top_error_paths: Vec<TopPath>,
    pub ua_families: Vec<(String, u64)>,
    pub methods: Vec<(String, u64)>,
    pub error_lines: u64,
    pub error_categories: Vec<(String, u64)>,
    pub supplementary: u64,
    pub duplicates: u64,
    pub partial_minutes: u64,
    pub minutes_with_data: u64,
    pub series: Vec<Point>,
    pub lists_truncated: bool,
}

fn hist_quantile(hist: &[u64; 12], q: f64) -> u64 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 0;
    }
    let target = (total as f64 * q).ceil() as u64;
    let mut acc = 0;
    for (i, c) in hist.iter().enumerate() {
        acc += c;
        if acc >= target {
            return *DUR_BOUNDS_MS.get(i).unwrap_or(&60_000);
        }
    }
    60_000
}

fn sorted_top<K: Clone, V: Clone>(map: HashMap<K, V>, key: impl Fn(&V) -> u64, n: usize) -> Vec<(K, V)> {
    let mut v: Vec<(K, V)> = map.into_iter().collect();
    v.sort_by(|a, b| key(&b.1).cmp(&key(&a.1)));
    v.truncate(n);
    v
}

/// Merges buckets into a summary. For a live window, rate denominators use the window length; partial
/// edge minutes are counted only for the seconds inside the window when per-second data exists.
pub fn summarise<'a>(buckets: impl Iterator<Item = &'a MinuteBucket>, from: i64, to: i64, top: usize, live: bool) -> Summary {
    let mut s = Summary { from, to, ..Default::default() };
    let mut ips: HashMap<String, IpCounts> = HashMap::new();
    let mut paths: HashMap<String, PathCounts> = HashMap::new();
    let mut uas: HashMap<String, u64> = HashMap::new();
    let mut methods: HashMap<String, u64> = HashMap::new();
    let mut cats: HashMap<String, u64> = HashMap::new();
    let mut hist = [0u64; 12];
    let (mut dsum, mut dcount, mut dmax) = (0u64, 0u64, 0u64);
    let mut series: BTreeMap<i64, Point> = BTreeMap::new();
    let mut dur_by_min: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
    let mut unique: HashSet<String> = HashSet::new();
    let mut persisted_unique_max = 0u64;
    for b in buckets {
        // Fraction of this minute inside [from, to] (live windows use exact per-second counts).
        let (req, st) = if live && b.secs.len() == 60 && (b.ts < from || b.ts + 60 > to + 1) {
            let lo = (from - b.ts).clamp(0, 60) as usize;
            let hi = (to - b.ts + 1).clamp(0, 60) as usize;
            let in_win: u64 = b.secs[lo..hi.max(lo)].iter().map(|v| *v as u64).sum();
            let frac = if b.requests > 0 { in_win as f64 / b.requests as f64 } else { 0.0 };
            (in_win, b.status.map(|v| (v as f64 * frac).round() as u64))
        } else {
            (b.requests, b.status)
        };
        s.requests += req;
        for i in 0..6 {
            s.status[i] += st[i];
        }
        s.bytes += b.bytes;
        s.peak_rps = s.peak_rps.max(b.peak_rps);
        s.error_lines += b.error_lines;
        s.supplementary += b.supplementary;
        s.duplicates += b.duplicates;
        s.partial_minutes += b.partial as u64;
        s.minutes_with_data += (b.requests > 0) as u64;
        s.lists_truncated |= b.truncated_lists || b.ip_overflow > 0 || b.path_overflow > 0;
        dsum += b.dur_sum_us;
        dcount += b.dur_count;
        dmax = dmax.max(b.dur_max_us);
        for i in 0..12 {
            hist[i] += b.dur_hist[i];
        }
        for (k, v) in &b.ips {
            let e = ips.entry(k.clone()).or_default();
            e.n += v.n;
            e.e4 += v.e4;
            e.e5 += v.e5;
            e.nf += v.nf;
            if unique.len() < 200_000 {
                unique.insert(k.clone());
            }
        }
        persisted_unique_max = persisted_unique_max.max(b.unique_ips);
        for (k, v) in &b.paths {
            let e = paths.entry(k.clone()).or_default();
            e.n += v.n;
            e.e4 += v.e4;
            e.e5 += v.e5;
        }
        for (k, v) in &b.uas {
            *uas.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &b.methods {
            *methods.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &b.error_categories {
            *cats.entry(k.clone()).or_default() += v;
        }
        let p = series.entry(b.ts).or_insert_with(|| Point { ts: b.ts, ..Default::default() });
        p.requests += b.requests;
        p.s2 += b.status[2];
        p.s3 += b.status[3];
        p.s4 += b.status[4];
        p.s5 += b.status[5];
        p.error_lines += b.error_lines;
        p.peak_rps = p.peak_rps.max(b.peak_rps);
        p.partial |= b.partial;
        if b.dur_count > 0 {
            let e = dur_by_min.entry(b.ts).or_insert((0u64, 0u64));
            e.0 += b.dur_sum_us;
            e.1 += b.dur_count;
        }
    }
    for (ts, (sum, n)) in dur_by_min {
        if let Some(p) = series.get_mut(&ts) {
            p.avg_ms = Some(sum as f64 / n as f64 / 1000.0);
        }
    }
    let span = (to - from).max(1) as f64;
    s.rps = s.requests as f64 / span;
    s.rpm = s.rps * 60.0;
    if s.requests >= 1 {
        s.error_rate = Some(s.status[5] as f64 / s.requests as f64);
        s.client_error_rate = Some(s.status[4] as f64 / s.requests as f64);
    }
    s.unique_ips = (unique.len() as u64).max(persisted_unique_max);
    s.unique_ips_capped = s.lists_truncated;
    if dcount > 0 {
        s.duration = Some(DurationStats { count: dcount, avg_ms: dsum as f64 / dcount as f64 / 1000.0, p50_ms: hist_quantile(&hist, 0.5), p95_ms: hist_quantile(&hist, 0.95), max_ms: dmax as f64 / 1000.0 });
    }
    let total = s.requests.max(1) as f64;
    s.top_ips = sorted_top(ips, |v| v.n, top).into_iter().map(|(ip, c)| TopIp { ip, requests: c.n, e4: c.e4, e5: c.e5, nf: c.nf, share: c.n as f64 / total }).collect();
    let paths_err: HashMap<String, PathCounts> = paths.iter().filter(|(_, v)| v.e4 + v.e5 > 0).map(|(k, v)| (k.clone(), v.clone())).collect();
    s.top_paths = sorted_top(paths, |v| v.n, top).into_iter().map(|(path, c)| TopPath { path, requests: c.n, e4: c.e4, e5: c.e5 }).collect();
    s.top_error_paths = sorted_top(paths_err, |v| v.e5 * 1000 + v.e4, top).into_iter().map(|(path, c)| TopPath { path, requests: c.n, e4: c.e4, e5: c.e5 }).collect();
    s.ua_families = sorted_top(uas, |v| *v, 20);
    s.methods = sorted_top(methods, |v| *v, 12);
    s.error_categories = sorted_top(cats, |v| *v, 20);
    s.series = series.into_values().collect();
    s
}

// ------------------------------------------------------------------------------------------------
// IP investigation over the in-memory record ring

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RecordFilter {
    pub ip: Option<String>,
    pub cidr: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub method: Option<String>,
    pub path: Option<String>,
    /// Exact code ("404") or class ("5xx").
    pub status: Option<String>,
    pub vhost: Option<String>,
    pub source: Option<String>,
    pub user_agent: Option<String>,
}

impl RecordFilter {
    pub fn compile(&self) -> Result<CompiledFilter, String> {
        let cidr = match self.cidr.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
            Some(c) => Some(super::net::Cidr::parse(c).ok_or_else(|| format!("'{c}' is not a valid CIDR range"))?),
            None => None,
        };
        let status = match self.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(s) if s.len() == 3 && s.ends_with("xx") => Some((s[..1].parse::<u16>().map_err(|_| "bad status class")? * 100, true)),
            Some(s) => Some((s.parse::<u16>().map_err(|_| format!("'{s}' is not a status code or class like 5xx"))?, false)),
        };
        let lc = |o: &Option<String>| o.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.to_ascii_lowercase());
        Ok(CompiledFilter { f: self.clone(), cidr, status, path: lc(&self.path), ua: lc(&self.user_agent), method: self.method.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.to_ascii_uppercase()) })
    }
}

pub struct CompiledFilter {
    f: RecordFilter,
    cidr: Option<super::net::Cidr>,
    status: Option<(u16, bool)>,
    path: Option<String>,
    ua: Option<String>,
    method: Option<String>,
}

impl CompiledFilter {
    pub fn matches(&self, r: &StoredRecord) -> bool {
        let rec = &r.rec;
        if let Some(ip) = self.f.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if rec.client.as_deref() != Some(ip) {
                return false;
            }
        }
        if let Some(c) = &self.cidr {
            match rec.client.as_deref().and_then(super::net::parse_ip) {
                Some(ip) if c.contains(&ip) => {}
                _ => return false,
            }
        }
        if self.f.from.is_some_and(|f| rec.ts < f) || self.f.to.is_some_and(|t| rec.ts > t) {
            return false;
        }
        if let Some(m) = &self.method {
            if rec.method.as_deref() != Some(m.as_str()) {
                return false;
            }
        }
        if let Some(p) = &self.path {
            if !rec.path.as_deref().unwrap_or("").to_ascii_lowercase().contains(p.as_str()) {
                return false;
            }
        }
        if let Some((code, class)) = self.status {
            match rec.status {
                Some(s) if (class && s / 100 == code / 100) || (!class && s == code) => {}
                _ => return false,
            }
        }
        if let Some(v) = self.f.vhost.as_deref().filter(|s| !s.is_empty()) {
            if r.vhost != v {
                return false;
            }
        }
        if let Some(s) = self.f.source.as_deref().filter(|s| !s.is_empty()) {
            if r.source_id != s {
                return false;
            }
        }
        if let Some(u) = &self.ua {
            if !rec.user_agent.as_deref().unwrap_or("").to_ascii_lowercase().contains(u.as_str()) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpLabel {
    pub label: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IpRow {
    pub ip: String,
    pub requests: u64,
    pub rpm: f64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub status: [u64; 6],
    pub not_found: u64,
    pub auth_failures: u64,
    pub distinct_paths: u64,
    pub max_10s: u64,
    pub share: f64,
    pub top_ua: String,
    pub labels: Vec<IpLabel>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpInvestigation {
    pub rows: Vec<IpRow>,
    pub matched_records: u64,
    pub scanned_records: u64,
    pub ring_oldest: Option<i64>,
    pub ring_newest: Option<i64>,
    pub ring_capacity: usize,
    pub truncated: bool,
}

const PROBE_PATHS: [&str; 16] = [
    "/.env", "/.git", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/phpmyadmin", "/pma", "/admin.php", "/cgi-bin", "/.aws", "/vendor/phpunit",
    "/actuator", "/server-status", "/config.php", "/backup", "/.ds_store",
];

fn is_login_path(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    l.contains("login") || l.contains("signin") || l.contains("wp-login") || l.contains("xmlrpc") || l.contains("/auth")
}

#[derive(Default)]
struct IpAcc {
    n: u64,
    first: i64,
    last: i64,
    status: [u64; 6],
    nf: u64,
    auth: u64,
    login_posts: u64,
    paths: HashSet<String>,
    probes: HashSet<&'static str>,
    secs: Vec<i64>,
    uas: HashMap<String, u64>,
}

pub struct LabelRules {
    pub ip_share_warn: f64,
    pub not_found_warn: u64,
}

pub fn label_ip(row: &IpRow, login_posts: u64, probes: usize, rules: &LabelRules) -> Vec<IpLabel> {
    let mut l = Vec::new();
    if row.max_10s >= 50 || (row.rpm >= 120.0 && row.requests >= 120) {
        l.push(IpLabel { label: "High request rate".into(), evidence: format!("{} requests, {:.0}/min over its active span, peak {} in 10 s", row.requests, row.rpm, row.max_10s) });
    }
    if row.not_found >= rules.not_found_warn.max(1) || (row.not_found >= 20 && row.not_found * 2 >= row.requests) {
        l.push(IpLabel { label: "Repeated 404s".into(), evidence: format!("{} of {} requests returned 404 across {} distinct paths", row.not_found, row.requests, row.distinct_paths) });
    }
    if row.auth_failures >= 20 || login_posts >= 30 {
        l.push(IpLabel { label: "Repeated authentication failures".into(), evidence: format!("{} responses with 401/403; {} POSTs to login-like paths (observable from logs only)", row.auth_failures, login_posts) });
    }
    if probes >= 3 || (row.distinct_paths >= 50 && row.not_found * 2 >= row.requests) {
        l.push(IpLabel { label: "Potential scanning pattern".into(), evidence: format!("{} distinct paths, {} well-known probe targets (e.g. /.env, /wp-login.php), {} 404s", row.distinct_paths, probes, row.not_found) });
    }
    if row.share >= rules.ip_share_warn && row.requests >= 50 {
        l.push(IpLabel { label: "Unusual traffic concentration".into(), evidence: format!("{:.0}% of all matched requests in the window", row.share * 100.0) });
    }
    l
}

pub fn investigate<'a>(records: impl Iterator<Item = &'a StoredRecord>, filter: &CompiledFilter, rules: &LabelRules, limit: usize, ring_capacity: usize) -> IpInvestigation {
    let mut acc: HashMap<String, IpAcc> = HashMap::new();
    let (mut scanned, mut matched) = (0u64, 0u64);
    let (mut oldest, mut newest) = (None::<i64>, None::<i64>);
    for r in records {
        scanned += 1;
        oldest = Some(oldest.map_or(r.rec.ts, |o| o.min(r.rec.ts)));
        newest = Some(newest.map_or(r.rec.ts, |o| o.max(r.rec.ts)));
        if !filter.matches(r) {
            continue;
        }
        matched += 1;
        let ip = r.rec.client.clone().unwrap_or_else(|| "(unknown)".into());
        let a = acc.entry(ip).or_insert_with(|| IpAcc { first: r.rec.ts, last: r.rec.ts, ..Default::default() });
        a.n += 1;
        a.first = a.first.min(r.rec.ts);
        a.last = a.last.max(r.rec.ts);
        let class = r.rec.status.map(|s| (s / 100) as usize).filter(|c| (1..=5).contains(c)).unwrap_or(0);
        a.status[class] += 1;
        a.nf += (r.rec.status == Some(404)) as u64;
        a.auth += matches!(r.rec.status, Some(401) | Some(403)) as u64;
        let path = r.rec.path.as_deref().unwrap_or("");
        if r.rec.method.as_deref() == Some("POST") && is_login_path(path) {
            a.login_posts += 1;
        }
        if a.paths.len() < 5000 {
            a.paths.insert(path.to_string());
        }
        let pl = path.to_ascii_lowercase();
        for p in PROBE_PATHS {
            if pl.starts_with(p) {
                a.probes.insert(p);
            }
        }
        if a.secs.len() < 100_000 {
            a.secs.push(r.rec.ts);
        }
        let ua = r.rec.user_agent.clone().unwrap_or_else(|| "-".into());
        if a.uas.len() < 50 || a.uas.contains_key(&ua) {
            *a.uas.entry(ua).or_default() += 1;
        }
    }
    let total = matched.max(1) as f64;
    let mut rows: Vec<(IpRow, u64, usize)> = acc
        .into_iter()
        .map(|(ip, mut a)| {
            a.secs.sort_unstable();
            let mut max10 = 0usize;
            let mut j = 0;
            for i in 0..a.secs.len() {
                while a.secs[i] - a.secs[j] >= 10 {
                    j += 1;
                }
                max10 = max10.max(i - j + 1);
            }
            let span_min = ((a.last - a.first) as f64 / 60.0).max(1.0);
            let top_ua = a.uas.iter().max_by_key(|(_, c)| **c).map(|(u, _)| u.clone()).unwrap_or_default();
            (
                IpRow {
                    ip,
                    requests: a.n,
                    rpm: a.n as f64 / span_min,
                    first_seen: a.first,
                    last_seen: a.last,
                    status: a.status,
                    not_found: a.nf,
                    auth_failures: a.auth,
                    distinct_paths: a.paths.len() as u64,
                    max_10s: max10 as u64,
                    share: a.n as f64 / total,
                    top_ua,
                    labels: vec![],
                },
                a.login_posts,
                a.probes.len(),
            )
        })
        .collect();
    rows.sort_by(|a, b| b.0.requests.cmp(&a.0.requests));
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    let rows = rows
        .into_iter()
        .map(|(mut r, lp, pr)| {
            r.labels = label_ip(&r, lp, pr, rules);
            r
        })
        .collect();
    IpInvestigation { rows, matched_records: matched, scanned_records: scanned, ring_oldest: oldest, ring_newest: newest, ring_capacity, truncated }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpDetail {
    pub row: Option<IpRow>,
    pub timeline: Vec<(i64, u64, u64, u64)>, // minute, requests, 4xx, 5xx
    pub top_paths: Vec<(String, u64)>,
    pub user_agents: Vec<(String, u64)>,
    pub methods: Vec<(String, u64)>,
    pub recent: Vec<StoredRecord>,
}

pub fn ip_detail<'a>(records: impl Iterator<Item = &'a StoredRecord> + Clone, ip: &str, filter: &CompiledFilter, rules: &LabelRules) -> IpDetail {
    let mine: Vec<&StoredRecord> = records.filter(|r| r.rec.client.as_deref() == Some(ip) && filter.matches(r)).collect();
    let inv = investigate(mine.iter().copied(), filter, rules, 1, 0);
    let mut tl: BTreeMap<i64, (u64, u64, u64)> = BTreeMap::new();
    let mut paths: HashMap<String, u64> = HashMap::new();
    let mut uas: HashMap<String, u64> = HashMap::new();
    let mut methods: HashMap<String, u64> = HashMap::new();
    for r in &mine {
        let e = tl.entry(minute_of(r.rec.ts)).or_default();
        e.0 += 1;
        e.1 += r.rec.status.is_some_and(|s| s / 100 == 4) as u64;
        e.2 += r.rec.status.is_some_and(|s| s / 100 == 5) as u64;
        *paths.entry(r.rec.path.clone().unwrap_or_default()).or_default() += 1;
        *uas.entry(r.rec.user_agent.clone().unwrap_or_else(|| "-".into())).or_default() += 1;
        *methods.entry(r.rec.method.clone().unwrap_or_else(|| "-".into())).or_default() += 1;
    }
    let mut row = inv.rows.into_iter().next();
    if let Some(r) = row.as_mut() {
        r.share = 0.0; // share is meaningless inside a single-IP view
        r.labels.retain(|l| l.label != "Unusual traffic concentration");
    }
    IpDetail {
        row,
        timeline: tl.into_iter().map(|(m, (a, b, c))| (m, a, b, c)).collect(),
        top_paths: sorted_top(paths, |v| *v, 25),
        user_agents: sorted_top(uas, |v| *v, 15),
        methods: sorted_top(methods, |v| *v, 10),
        recent: mine.iter().rev().take(200).map(|r| (*r).clone()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn rec(ts: i64, ip: &str, path: &str, status: u16) -> AccessRecord {
        AccessRecord {
            ts,
            tz_offset_min: 0,
            client: Some(ip.into()),
            peer: Some(ip.into()),
            forwarded_used: false,
            method: Some("GET".into()),
            path: Some(path.into()),
            query: None,
            protocol: Some("HTTP/1.1".into()),
            status: Some(status),
            bytes: Some(100),
            referer: None,
            user_agent: Some("curl/8.0".into()),
            duration_us: None,
            vhost: None,
        }
    }

    #[test]
    fn counts_rates_and_status_distribution_are_exact() {
        let mut a = Aggregator::new(1000);
        let t0 = 1_800_000_000 - 1_800_000_000 % 60;
        for i in 0..120 {
            a.add_access("s1", "vh", true, false, rec(t0 + i / 2, "192.0.2.1", "/a", if i % 10 == 0 { 503 } else { 200 }));
        }
        for i in 0..30 {
            a.add_access("s1", "vh", true, false, rec(t0 + 60 + i, "192.0.2.2", "/missing", 404));
        }
        let s = a.summary(t0, t0 + 119, None, 10);
        assert_eq!(s.requests, 150);
        assert_eq!(s.status[2], 108);
        assert_eq!(s.status[5], 12);
        assert_eq!(s.status[4], 30);
        assert!((s.error_rate.unwrap() - 12.0 / 150.0).abs() < 1e-9);
        assert_eq!(s.unique_ips, 2);
        assert_eq!(s.top_ips[0].ip, "192.0.2.1");
        assert_eq!(s.top_error_paths[0].path, "/a", "5xx outrank 4xx");
        assert_eq!(s.peak_rps, 2);
        assert!(s.duration.is_none(), "no durations in input → Not Available");
        assert_eq!(s.series.len(), 2);
        // Sub-minute live window uses per-second counts: last 30 s of the first minute only.
        let s = a.summary(t0 + 30, t0 + 59, None, 10);
        assert_eq!(s.requests, 60);
    }

    #[test]
    fn supplementary_never_double_counts_and_dedup_is_cross_source_only() {
        let mut a = Aggregator::new(1000);
        let t = 1_800_000_000;
        let r = rec(t, "198.51.100.1", "/", 200);
        assert!(a.add_access("ssl_access", "vh", true, true, r.clone()));
        assert!(a.add_access("ssl_request", "vh", false, true, r.clone()));
        assert!(!a.add_access("other_primary", "vh", true, true, r.clone()), "same request from another primary source is a duplicate");
        assert!(a.add_access("ssl_access", "vh", true, true, r.clone()), "identical request in the same log is a distinct request");
        let s = a.summary(t - 60, t + 60, None, 5);
        assert_eq!(s.requests, 2);
        assert_eq!(s.supplementary, 1);
        assert_eq!(s.duplicates, 1);
    }

    #[test]
    fn caps_bound_memory_and_flag_truncation() {
        let mut a = Aggregator::new(100);
        let t = 1_800_000_000 - 1_800_000_000 % 60;
        for i in 0..(MAX_IPS_PER_MINUTE + 500) {
            let ip = format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256);
            a.add_access("s", "vh", true, false, rec(t + 1, &ip, &format!("/p{i}"), 200));
        }
        assert_eq!(a.records.len(), 100, "record ring is bounded");
        let b = a.buckets.values().next().unwrap();
        assert_eq!(b.ips.len(), MAX_IPS_PER_MINUTE);
        assert_eq!(b.ip_overflow, 500);
        let p = b.persisted();
        assert_eq!(p.ips.len(), PERSIST_TOP);
        assert!(p.truncated_lists);
        assert_eq!(p.unique_ips, MAX_IPS_PER_MINUTE as u64);
        let s = a.summary(t, t + 59, None, 10);
        assert!(s.unique_ips_capped);
    }

    #[test]
    fn ip_investigation_filters_and_evidence_labels() {
        let mut a = Aggregator::new(100_000);
        let t = 1_800_000_000;
        for i in 0..200 {
            a.add_access("s", "vh", true, false, rec(t + i / 20, "203.0.113.50", &format!("/scan{i}"), 404));
        }
        for p in ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/"] {
            a.add_access("s", "vh", true, false, rec(t + 5, "203.0.113.50", p, 404));
        }
        for i in 0..40 {
            let mut r = rec(t + i, "2001:db8::9", "/login.php", 401);
            r.method = Some("POST".into());
            a.add_access("s", "vh2", true, false, r);
        }
        a.add_access("s", "vh", true, false, rec(t, "192.0.2.10", "/", 200));
        let rules = LabelRules { ip_share_warn: 0.3, not_found_warn: 100 };
        let all = RecordFilter::default().compile().unwrap();
        let inv = investigate(a.records.iter(), &all, &rules, 100, 100_000);
        assert_eq!(inv.rows[0].ip, "203.0.113.50");
        let labels: Vec<&str> = inv.rows[0].labels.iter().map(|l| l.label.as_str()).collect();
        assert!(labels.contains(&"Repeated 404s") && labels.contains(&"Potential scanning pattern") && labels.contains(&"High request rate"), "{labels:?}");
        assert!(!labels.iter().any(|l| l.to_lowercase().contains("malicious")));
        let v6 = inv.rows.iter().find(|r| r.ip == "2001:db8::9").unwrap();
        assert!(v6.labels.iter().any(|l| l.label == "Repeated authentication failures"));
        let quiet = inv.rows.iter().find(|r| r.ip == "192.0.2.10").unwrap();
        assert!(quiet.labels.is_empty(), "a single normal request gets no label");
        // CIDR (v6), status class, method and vhost filters.
        let f = RecordFilter { cidr: Some("2001:db8::/32".into()), status: Some("4xx".into()), method: Some("post".into()), ..Default::default() }.compile().unwrap();
        let inv = investigate(a.records.iter(), &f, &rules, 100, 100_000);
        assert_eq!(inv.rows.len(), 1);
        assert_eq!(inv.matched_records, 40);
        let f = RecordFilter { vhost: Some("vh".into()), path: Some("WP-LOGIN".into()), ..Default::default() }.compile().unwrap();
        assert_eq!(investigate(a.records.iter(), &f, &rules, 100, 100_000).matched_records, 1);
        assert!(RecordFilter { cidr: Some("bad".into()), ..Default::default() }.compile().is_err());
        let d = ip_detail(a.records.iter(), "203.0.113.50", &all, &rules);
        assert_eq!(d.row.unwrap().requests, 204);
        assert!(!d.timeline.is_empty());
        assert_eq!(d.recent.len(), 200);
    }
}
