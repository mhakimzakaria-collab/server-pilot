//! Web Monitor performance benchmark (synthetic data; no network). Run in release:
//!   scripts\cargo.cmd run -j 4 --release --manifest-path src-tauri\Cargo.toml --example webmon_bench
//! Measures: parse+aggregate throughput (mixed IPv4/IPv6, high-cardinality IPs, long URLs, 1% invalid),
//! memory-bounding caps, local history growth per day, and incremental read latency on a large file
//! through the real command template (Git Bash), including a 256 MiB file never loaded into memory.
use app_lib::webmon::aggregate::{Aggregator, MinuteBucket};
use app_lib::webmon::history::History;
use app_lib::webmon::parse::{CompiledFormat, FormatKind, parse_access};
use app_lib::webmon::tail::read_command;
use std::io::Write;
use std::time::Instant;

fn clf(ts: i64) -> String {
    let (y, m, d) = app_lib::webmon::parse::civil_from_days(ts.div_euclid(86400));
    let s = ts.rem_euclid(86400);
    const M: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{d:02}/{}/{y}:{:02}:{:02}:{:02} +0800", M[m as usize - 1], s / 3600, (s / 60) % 60, s % 60)
}

fn main() {
    let fmt = CompiledFormat::compile(FormatKind::Apache, r#"%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %D"#).unwrap();
    let n: usize = std::env::args().nth(1).and_then(|v| v.parse().ok()).unwrap_or(500_000);
    let t0 = 1_800_000_000i64;
    let mut lines = Vec::with_capacity(n);
    for i in 0..n {
        let ip = if i % 5 == 0 { format!("2001:db8:{:x}::{:x}", i % 65536, i % 977) } else { format!("10.{}.{}.{}", (i / 65536) % 256, (i / 256) % 256, i % 256) };
        let path = if i % 50 == 0 { format!("/search/{}", "q".repeat(1500)) } else { format!("/p/{}", i % 3000) };
        if i % 100 == 0 {
            lines.push(format!("garbage line {i}"));
        } else {
            lines.push(format!(r#"{ip} - - [{}] "GET {path}?id={i}&token=abc HTTP/1.1" {} {} "-" "Mozilla/5.0 Chrome/120" {}"#, clf(t0 + (i as i64) / 200), if i % 37 == 0 { 503 } else { 200 }, i % 9000, i % 900_000));
        }
    }
    let bytes: usize = lines.iter().map(|l| l.len() + 1).sum();
    let mut agg = Aggregator::new(20_000);
    let start = Instant::now();
    let (mut ok, mut bad) = (0u64, 0u64);
    for l in &lines {
        match parse_access(&fmt, l, &[]) {
            Ok(r) => {
                agg.add_access("s", "vh", true, false, r);
                ok += 1;
            }
            Err(_) => bad += 1,
        }
    }
    let el = start.elapsed().as_secs_f64();
    let max_ips = agg.buckets.values().map(|b| b.ips.len()).max().unwrap_or(0);
    let overflow: u64 = agg.buckets.values().map(|b| b.ip_overflow).sum();
    println!("PARSE+AGGREGATE: {n} lines ({:.1} MiB) in {el:.2}s = {:.0} lines/s, {:.1} MiB/s; parsed {ok}, rejected {bad}", bytes as f64 / 1048576.0, n as f64 / el, bytes as f64 / 1048576.0 / el);
    println!("BOUNDS: {} minute buckets, max {} IPs/bucket (cap 5000), {} overflowed IP counts, record ring {} (cap 20000)", agg.buckets.len(), max_ips, overflow, agg.records.len());
    let s = agg.summary(t0 - 28800, t0 - 28800 + (n as i64) / 200, None, 25); // lines carry +0800
    println!("SUMMARY: {} requests, unique IPs >= {} (capped: {}), 5xx {}", s.requests, s.unique_ips, s.unique_ips_capped, s.status[5]);

    // History growth: one full day of minute buckets with full top-200 lists.
    let dir = std::env::temp_dir().join(format!("sp-webmon-bench-{}", std::process::id()));
    let h = History::new(dir.clone());
    let day = t0 - t0 % 86400;
    let mut batch = Vec::new();
    for m in 0..1440 {
        let mut b = MinuteBucket::new(day + m * 60, "vh");
        b.requests = 12000;
        for i in 0..250 {
            b.ips.insert(format!("10.0.{}.{}", i / 256, i % 256), Default::default());
            b.paths.insert(format!("/catalog/item/{i}/details"), Default::default());
        }
        batch.push(b);
    }
    let st = Instant::now();
    h.append_minutes("wm-bench", &batch).unwrap();
    let usage = h.usage("wm-bench");
    let q = Instant::now();
    let r = h.query("wm-bench", day, day + 86399, None, 25);
    println!("HISTORY: 1 day (1440 minutes, top-200 lists) = {:.1} MiB on disk; write {:.2}s; 24h query {:.2}s ({} minutes, {} gaps)", usage.bytes as f64 / 1048576.0, st.elapsed().as_secs_f64(), q.elapsed().as_secs_f64(), r.minutes_recorded, r.gaps.len());
    let _ = std::fs::remove_dir_all(&dir);

    // Incremental reads on a large file via the real command template (Git Bash), never loading it whole.
    let bash = r"C:\Program Files\Git\bin\bash.exe";
    if std::path::Path::new(bash).exists() {
        let big = std::env::temp_dir().join(format!("sp-webmon-big-{}.log", std::process::id()));
        {
            let mut f = std::io::BufWriter::new(std::fs::File::create(&big).unwrap());
            let mut written = 0usize;
            let mut i = 0usize;
            while written < 256 * 1024 * 1024 {
                let l = &lines[i % lines.len()];
                f.write_all(l.as_bytes()).unwrap();
                f.write_all(b"\n").unwrap();
                written += l.len() + 1;
                i += 1;
            }
        }
        let size = std::fs::metadata(&big).unwrap().len();
        let p = big.to_string_lossy().replace('\\', "/");
        let p = format!("/{}{}", p[..1].to_ascii_lowercase(), &p[2..]);
        let mut times = vec![];
        for k in 0..5u64 {
            let off = size - 4 * 1024 * 1024 * (k + 1);
            let st = Instant::now();
            let out = std::process::Command::new(bash).arg("-c").arg(read_command(&p, "", off, 4 * 1024 * 1024).unwrap()).output().unwrap();
            times.push(st.elapsed().as_secs_f64());
            assert!(out.stdout.starts_with(b"STAT "));
        }
        let stat_only = Instant::now();
        let _ = std::process::Command::new(bash).arg("-c").arg(read_command(&p, "", size, 4 * 1024 * 1024).unwrap()).output().unwrap();
        println!("READ: {:.0} MiB file; stat-only poll {:.3}s; header polls {:?}s (template: stat + tail -c +N | head -c 4MiB, file never fully read)", size as f64 / 1048576.0, stat_only.elapsed().as_secs_f64(), times.iter().map(|t| (t * 1000.0).round() / 1000.0).collect::<Vec<_>>());
        // Real 4 MiB chunk read from an offset deep inside the file (inode matched).
        let ino = String::from_utf8_lossy(&std::process::Command::new(bash).arg("-c").arg(format!("stat -L -c %i '{p}'")).output().unwrap().stdout).trim().to_string();
        let st = Instant::now();
        let out = std::process::Command::new(bash).arg("-c").arg(read_command(&p, &ino, size / 2, 4 * 1024 * 1024).unwrap()).output().unwrap();
        println!("READ: 4 MiB chunk from the middle of the file in {:.3}s ({} bytes returned)", st.elapsed().as_secs_f64(), out.stdout.len());
        let _ = std::fs::remove_file(&big);
    } else {
        println!("READ: SKIPPED (Git Bash not found)");
    }
}
