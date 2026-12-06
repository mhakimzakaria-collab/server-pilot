# Web Traffic & Health Monitor — architecture (Phase 4, v0.4.0-rc.1)

Agentless, read-only monitoring of Apache (primary) and Nginx (basic) over the existing SSH connection. It stays useful when the website itself is unreachable but SSH still works: it reads the logs on the server, checks the service and probes HTTP *from the server*, and correlates everything locally.

## Components (`src-tauri/src/webmon/`)

| Module | Responsibility |
|---|---|
| `config.rs` | `MonitorConfig` per server profile (linked by the stable profile id; several per profile allowed), templates, validation, JSON persistence in `<data>/webmon.json` |
| `discover.rs` | Read-only discovery (OS, server type and version, MPM, service, active config files, vhosts, LogFormat/CustomLog/TransferLog/ErrorLog, mod_status, MaxRequestWorkers, ports, permissions, logrotate) and **Test configuration** |
| `remote.rs` | `Remote` trait. `SshRemote` runs fixed templates on the session (optionally wrapped in `sudo -n -- sh -c` / `sudo -S`); tests use a local POSIX shell |
| `tail.rs` | Bounded incremental reader: byte offsets, inode identity, rename rotation (old file located with `find -inum`), copytruncate, backlog skip, partial lines, overlong lines |
| `parse.rs` | Apache LogFormat / Nginx log_format compiler, access parser, Apache 2.2/2.4 and Nginx error parsers, timestamp normalization, redaction, UA families |
| `net.rs` | IPv4/IPv6 parsing, CIDR matching (IPv4-mapped IPv6 handled), trusted-proxy client attribution |
| `aggregate.rs` | Per-minute buckets by event time and vhost, bounded record ring, summaries, IP investigation with evidence labels, cross-source dedup |
| `health.rs` | One bounded command per sample: service state, local curl probe (Host/SNI via `--resolve`), mod_status `?auto`, `ps -C`, `/proc/net/tcp{,6}`, load/CPU/memory; desktop-side external probe |
| `diagnose.rs` | Deterministic correlation → state, findings (evidence + confidence), missing signals |
| `alerts.rs` | Rules with warning/critical, consecutive samples, cooldown, acknowledgement, history |
| `history.rs` | JSON Lines per monitor/kind/day, gaps, retention by age and quota |
| `export.rs` | Formula-safe CSV (requests, IP investigation, per-minute history with gaps, alerts) with metadata rows |
| `collector.rs` | Lifecycle: one task per monitor, never duplicated; pause/resume on SSH loss; minute closing; alerts; events |

Frontend: `src/pages/WebTrafficPage.tsx` (Overview, Sources, tabs), `src/webmon/MonitorWizard.tsx`, `WebInvestigate.tsx` (IP Explorer, Requests), `WebHealth.tsx` (Diagnosis, Alerts, History/incident timeline), `webReport.ts` (PDF), `api.ts`.

## Data flow

```
SSH session ──(fixed command templates, bounded)──► tail.rs ──lines──► parse.rs ──records──► aggregate.rs
      │                                                                                     │      │
      └──► health.rs (service/probe/mod_status/ps//proc/net/tcp/load) ──► samples ──────────┤      │
                                                                                            ▼      ▼
                                                  alerts.rs ◄── summaries ── diagnose.rs   history.rs (minutes, health, events, alerts)
                                                                                            │
                     renderer ◄── webmon_live / investigate / requests / diagnose / history ┘   (event: webmon-update)
```

## Collection cycle and limits

* One collector per monitor (`Collectors::start` refuses duplicates). Spawned with `rt::spawn`, which uses the current Tokio runtime or Tauri's global runtime — never `tokio::spawn` from a thread without a reactor (the Phase 2 Connect crash; regression test `collector::tests::lifecycle_start_ingest_pause_resume_stop` starts a collector from a plain thread).
* All Tauri commands are `async`; no lock is held across an `.await`; remote calls go through a global semaphore (4) so many monitors cannot flood the SSH server with channels; each poll opens one short-lived exec channel and never touches interactive terminal channels.
* Per cycle and source: `max_bytes_per_cycle` (default 4 MiB), `max_records_per_cycle` (50 000), command timeout (20 s). Initial bounded tail 1 MiB. Backlog > `max_backlog_bytes` (64 MiB) → skip ahead to a bounded tail and record a gap (affected minutes flagged `partial`). While behind, the next cycle starts after 300 ms instead of the full interval (backpressure without unbounded queues).
* Errors: per-source exponential backoff (5 s → 300 s). SSH loss: collector state `waiting_for_ssh`, offsets kept; when a session for the profile is open again it resumes from the same byte offsets (logs written meanwhile are read then, bounded by the backlog limit). Explicit Disconnect stops the profile's collectors.
* Memory bounds: record ring (default 20 000, max 200 000), per-minute IP map ≤ 5000 and URL map ≤ 2000 entries (overflow counted and flagged), 180 minutes of live buckets, 720 health samples, 2000 error lines, 500 events.

## Counting rules

* **Event time**: requests are bucketed by the timestamp in the log line (normalized to UTC from the line's own offset). Error logs carry local time; the server offset comes from `date +%z` (or the configured override).
* **Only `primary` sources add to totals.** `supplementary` sources are parsed and counted separately so mirrored logs (e.g. CentOS `ssl_request_log` vs `ssl_access_log`) are never double counted. A file may be configured only once.
* **Deduplication** (opt-in per vhost, `dedupPrimary`): a record whose fingerprint (second, client, method, path, query, status, bytes, UA) was already seen *from another primary source* within 5 s is suppressed and counted in `duplicates`. Identical requests in the same file are always kept. Without request ids this is best effort.
* **Live windows** (1/5/15/60 min) use exact per-second counts inside partially covered minutes.
* **Minute closing**: a minute is written to history 2 minutes after it ends (server clock = local clock + measured skew). Minutes with no traffic while monitoring was online are written as observed zeros; minutes when monitoring was offline are absent → reported as **gaps**, never interpolated. The first minute after start and minutes affected by rotation without the old file, copytruncate, skipped backlog or failing primary sources are flagged `partial`. Records arriving after their minute was saved are counted as `lateRecords`. On restart, already-saved minutes are never written again.

## IP attribution

Client = TCP peer (`%h`/`%a`/`$remote_addr`). A forwarded header in the format (`%{X-Forwarded-For}i`, `%{X-Client-IP}i`, `$http_x_forwarded_for`, …) is used **only** when the peer is inside a configured trusted-proxy CIDR; the chain is walked right-to-left, skipping trusted hops, and stops at anything that is not an IP. With no trusted proxies configured (the default) the header is ignored. The `%{X-Client-IP}i` field is therefore not trusted unless explicitly configured.

## Health and diagnosis

* Local probe runs on the server (`curl --resolve host:port:127.0.0.1`), so virtual-host routing and TLS SNI are honoured while connecting locally. Exit codes are classified (timeout, refused, TLS, DNS, empty reply, reset, HTTP 5xx). It does not prove public reachability; the optional external probe runs from this PC.
* mod_status is requested only on loopback through SSH; ServerPilot never exposes it. `?auto` is parsed (BusyWorkers, IdleWorkers, scoreboard, totals). Utilization is computed **only** when MaxRequestWorkers is known (explicitly configured value found by discovery, or entered by the user); the scoreboard length is not used as a substitute.
* Diagnosis states: `ssh_unreachable`, `apache_stopped`, `apache_running_http_timeout`, `ssh_reachable_web_unreachable`, `high_worker_utilization`, `high_connection_pressure`, `elevated_server_errors`, `potential_backend_bottleneck`, `degraded`, `healthy`, `insufficient_evidence`. Backend (PHP/database) findings require matching error-log evidence and are worded as "potential", with confidence ≤ medium.

## Storage

`<data>/webmon.json` (configurations), `<data>/webmon/<monitor>/traffic|health|events-YYYYMMDD.jsonl`, `alerts.json`. JSON Lines rather than SQLite: same scheme as the existing metrics history, no native dependency, whole-day files make retention and quotas trivial. Retention 1/7/30/custom days plus an MB quota (oldest days removed first; the current day is never removed). Raw log lines are never persisted.

## Nginx vs Apache

| Capability | Apache | Nginx |
|---|---|---|
| Access/error log parsing | Full (LogFormat compiler) | Common/combined/custom `log_format` variables |
| Discovery of active config | `httpd -t -D DUMP_INCLUDES` (+ fallback parse) | `nginx -T` (often needs root) |
| Worker metrics | mod_status `?auto` | **Not implemented** (stub_status not parsed) |
| Service, probe, TCP, system | Yes | Yes |

## Tested limits

See `docs/WEB_MONITOR_TEST_RESULTS.md` (benchmark: parse throughput, history growth, large-file read latency).
