# Web Monitor — test results (v0.4.0-rc.1, 2026-11-16)

Environment: Windows 11, Rust 1.100, Node 22, Git for Windows bash/coreutils/curl. **Docker unavailable** (see KNOWN_ISSUES); all Phase 4 tests below ran without Docker. No production server was contacted.

## Summary

| Suite | Result |
|---|---|
| Rust unit/integration tests without Docker (`--lib -- --skip fixture_tests`) | **94 / 94 PASS** (38 new in `webmon::*`) |
| Docker fixture tests (27, pre-existing) | **BLOCKED_BY_ENVIRONMENT** (not run) |
| Frontend (Vitest) | **43 / 43 PASS** (12 new in `src/webmon/webmon.test.tsx`) |
| TypeScript `tsc -b` | PASS |
| Web Monitor E2E on the release exe (`tests/e2e/webmon-e2e.mjs`) | **20 / 20 PASS** |
| Connect crash regression (`connect-regression.mjs`) | 8 / 8 PASS |
| Offline desktop E2E (`desktop-e2e.mjs --offline`) | 6 / 6 PASS |
| Brand check (temp data) | 4 / 4 PASS |
| Upgrade data compatibility (0.4.0-rc.1 on a **copy** of the real 0.3.0 data folder) | 6 / 6 PASS, pre-existing files byte-identical |
| Release validation | PASS (`0.4.0-rc.1`, channel rc, MSI version 0.4.0.1) |
| Release exe + NSIS (5.98 MiB) + MSI (8.97 MiB) | Built |
| NSIS upgrade 0.3.0 → 0.4.0-rc.1 on the user's real installation (authorized 2026-11-16) | **PASS**: silent install exit 0; exe 0.4.0-rc.1; exactly one uninstall entry (DisplayVersion 0.4.0-rc.1); 7 data files byte-identical; 3 Credential Manager entries unchanged; installed app launches, About shows 0.4.0-rc.1/RC, profile listed, credential found, clean shutdown logged |
| MSI install | NOT RUN (UAC) |

## Rust tests (`src-tauri/src/webmon`)

* **parse**: epoch math; CLF/ISO timestamps normalised to UTC with source offset; combined format full record (no invented duration); custom format with `%{X-Client-IP}i` untrusted by default and trusted only via trusted proxies; mod_ssl `ssl_request_log` + IPv6 + `%D`; malformed/truncated/escaped lines, TLS-on-plain-port garbage; long URLs clipped, tokens and sensitive query values redacted; Nginx main/ISO/`$request_time`/`$host`; format without timestamp rejected; Apache 2.4/2.2 and Nginx error logs with categories (worker limit, memory, database, upstream) and secret redaction.
* **net**: CIDR v4/v6, IPv4-mapped IPv6, invalid prefixes; IP with ports/brackets; trusted-proxy XFF walk (spoofed leftmost hop ignored, garbage stops the walk).
* **config**: templates validate and persist per profile; edits keep id/created; limits clamped; unsafe paths/services/status URLs/probe paths/trusted proxies/duplicate files rejected.
* **tail**: header parsing, line limits, quoting; explicit permission-denied/missing/error states (never "empty"); **real shell** (Git Bash coreutils, exact SSH templates): missing file, bounded initial tail without partial first line, incremental reads, partial line completion, no duplicate reads, rename rotation with old-file remainder recovered via `find -inum`, copytruncate, backlog skip with per-cycle cap.
* **aggregate**: exact counts/status classes/error rate/peak rps; sub-minute live windows; supplementary never counted; cross-source-only dedup; memory caps and truncation flags; IP investigation with evidence labels (404s, scanning, auth failures, high rate, no label for normal traffic, never "malicious"), CIDR/status-class/method/vhost/path filters, IP detail.
* **health**: mod_status `?auto` parsing, no invented utilization, 403/404 hints; curl probe classification (ok/5xx/timeout/refused/TLS/no curl); `/proc/net/tcp{,6}` states, ports and remotes (IPv6 + mapped); full health command quoting and `--resolve` SNI; CPU from deltas; inactive service, status 403, missing /proc.
* **diagnose**: stopped vs running-but-timeout vs saturation vs healthy vs insufficient evidence; backend only suggested with log evidence (confidence medium, "does not prove"); spike requires 30-min baseline; external-only failure.
* **alerts**: consecutive samples, update not duplicate, ack, resolution, cooldown suppression of flapping, re-fire after cooldown, probe timeouts, SSH disconnect, stale open alerts closed on restart.
* **history**: day files, gaps (not zeros), age retention, quota deletes oldest days first, path-traversal guard.
* **export**: CSV metadata rows, formula neutralisation, `n/a` durations, gaps labelled "not zero traffic".
* **collector**: lifecycle against a real shell — start from a thread **without a Tokio runtime** (Phase 2 crash regression), duplicate refused, ingest, pause on SSH loss, nothing read while paused, resume from stored offsets with no double counting, ssh_disconnect alert raised and resolved, clean stop, restart; rapid start/stop ×20 with two monitors, stop by profile.

## E2E (`node tests/e2e/webmon-e2e.mjs`, release exe, isolated data/export dirs)

Two loopback `devsshd` servers in exec mode (`DEVSSHD_EXEC_BASH`) run the real commands over real SSH channels against synthetic Apache logs written live (IPv4/IPv6, a scanner with 404s, POST 401s, 503s, sensitive query values, PHP/MySQL error lines); a local HTTP fixture serves `/server-status?auto`.

```
PASS  1. configure monitoring (wizard: template, manual overrides, Test configuration)
PASS  2. configuration saved locally, linked to the profile id, no secrets
PASS  3. start monitoring
PASS  4. receive log events over SSH (rps > 0)
PASS  5. live charts + mod_status worker metrics (via SSH loopback curl)
PASS  6. investigate an IP (evidence labels, detail, timeline)
PASS  6b. IPv6 CIDR filter
PASS  7. filter request history (status 404); query secrets redacted
PASS  7b. sensitive query values redacted in the UI
PASS  8. export CSV (timestamped, sampled flag, redacted, formula-safe)
PASS  9. generate incident report (PDF)  — 61 KB
PASS  9b. diagnosis with evidence/confidence/missing signals
PASS  9c. log rotation handled (old-file remainder recovered, new file read)
PASS  10. stop monitoring cleanly
PASS  11. reconnect and resume (collector pauses on SSH loss, resumes from offsets)
PASS  12. switch between server profiles (independent per-profile monitors)
PASS  13. Light/Dark/System theme switching with the module open
PASS  14. existing SSH terminal still works alongside monitoring
PASS  history/events persisted locally (redacted aggregates only)
PASS  15. no native crash; diagnostic log has collector lifecycle, no secrets
20 passed, 0 failed; process alive at end: true
```

Not covered by E2E: TCP connection counts (Git Bash has no `/proc/net/tcp`; parser covered by unit tests with fixtures), a real systemd/httpd service, a real CentOS 7 host, real Apache discovery (`httpd -t -D DUMP_INCLUDES`) — discovery parsing is unit-tested on CentOS-style config fixtures; the Docker CentOS 7/Rocky fixtures are BLOCKED_BY_ENVIRONMENT.

## Performance (`--example webmon_bench`, release build)

| Measurement | Result |
|---|---|
| Parse + aggregate, 500 000 lines (70 MiB; 20 % IPv6, 200 000 distinct IPs, 2 % 1.5 KB URLs, 1 % invalid) | **~67 000 lines/s (9.5 MiB/s)** single-threaded; 495 000 parsed, 5 000 rejected |
| Memory bounds under high cardinality | per-minute IP map capped at 5 000 (285 000 counts overflowed and flagged), record ring capped at 20 000; unique IPs reported as lower bound (capped) |
| History growth (worst case: 1 day, every minute with full top-200 IP/URL lists) | **25.6 MiB/day**; write 1.1 s; 24 h query 0.64 s. Default quota 200 MB ≈ 7 days at this worst case |
| Incremental read on a 256 MiB file (real template via Git Bash) | stat-only poll 0.18 s; 4 MiB chunk from the middle 0.33 s; file never read whole |

Interpretation: in steady state a source is polled every interval (10 s) and each poll reads up to 4 MiB. When a source is behind, the next poll starts after 300 ms instead of the interval, so catch-up throughput is about 4 MiB per (SSH round trip + ~0.3–0.5 s) — several MiB/s on a LAN, well below the parser's ~9.5 MiB/s. A backlog beyond 64 MiB is skipped with a recorded gap instead of being read.

Not measured: multi-hour soak on a real server, UI frame timing under load, memory of the desktop process over days.
