# Next actions

Checkpoint: **Phase 4 (Web Traffic & Health Monitoring) implemented — status PARTIAL** (see agent/CURRENT_STATE.json).
Version 0.4.0-rc.1, channel rc. Release exe + NSIS + MSI built from the Phase 4 sources.

## Completed (Phase 4)
Configuration model/persistence/templates, read-only discovery + Test configuration, Apache/Nginx parsers, bounded
incremental SSH collection (rotation, truncation, backlog, reconnect), aggregation, local history (gaps, retention,
quota), mod_status/probe/TCP/system health, diagnosis, alerts, CSV/PDF exports, Web Traffic UI (wizard, overview,
IP Explorer, requests, diagnosis, alerts, history, sources), tests (Rust 94 non-Docker, frontend 43, Web Monitor E2E
20/20), benchmark, docs (docs/WEB_MONITOR_*.md, RELEASE.md).

## Pending (in order)
1. Validate on a real, **non-production** Apache host (ideally CentOS 7 / Apache 2.4.6): wizard Discover, confirm
   `httpd -t -D DUMP_INCLUDES` parsing, the real `ssl_access_log` format and mod_status reachability
   (status_module loaded ≠ reachable). Do NOT use a production server for testing.
2. When Docker works: `docker compose -f tests\ssh-fixture\compose.yaml up -d --build`, then
   `scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml` (27 fixture tests) and
   `node tests\e2e\desktop-e2e.mjs` (full). Optionally add a CentOS 7 httpd fixture for the Web Monitor.
3. DONE 2026-11-16: NSIS upgrade 0.3.0 → 0.4.0-rc.1 on the real install (one uninstall entry, data and credentials
   unchanged, app launches). Next build from a clean tree will stamp the real commit instead of `8ae40df-dirty`.
4. Human visual review of the Web Traffic pages in Light and Dark.
5. Optional: Nginx stub_status parsing; multi-hour soak on a real server.
6. Promote to stable only after the docs/RELEASE.md checklist: final version 0.4.0, channel stable,
   `node scripts/validate-release.mjs --require-stable`.

## Exact commands
```bat
cd <repository root>
npm test && npx tsc -b --noEmit
scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml --lib -- --skip fixture_tests
scripts\cargo.cmd build -j 4 --release --manifest-path src-tauri\Cargo.toml --example devsshd
scripts\tauri-build.cmd
node tests\e2e\webmon-e2e.mjs
scripts\cargo.cmd run -j 4 --release --manifest-path src-tauri\Cargo.toml --example webmon_bench
```
