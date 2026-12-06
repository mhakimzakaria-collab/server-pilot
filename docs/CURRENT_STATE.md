# Current state — 2026-11-16 (Phase 4, v0.4.0-rc.1)

- **Branch:** `master` — `git log --oneline -5`. Version **0.4.0-rc.1**, channel **rc** (`release.json`); MSI ProductVersion 0.4.0.1.
- **Installed on this machine:** 0.4.0-rc.1 (NSIS upgrade from 0.3.0 on 2026-11-16, authorized by the user; data and credentials verified unchanged). The installed binary reports commit `8ae40df-dirty` because it was built before the Phase 4 commit; sources are identical apart from test-only changes.

## Phase 4 status — PARTIAL
Web Traffic & Health Monitoring is implemented end to end and tested (Rust 94/94 without Docker, frontend 43/43, Web Monitor E2E 20/20 on the release exe, benchmark). Not yet validated on a real Apache server. See docs/WEB_MONITOR_TEST_RESULTS.md and agent/NEXT_ACTIONS.md.

## Phase 3 status
| Item | State |
|---|---|
| Connect crash (0xC0000409) | **Root cause identified and fixed**; reproduced on the old build and verified fixed on 0.3.0 against a loopback dev SSH server (docs/CRASH-ANALYSIS.md) |
| Diagnostic logging, panic records, previous-session outcome, Settings → Diagnostics | Done |
| Versioning: single source, validation script, About screen, upgrade test | Done |
| Light / Dark / System themes | Done (tokens, no-flash, live system follow, terminal/chart palettes, contrast tests) |
| Centralized branding with stable identity | Done; disposable rename build verified |
| Docker-dependent suites (27 Rust fixture tests, full E2E) | **BLOCKED_BY_ENVIRONMENT** |

## Why still "rc", not "stable"
The release checklist (docs/RELEASE.md) requires the Docker fixture suites and the full desktop E2E; they could not run. The crash itself is fixed and verified.

## Recovery / verification commands
```bat
cd <repository root>
npm install && npm test && npm run build
scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml --lib -- --skip fixture_tests
scripts\tauri-build.cmd
:: crash regression without Docker:
scripts\cargo.cmd build -j 4 --release --manifest-path src-tauri\Cargo.toml --example devsshd
set DEVSSHD_PASSWORD=devsshd-test-only-password
start "" src-tauri\target\release\examples\devsshd.exe 22299 %TEMP%\sp-devsshd\state
node tests\e2e\connect-regression.mjs
node tests\e2e\desktop-e2e.mjs --offline
node tests\e2e\brand-check.mjs src-tauri\target\release\serverpilot-studio.exe brand\brand.json
```
