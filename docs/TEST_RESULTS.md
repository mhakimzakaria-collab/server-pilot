# Test results — Phase 3, version 0.3.0 (channel rc), 2026-11-15

**PASS** = executed this session and passed. **BLOCKED_BY_ENVIRONMENT** = needs the Docker fixtures; Docker Desktop is unavailable on this machine, so these were NOT executed and are NOT claimed as passing.

## Crash fix (0xC0000409 on Connect)
| Check | Result |
|---|---|
| WER/Event Viewer evidence collected, fault offset symbolized with the exact build's PDB | Done — `std::panicking::panic_with_hook` (abort path) |
| Reproduction with the original build `6af92839` (`tests/e2e/connect-regression.mjs` + `examples/devsshd`) | **Reproduced**: process exit `0xc0000409`; panic `there is no reactor running` at `src\metrics.rs:210` |
| Same test on the fixed 0.3.0 release build | **PASS 8/8** (connect + trust, dashboard + background sampler, charts from recorded samples, terminal, theme switch without disconnect, theme persisted, disconnect + pinned reconnect, diagnostic log without secrets) |
| `rt::tests::*` (3 regression unit tests) | **PASS** |
| Not re-tested against a production server (policy) or the Docker fixtures (unavailable) | — |

## Rust unit tests (no Docker) — `scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml --lib -- --skip fixture_tests` → **PASS 56/56**
New in Phase 3: `rt` (3), `diag::panic_is_recorded_redacted`, `diag::rotation_and_retention`.
## Rust Docker fixture tests (27) → **BLOCKED_BY_ENVIRONMENT**

## Frontend — `npm test` → **PASS 31/31** (5 files); `npm run build` → **PASS**
New: theme resolution/switching/persistence, terminal palettes, every dark token overridden in light, WCAG contrast for both palettes (text ≥7:1, muted/button/banners ≥4.5:1, status ≥3:1), token-only component styles, release validation, refusal of identity-changing brand files.

## Release metadata — `npm run release:validate` → **PASS** (`ServerPilot Studio` 0.3.0, channel rc, identity com.serverpilot.studio); validation also correctly failed before branding was applied.

## Desktop E2E on the 0.3.0 release build
| Suite | Result |
|---|---|
| `connect-regression.mjs` (devsshd) | **PASS 8/8** |
| `desktop-e2e.mjs --offline` | **PASS 6/6**, exit code 0, 0 test credentials left |
| `brand-check.mjs` (real brand, temp data) | **PASS 4/4** (title, wordmark, About version/channel/commit, identifier) |
| `desktop-e2e.mjs` full | **BLOCKED_BY_ENVIRONMENT** |

## Branding (disposable "Orbit Console QA" build) → **PASS**
Installer, window title, exe ProductName/FileDescription/Copyright, Start-menu shortcut, uninstall DisplayName/Publisher/Version; `brand-check.mjs --real-data` **6/6** (existing profile listed, its Credential Manager entry found); real profile files byte-identical; real install untouched; alternate build uninstalled.

## Windows packaging → **PASS**
- `src-tauri\target\release\bundle\nsis\ServerPilot Studio_0.3.0_x64-setup.exe` (5.46 MiB), `…\msi\ServerPilot Studio_0.3.0_x64_en-US.msi` (8.21 MiB).
- Upgrade test: 0.1.0 installer → 0.3.0 installer (silent, per-user): exe version 0.1.0 (ts 6af92839) → 0.3.0 (ts 6af9429c), uninstall entry 0.1.0 → 0.3.0, exactly one entry, Start-menu shortcut kept, user data files (5) byte-identical, Credential Manager entries unchanged, installed app opens and exits with code 0. **0.3.0 is now the installed version.**
- Diagnostics: forced kill followed by relaunch → log reports `previous session outcome: unexpected_termination`; clean close removes the session marker.
- MSI install not executed (per-machine, needs UAC).
