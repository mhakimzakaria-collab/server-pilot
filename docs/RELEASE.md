# Versioning and release process

## Single source of truth
| What | Source | Propagated by |
|---|---|---|
| Semantic version (`MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH-rc.N`) | `package.json` `version` | `scripts/brand.mjs` → `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json` → NSIS/MSI metadata, exe resources, `build_info::VERSION` (About, diagnostics) |
| Release channel (`dev` / `rc` / `stable`) | `release.json` | `build.rs` → `build_info::CHANNEL` (About, logs) |
| Commit / build time | git + build clock (`SOURCE_DATE_EPOCH` honoured) | `build.rs` (`-dirty` suffix when tracked files are modified) |
| Display branding | `brand/brand.json` | `scripts/brand.mjs` (see BRANDING.md) |

MSI ProductVersion must be numeric, so for `X.Y.Z-rc.N` `brand.mjs` writes `bundle.windows.wix.version = X.Y.Z.N` (e.g. 0.4.0-rc.1 → 0.4.0.1); final versions leave it unset. Note: MSI compares only the first three fields, so moving from `0.4.0-rc.N` (MSI 0.4.0.N) to final `0.4.0` via MSI requires uninstalling the rc first; NSIS upgrades are unaffected. A pre-release version can never be validated for the stable channel (`--require-stable` also rejects it).

`scripts/validate-release.mjs` fails the build when versions, channel, branding or the stable identity disagree. `scripts\tauri-build.cmd` always runs `brand.mjs` then `validate-release.mjs` before `tauri build`.

## Bumping the version
1. Edit `package.json` `version` (and `release.json` `channel`).
2. `npm run brand:apply && npm run release:validate`.
3. Commit, build with `scripts\tauri-build.cmd`.

## Release checklist (promote `rc` → `stable` only when every item passes)
- [ ] `npm run release:validate` OK
- [ ] `npm test` and `npm run build`
- [ ] `scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml` — **including Docker fixture tests** (`docker compose -f tests\ssh-fixture\compose.yaml up -d --build`)
- [ ] `node tests\e2e\desktop-e2e.mjs` (full) and `--offline`
- [ ] `node tests\e2e\connect-regression.mjs` against `examples/devsshd` (crash regression)
- [ ] `node tests\e2e\brand-check.mjs <exe> brand\brand.json`
- [ ] `node tests\e2e\webmon-e2e.mjs` (Web Monitor: devsshd exec mode + Git Bash) and `--example webmon_bench`
- [ ] NSIS: fresh install, upgrade from the previous release (version updates, one uninstall entry, user data + credentials byte-identical), launch, clean exit, uninstall
- [ ] Settings → About shows the expected version/commit/channel; Diagnostics shows a clean previous session
- [ ] Docs updated (TEST_RESULTS, CURRENT_STATE, CHANGELOG section below)
- [ ] Set `release.json` channel to `stable`, rebuild, `node scripts/validate-release.mjs --require-stable`

## Upgrade and data policy
Installers replace only program files in `%LOCALAPPDATA%\<display name>`. User data lives in `%LOCALAPPDATA%\ServerPilotStudio` (profiles, settings, known hosts, audit log, metrics, logs) and secrets in Windows Credential Manager under the stable service name; neither is touched by install, upgrade or uninstall. Settings files are forward-compatible: new fields have serde defaults, unknown fields are ignored.

## Changelog
- **0.4.0-rc.1 (rc)** — Web Traffic & Health Monitoring (Phase 4): per-profile monitor configuration, read-only discovery, Apache/Nginx log parsing, bounded incremental SSH collection with rotation handling, live dashboard, IP Explorer, request filtering, Apache mod_status/worker, TCP and HTTP health, diagnosis, alerts, local history with gaps and retention, CSV/PDF incident exports.
- **0.3.0 (rc)** — Fix: Connect crash (0xC0000409). Diagnostics logging, About/Diagnostics settings, Light/Dark/System themes, centralized branding, release validation.
- 0.1.0 — Phase 1 + Phase 2 feature set (version was not bumped during Phase 2).
