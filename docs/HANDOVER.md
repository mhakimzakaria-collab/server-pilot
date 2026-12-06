# Handover

Read in order: `docs/CURRENT_STATE.md` → `docs/TASK_REGISTRY.md` → `docs/KNOWN_ISSUES.md` → `docs/ARCHITECTURE.md`.

## Recover the environment

```bat
cd <repository root>
git status && git log --oneline -5
:: Start Docker Desktop first if `docker ps` fails
docker compose -f tests\ssh-fixture\compose.yaml up -d --build
npm install
npm test && npm run build
scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml
scripts\tauri-build.cmd
npm run test:e2e        :: drives the release exe's real UI against the fixtures (25 steps)
```

## Manual desktop verification checklist (not yet performed by a person; automated equivalent: `npm run test:e2e`)

Run `src-tauri\target\release\serverpilot-studio.exe` (or install `src-tauri\target\release\bundle\nsis\*.exe`) with the fixtures up.

1. Sidebar → ＋ → Name `fixture`, Environment `test`, Host `127.0.0.1`, Port `22222`, User `serverpilot`, Password: the test-only value in `tests/ssh-fixture/compose.yaml`. Save.
2. Connect → the "Verify server identity" dialog shows `ssh-ed25519` and a `SHA256:` fingerprint. Compare it with `docker exec serverpilot-ssh-fixture sh -c "ssh-keygen -lf /config/ssh_host_keys/ssh_host_ed25519_key.pub"`.
3. Cancel → toast "not trusted"; Settings → Known hosts is still empty.
4. Connect → Trust → Terminal page opens a shell. Run `whoami && pwd && ls`.
5. Resize the window, then run `stty size` (it changes). Run `sleep 30`, press Ctrl+C, and the prompt returns.
6. "+ New terminal" opens a second independent shell. Switch to Files and back; both shells are still alive.
7. Disconnect → terminals show `[session closed]`. Connect again → no trust prompt (pinned).
8. Files: upload a file, download it, and check the "✓ SHA-256" queue entries. Upload again → overwrite confirmation. Try rename, new folder, permissions, and delete (typed confirmation for folders).
9. Dashboard, Services, Cron and Logs on a second profile `127.0.0.1:22223` (CentOS 7 legacy fixture, same test credentials). For Services, tick "Use sudo" and "Use stored SSH password", then restart `spdemo`.
10. Database: New connection → tunnel via `fixture`, host `mariadb`, port `3306`, user `spuser`, password from compose. Connect, browse `spfixture.customers`, run `DELETE FROM customers` → refused (read-only).
11. Host-key mismatch: stop the Alpine fixture, delete `tests/ssh-fixture/state/ssh_host_keys/*`, start it, then Connect → red "connection blocked" dialog with no trust option.
12. Pull the network (`docker stop serverpilot-ssh-fixture`) while connected → a "Connection … was lost" toast within about a minute.
13. Close the window → process exits (Task Manager).

## Phase 4 status
Version 0.4.0-rc.1 (rc). Web Traffic & Health Monitoring: docs/WEB_MONITOR_ARCHITECTURE.md, WEB_MONITOR_CONFIGURATION.md, WEB_MONITOR_SECURITY.md, WEB_MONITOR_TEST_RESULTS.md. E2E without Docker: `node tests\e2e\webmon-e2e.mjs` (starts two devsshd instances in exec mode via Git Bash).

## Phase 3 status
Version 0.3.0 (rc). The Connect crash is fixed and verified (docs/CRASH-ANALYSIS.md). New docs: RELEASE.md (versioning + checklist), BRANDING.md (rebranding + identity policy). Without Docker, use `examples/devsshd` + `tests/e2e/connect-regression.mjs` for real UI ↔ SSH checks.

## Phase 2 status
Phase 2 is implemented and packaged. Server-dependent tests are BLOCKED_BY_ENVIRONMENT because Docker Desktop crashed on this machine; follow `agent/NEXT_ACTIONS.md` to run them. The offline E2E (`node tests\e2e\desktop-e2e.mjs --offline`) needs no Docker.

Note: the E2E only deletes Credential Manager entries for profiles created in its own temporary data folder; real profiles in `%LOCALAPPDATA%\ServerPilotStudio` are never touched.

## Next work (in priority order)
1. Run the checklist above and fix anything it finds.
2. Live AI test with a user-provided API key (AI-01).
