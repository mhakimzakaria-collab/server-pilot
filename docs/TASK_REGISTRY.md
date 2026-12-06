# Task registry (canonical)

Status: `DONE` = implemented and verified by automated tests against real fixtures; `IMPL` = implemented, automated coverage partial; `MANUAL` = needs the interactive desktop check in HANDOVER.md; `OPEN` = not done.

| ID | Pri | Task | Depends | Impl | Tests | Next executable action |
|---|---|---|---|---|---|---|
| SSH-01 | P0 | russh handshake, pinned host keys, unknown → explicit trust, mismatch → refused | — | DONE | `fixture_tests::ssh_*`, `hostkeys::tests::*` | — |
| SSH-02 | P0 | Password + private-key auth (SHA-2 RSA), Credential Manager secrets | SSH-01 | DONE | `ssh_*`, `private_key_auth_ed25519_with_passphrase_and_rsa`, `credentials::*` | — |
| SSH-03 | P0 | Shared session manager, disconnect cleanup, lost-connection event | SSH-01 | DONE | `pty_io_resize_ctrl_c_and_close` (session survives terminal close) | — |
| PTY-01 | P0 | Multi-terminal PTY, resize, Ctrl+C, UTF-8 streaming | SSH-03 | DONE | `pty_io_resize_ctrl_c_and_close`, `utf8_split…`, desktop E2E | — |
| UI-01 | P0 | Profiles CRUD, connect flow, trust dialog, mismatch block, errors | SSH-* | DONE | `App.test.tsx`, desktop E2E | — |
| SFTP-01 | P0 | Backend: list/mkdir/rename/chmod/delete, streaming transfers, overwrite guard, cancel, SHA-256 | SSH-03 | DONE | `sftp_full_file_manager_cycle_with_checksums`, `sftp_cancelled_upload…` | — |
| SFTP-02 | P0 | Dual-pane UI, breadcrumbs, multi-select, recursive folder transfer, queue (2 parallel), progress, confirmations | SFTP-01 | DONE | desktop E2E (upload/folder/download/overwrite/delete), `sftp_folder_round_trip…` | — |
| DASH-01 | P1 | Live dashboard from /proc (CPU delta, mem, disks, net, load, processes) | SSH-03 | DONE | `dashboard_reports_real_metrics…` (Alpine), legacy test (CentOS 7) | — |
| SVC-01 | P1 | systemd + SysV discovery, status, start/stop/restart/reload/enable/disable, sudo -S/-n | SSH-03 | DONE | legacy (SysV, CentOS 7) and `modern_systemd_services_and_journal` (Rocky 9) | — |
| CRON-01 | P1 | Parse/validate, add/edit/toggle/delete, hash conflict check, remote backup | SSH-03 | DONE | legacy test, `cron_*` unit tests, `domain.test.ts` | — |
| LOG-01 | P1 | Log discovery, tail, paging, grep -F, journalctl, tail -F follow, time filter | SSH-03 | DONE | `logs_tail_search_page_and_follow`, `log_commands…`, `domain.test.ts` | — |
| DB-01 | P1 | MySQL/MariaDB via SSH tunnel, browse, schema, SQL editor, risk guard, read-only, CSV, history | SSH-03 | DONE | `database_direct…`, `database_through_ssh_tunnel`, `classification` | — |
| AI-01 | P2 | Anthropic integration, key in vault, explicit context, redaction, approval-gated execution | — | IMPL | `ai::tests::*` (request/response shape) | Live call needs a user-provided API key (not available) |
| SEC-01 | P0 | Audit log, redaction, CSP, typed confirmations, no secrets in renderer storage | — | DONE | `storage::*`, `redact::*`, `domain.test.ts` static invariants | — |
| PKG-01 | P0 | Release exe + NSIS/MSI installers | all | DONE (NSIS verified) / MSI built | NSIS silent install → launch → close → uninstall | MSI install needs UAC approval |
| E2E-01 | P0 | Desktop E2E of the release build via WebView2 DevTools | PKG-01 | DONE | `npm run test:e2e` 25/25 | Human click-through checklist (HANDOVER.md) |

## Phase 2

| ID | Pri | Task | Impl | Tests | Next executable action |
|---|---|---|---|---|---|
| P2-CRON | P0 | Multi-user crontabs via sudo, system cron, backups/restore, export, read-only defaults | DONE | unit PASS; fixture BLOCKED_BY_ENVIRONMENT | Re-run cron fixture tests when Docker works |
| P2-DASH | P1 | Metrics history, charts, snapshot/history CSV, PDF report | DONE | unit + PDF PASS; live BLOCKED_BY_ENVIRONMENT | Full E2E dashboard steps |
| P2-DB | P0 | Safe editing: write mode, transactions, keyed grid edits, server-enforced read-only | DONE | unit PASS; fixture BLOCKED_BY_ENVIRONMENT | Re-run database fixture tests + E2E rollback step |
| P2-AI | P1 | Multi-provider adapters, provider settings UI, conversations, payload preview, Attach to AI | DONE | mock adapters PASS; settings UI offline E2E PASS | Live call needs user API key |
| P2-AUDIT | P1 | Time/action/target/outcome/keyword filters, streaming CSV export | DONE | unit + offline E2E PASS | — |
| P2-LOGS | P1 | Numbered lines; CSV export (loaded, filtered, server search, last N) | DONE | unit PASS; fixture BLOCKED_BY_ENVIRONMENT (never run) | Run `log_server_export…` fixture test |
| P2-UI | P1 | Data tables, menus, skeletons, badges, responsive/overflow fixes | DONE | build + component tests PASS | Human visual review |
| P2-PKG | P0 | Release exe + NSIS/MSI | DONE | NSIS install/launch/uninstall PASS; MSI not executed | — |


## Phase 3

| ID | Pri | Task | Impl | Tests | Next executable action |
|---|---|---|---|---|---|
| P3-CRASH | P0 | Root-cause and fix Connect crash (0xC0000409) | DONE | rt unit tests PASS; connect-regression 8/8 on 0.3.0; old build reproduces crash | — |
| P3-DIAG | P0 | Redacted rotating logs, lifecycle/SSH logs, panic hook, previous-session outcome, Diagnostics UI, bundle export | DONE | diag unit tests PASS; kill/relaunch detection PASS; log asserted in E2E | — |
| P3-VER | P1 | Single version source, validation, About screen, upgrade behaviour | DONE | release:validate PASS; 0.1.0→0.3.0 upgrade PASS | Promote to stable after Docker suites |
| P3-THEME | P1 | Light/Dark/System, tokens, no-flash, terminal/chart palettes | DONE | theme tests PASS (incl. WCAG); E2E theme switch PASS | Human visual review of every page in light mode |
| P3-BRAND | P1 | Centralized branding, stable identity, deterministic build | DONE | identity refusal test PASS; alt-brand build + install + real-data check PASS | — |
| P3-REG | P0 | Docker fixture suites + full E2E | BLOCKED_BY_ENVIRONMENT | — | Run when Docker works (agent/NEXT_ACTIONS.md) |

## Phase 4 — Web Traffic & Health Monitoring

| ID | Pri | Task | Impl | Tests | Next executable action |
|---|---|---|---|---|---|
| P4-CONF | P0 | Per-profile monitor config, templates, overrides, persistence | DONE | config tests, E2E 1-2, 12 | — |
| P4-DISC | P0 | Read-only discovery (active config via DUMP_INCLUDES, vhosts, logs, mod_status, perms, rotation) + Test configuration | IMPL | parser tests on CentOS-style fixtures; Test configuration in E2E | Run Discover on a real non-production Apache host |
| P4-PARSE | P0 | Apache/Nginx access + error parsers, timestamps, IP attribution, redaction | DONE | parse/net tests | Confirm a real-world ssl_access_log format |
| P4-TAIL | P0 | Bounded incremental SSH collection, rotation/truncation/backlog, reconnect | DONE | real-shell tail tests, collector lifecycle, E2E 9c, 11 | — |
| P4-AGG | P0 | Aggregation, counting/dedup rules, IP investigation | DONE | aggregate tests, E2E 4-7 | — |
| P4-HIST | P1 | Local history, gaps, retention, quota | DONE | history tests, E2E | — |
| P4-HEALTH | P1 | mod_status, probe (Host/SNI), process, TCP, system | DONE | health tests, E2E 5 (TCP unavailable in Git Bash) | Verify on real CentOS 7 |
| P4-DIAG | P1 | Diagnosis with evidence/confidence/missing signals | DONE | diagnose tests, E2E 9b | — |
| P4-ALERT | P1 | 10 alert rules, consecutive samples, cooldown, ack, history | DONE | alerts tests, frontend test | — |
| P4-EXPORT | P1 | CSV (formula-safe, redacted) and PDF incident report | DONE | export tests, E2E 8-9 | — |
| P4-UI | P0 | Web Traffic page, wizard, IP Explorer, requests, diagnosis, alerts, history, sources | DONE | 12 frontend tests, E2E | Human visual review (Light/Dark) |
| P4-REL | P0 | 0.4.0-rc.1 exe + NSIS + MSI | DONE | release:validate, data compatibility on a copy, NSIS upgrade 0.3.0 → 0.4.0-rc.1 on the real install PASS | MSI install (UAC) |
| P4-REAL | P0 | Validation on a real Apache server | BLOCKED_BY_ENVIRONMENT | — | Needs a non-production host or Docker |
