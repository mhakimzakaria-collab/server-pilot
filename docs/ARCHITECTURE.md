# Architecture

ServerPilot Studio is a Tauri 2 desktop app. The **React renderer holds only opaque ids**. Secrets, SSH handles, SFTP sessions and database connections stay in the Rust process. All remote access is agentless: SSH exec/PTY/SFTP channels and SSH `direct-tcpip` tunnels.

```
React (src/)                         Rust backend (src-tauri/src/)
 state.tsx  ── connect/trust ──────▶ lib.rs (Tauri commands, AppState, audit)
 pages/*    ── invoke(...) ────────▶   ├─ ssh.rs        russh client, pinned handler, SessionManager (Arc<Handle>), bounded exec, sh_quote
 ui.tsx     ◀─ events ────────────    ├─ hostkeys.rs   known_hosts.json pins, pending trust (backend-captured identity), forget w/ fingerprint
                                       ├─ credentials.rs Windows Credential Manager (keyring) – write/exists/delete only from UI
                                       ├─ terminal.rs   PTY channels, UTF-8 safe streaming → `ssh-terminal-output`
                                       ├─ sftp.rs       russh-sftp: list/mkdir/rename/chmod/delete, streaming transfers, SHA-256 verify
                                       ├─ admin.rs      dashboard (/proc), services (systemd|SysV, sudo -S/-n), cron (hash-checked edits + backup), logs (tail/grep/-F)
                                       ├─ database.rs   mysql_async over loopback listener → SSH direct-tcpip; SQL risk classifier
                                       ├─ ai.rs         Anthropic Messages API (raw HTTPS, anthropic-version 2026-10-21), redaction
                                       ├─ storage.rs    profiles/db_profiles/settings JSON (no secrets), audit.jsonl, query history
                                       └─ redact.rs     secret redaction for audit/history/AI context
```

## Key decisions

- **Shared sessions.** One authenticated `russh::client::Handle` per connection is stored as `Arc`. Terminals, SFTP and exec each open their own channel, so closing a terminal never drops the connection, and Disconnect closes every terminal, SFTP and the transport.
- **Host keys.** The handshake callback (`check_server_key`) runs before authentication. Unknown → `host_key_unknown` error carrying a pending request id plus algorithm/fingerprint. The renderer can approve only by id, so it cannot supply key material. Mismatch → `host_key_mismatch`, never approvable. A pin can be removed only by restating its exact fingerprint, and the removal is audited.
- **No silent algorithm downgrade.** russh defaults are used. Negotiation failure is reported as `algorithm_negotiation`. RSA user keys use SHA-2 signatures (never SHA-1 fallback).
- **Command construction.** Remote commands are constant templates. Variable parts pass validation (service names, cron lines, absolute paths) and `sh_quote` (POSIX single quotes, rejects NUL/newline). SFTP operations use the SFTP protocol, never shell paths. SQL goes over the MySQL protocol.
- **Transfers.** Data streams in 256 KiB chunks to a hidden temp file (`.name.serverpilot-part-*`) and is atomically renamed into place. The old file is moved aside and restored on failure. Cancellation removes the partial file. Integrity is checked by comparing the streamed SHA-256 against remote `sha256sum` (fallback: SFTP read-back).
- **Cron.** Edits are targeted (add/update/delete/toggle by index plus the original line). The whole crontab hash must match what the user loaded, a remote backup is written to `~/.serverpilot/cron-backups/`, and the new crontab goes in via `crontab -` stdin. Disabled jobs use the marker `#serverpilot-disabled# `.
- **Databases.** Remote databases are reachable only through an SSH tunnel. Direct connections are allowed for loopback only. Statements are classified read/modify/destructive. Multi-statement input is refused. Modify/destructive statements need `confirmed=true`. Read-only profiles refuse them, plus `SET SESSION TRANSACTION READ ONLY` where supported.
- **Confirmations.** The backend requires `confirmed`/`approved` flags for destructive actions. The UI adds typed confirmation for production profiles and destructive operations.
- **AI.** Disabled by default. The key lives in Credential Manager. Only user-attached context is sent, redacted first. Suggestions are text: "Insert into terminal" types without Enter, and "Run" requires approval with risk assessment. Every request and run is audited.

## Events

| Event | Payload |
|---|---|
| `ssh-session-closed` | `{sessionId}` – transport dropped |
| `ssh-terminal-output` / `ssh-terminal-closed` | `{terminalId, data}` / `{terminalId, exitStatus}` |
| `sftp-transfer-progress` | `TransferProgress` (state: running/verifying/completed/failed/cancelled) |
| `log-follow-output` / `log-follow-closed` | `{followId, data}` |

## Local data (`%LOCALAPPDATA%\ServerPilotStudio`, override `SERVERPILOT_DATA_DIR`)

`profiles.json`, `db_profiles.json`, `settings.json`, `known_hosts.json`, `audit.jsonl`, `query_history.json`. None contain secrets.

## Runtime safety
All Tauri commands are `async`. Background tasks use `rt::spawn` (current Tokio runtime, else Tauri's global runtime). Never call `tokio::spawn` from code reachable by a synchronous context — see CRASH-ANALYSIS.md.

## Diagnostics (`src-tauri/src/diag.rs`)
- Log: `%LOCALAPPDATA%\ServerPilotStudio\logs\serverpilot.log`, rotated at 2 MiB, 5 generations, rotated files deleted after 14 days. Every line passes `redact()`; callers log identifiers, targets, error codes and timings — never credentials, keys or SSH payloads.
- Categories: `app` (start with version/commit/channel, clean shutdown, previous-session outcome), `ssh` (connect attempt/success/failure with code and duration, transport closed, disconnect), `terminal`, `metrics`, `panic`.
- Outcomes: normal connection errors are WARN lines and UI errors; Rust panics are recorded by the panic hook (`last-panic.txt` + PANIC line with backtrace); fatal native termination is inferred on the next start from a leftover `session.lock` without a panic marker.
- Settings → Diagnostics shows the previous-session outcome, log files, Open log folder, and Export diagnostic bundle (build info, outcome, counts and the redacted log tail — no profiles, credentials, audit details or server data).

## Themes (`src/theme.ts`, `src/styles.css`, `public/theme-init.js`)
- Semantic tokens on `:root` (dark) and `:root[data-theme="light"]`; component CSS uses tokens only (enforced by a test). Contrast of both palettes is checked against WCAG thresholds in `src/theme.test.ts`.
- Preference `light | dark | system` is stored in `settings.json` (`theme`). `theme-init.js` (external, CSP-safe) applies a cached copy before first paint; the backend value is authoritative at startup. System mode follows `prefers-color-scheme` changes live.
- Terminals switch xterm palettes via `terminal.options.theme` (no remount, sessions untouched); charts use `--chart-*` tokens; PDF reports always use a print (white) palette. There is no Monaco editor in the app (SQL editing uses a textarea), so no editor theme is needed.

## Branding
`brand/brand.json` + `scripts/brand.mjs` + `scripts/validate-release.mjs` — see BRANDING.md and RELEASE.md.

## Web Traffic & Health Monitoring (Phase 4)
See docs/WEB_MONITOR_ARCHITECTURE.md. Backend module `src-tauri/src/webmon/`, 20 `webmon_*` commands, `Collectors` in `AppState` (one task per monitor via `rt::spawn`). `SessionManager` is now shared (`Arc`) so collectors find the session for their profile after a reconnect.
