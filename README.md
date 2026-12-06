# ServerPilot Studio

A Windows desktop client for administering Linux servers over SSH, with nothing to install on the servers. It brings an SSH terminal, SFTP file manager, live dashboard, service and cron management, log viewer, MySQL/MariaDB client and a read-only web traffic & health monitor together in one app.

Built with **Tauri 2**, **Rust** ([russh](https://github.com/Eugeny/russh)) and **React + TypeScript**. Legacy targets such as CentOS 7 are supported.

> **Status:** pre-release, version `0.4.0-rc.1` (release channel `rc`). See [Limitations](#limitations).

## Features

**Connections and security**
- Server profiles with password or private-key authentication. Secrets are kept in **Windows Credential Manager** and are never written to disk in plain text or returned to the UI.
- SSH host-key pinning: the key is checked during the handshake, **before** authentication. Unknown keys need explicit approval, and a changed key is refused rather than offered for approval.
- No silent algorithm downgrade: negotiation failures are reported, and RSA user keys sign with SHA-2 only.
- An audit log of connections, trust decisions, file changes, service actions, cron edits, modifying SQL and approved commands, with secrets redacted.
- Typed confirmation for destructive actions and for profiles marked as production.

**Administration**
- **Terminal**: multiple PTY sessions sharing one SSH connection (xterm.js).
- **Files (SFTP)**: browse, create folders, rename, change permissions, delete, and transfer files and folders. Transfers stream to a temporary file, are renamed into place atomically, and are verified with SHA-256.
- **Dashboard**: CPU, memory, disk, load and uptime from `/proc`, plus a printable health report (PDF).
- **Services**: systemd and SysV (`service`/`chkconfig`), with optional sudo.
- **Cron**: targeted add, edit, delete and enable/disable. The crontab hash must match what you loaded, and a remote backup is written before every change.
- **Logs**: tail, search and follow, plus export.
- **Databases**: MySQL/MariaDB over an SSH tunnel. Statements are classified as read, modify or destructive; read-only profiles are enforced in the backend; multi-statement input is refused; CSV export neutralises formulas.
- **AI assistant (optional, off by default)**: providers are OpenAI, Anthropic, Google Gemini, OpenAI-compatible endpoints or local Ollama. It sees only the context you attach, redacted first. Suggestions are text: insertion never presses Enter, and running a command requires explicit approval.

**Web Traffic & Health Monitoring (Phase 4, read-only)**
- A setup wizard with Apache (RHEL/CentOS, Debian/Ubuntu) and Nginx templates, read-only discovery of the active configuration (virtual hosts, log files and formats, `mod_status`), and a *Test configuration* check.
- Bounded incremental log collection over SSH (`stat` + `tail -c +N | head -c M`). It handles log rotation (rename and copytruncate), truncation, backlogs and reconnects, and never reads a whole file.
- Apache `LogFormat` and Nginx `log_format` parsing. The client IP comes from the TCP peer; forwarded headers are used only from configured trusted proxies.
- Live overview (requests per second, status classes, error rate, latency where the format logs it), IP Explorer with evidence labels, request filters, and incident diagnosis with stated confidence and missing signals.
- Health: `mod_status` workers, HTTP probes, TCP connection states, service state and system load.
- Alerts with consecutive-sample thresholds, cooldowns and acknowledgement.
- Local history of per-minute aggregates, with gaps shown as gaps (not zero traffic), retention and a disk quota.
- CSV and PDF incident report exports, with sensitive query values and tokens redacted.
- Monitoring never changes the server: no firewall rules, IP blocking or automated remediation.

**App**
- Light, Dark and System themes, with contrast checked automatically against WCAG thresholds.
- Diagnostic logging that is rotated and redacted, plus an exportable diagnostic bundle containing no profiles, credentials or server data.
- NSIS and MSI installers.

## Technology stack

| Layer | Technology |
|---|---|
| Desktop shell | Tauri 2 (WebView2) |
| Backend | Rust 2024 edition (MSRV 1.90): russh, russh-sftp, mysql_async, keyring, tokio |
| Frontend | React 19, TypeScript, Vite, xterm.js, jsPDF |
| Tests | Rust unit/integration tests, Vitest, end-to-end tests over the WebView2 DevTools protocol |

## Requirements (Windows)

- Windows 10/11 x64 with the Microsoft Edge WebView2 runtime (preinstalled on Windows 11)
- Node.js 22+ and npm
- Rust (stable, 1.90 or newer) via [rustup](https://rustup.rs/), MSVC target
- Visual Studio 2022 Build Tools with the "Desktop development with C++" workload
- Optional: Git for Windows (some local tests and benchmarks use its bash and coreutils)
- Optional: Docker Desktop (only for the containerised SSH integration fixtures)

## Setup and build

```bat
npm install
npm test                 :: frontend unit tests (Vitest)
npm run lint             :: TypeScript type check
npm run build            :: frontend production build
npx tauri dev            :: run the desktop app in development mode (from an MSVC x64 prompt)
```

The `scripts\*.cmd` wrappers set up the MSVC x64 build environment (VS 2022 Build Tools) and add `%USERPROFILE%\.cargo\bin` to `PATH`:

```bat
scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml --lib -- --skip fixture_tests
scripts\tauri-build.cmd  :: release executable + NSIS/MSI installers
```

`scripts\tauri-build.cmd` applies and validates the branding and version metadata (`brand/brand.json`, `release.json`) before building. Release steps are in [docs/RELEASE.md](docs/RELEASE.md).

## Architecture

```
React renderer (src/)  ── invoke / events ──▶  Rust backend (src-tauri/src/)
  holds only opaque ids                          ssh.rs        russh client, host-key pinning, shared sessions
                                                 terminal.rs   PTY channels
                                                 sftp.rs       SFTP + verified transfers
                                                 admin.rs      dashboard, services, logs
                                                 cron.rs       hash-checked cron edits
                                                 database.rs   MySQL over SSH direct-tcpip
                                                 webmon/       web traffic & health monitor
                                                 credentials.rs Windows Credential Manager
                                                 storage.rs    local JSON data (no secrets), audit log
```

- **Agentless SSH.** Each server has one authenticated connection. Terminals, SFTP, commands and database tunnels each open their own channel on it.
- **Constant command templates.** Remote commands are fixed templates. Variable parts are validated and POSIX-quoted. SFTP and SQL use their own protocols rather than the shell.
- **Secrets stay in Rust.** The UI never receives passwords, keys or SSH handles.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/WEB_MONITOR_ARCHITECTURE.md](docs/WEB_MONITOR_ARCHITECTURE.md), [docs/WEB_MONITOR_CONFIGURATION.md](docs/WEB_MONITOR_CONFIGURATION.md).

## Security model

- Credentials live only in Windows Credential Manager. Local files (`%LOCALAPPDATA%\ServerPilotStudio`: profiles, settings, pinned host keys, audit log, monitor history) contain no secrets.
- Host-key validation is always on and cannot be bypassed from the UI.
- Destructive operations need confirmation flags enforced by the backend, not just the UI.
- Logs, the audit trail, exports, AI context and diagnostics pass through secret redaction.
- A restrictive Content Security Policy is set for the WebView.
- The Web Monitor is read-only and stores only redacted aggregates and a bounded set of recent records.

Reviews and residual risks: [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md), [docs/WEB_MONITOR_SECURITY.md](docs/WEB_MONITOR_SECURITY.md). Please report security issues privately to the repository owner rather than in public issues.

## Testing

| Suite | Command | Notes |
|---|---|---|
| Frontend unit tests | `npm test` | Vitest + Testing Library |
| Type check | `npm run lint` | `tsc -b --noEmit` |
| Rust tests (no Docker) | `scripts\cargo.cmd test -j 4 --manifest-path src-tauri\Cargo.toml --lib -- --skip fixture_tests` | Includes real-shell tests that need Git Bash |
| Rust integration tests | same command without `--skip` | Need the Docker fixtures below |
| Desktop end-to-end | `node tests\e2e\desktop-e2e.mjs`, `node tests\e2e\webmon-e2e.mjs`, `node tests\e2e\connect-regression.mjs` | Drive a release build over the WebView2 DevTools protocol, using a loopback dev SSH server (`src-tauri/examples/devsshd.rs`) |

**Integration fixtures (optional, loopback only, test credentials only):**

```bat
docker compose -f tests\ssh-fixture\compose.yaml up -d --build
```

These start Alpine OpenSSH/SFTP, CentOS 7 (SysV), Rocky Linux 9 (systemd) and MariaDB containers bound to `127.0.0.1`. Host keys are generated locally on first start and are never committed. See [tests/ssh-fixture/README.md](tests/ssh-fixture/README.md).

Latest recorded results: [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) and [docs/WEB_MONITOR_TEST_RESULTS.md](docs/WEB_MONITOR_TEST_RESULTS.md).

## Limitations

- **Windows only.** Packaging and credential storage target Windows.
- **Pre-release.** The Docker integration suites and the full desktop E2E have not yet been re-run for 0.4.0-rc.1. The release stays on the `rc` channel until they pass.
- **Web Monitor not yet validated on a real Apache host.** It has been verified with unit tests, configuration fixtures, a local POSIX shell and a loopback SSH server only. Nginx `stub_status` worker metrics are not parsed.
- copytruncate rotation can miss lines written just before truncation; affected minutes are flagged as partial.
- The AI assistant's request handling is unit-tested, but it has not been exercised against a live provider.
- The MSI installer is built but its installation has not been tested.

Full list: [docs/KNOWN_ISSUES.md](docs/KNOWN_ISSUES.md).

## Roadmap

- Validate the Web Monitor on a real, non-production Apache server (CentOS 7 / Apache 2.4) and add a containerised httpd fixture
- Re-run the Docker integration and full desktop E2E suites, then promote 0.4.0 to the stable channel
- Nginx `stub_status` worker metrics
- Long-running soak tests on real servers
- Human visual review of all pages in the Light and Dark themes

## License

No license has been granted yet. Until a license file is added, all rights are reserved by the author. You may view the source on GitHub, but copying, modifying or redistributing it is not permitted without permission.
