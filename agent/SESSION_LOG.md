# Session log

2026-11-14: Initialized Git. Detected Node 22 and Git, but no Rust/Cargo. Created React shell, policy tests, and handover protocol.

2026-11-14: Installed npm dependencies. `npm test` passed (3 tests); `npm run build` passed. Committed initial implementation as `ee4954d`.

2026-11-14: Verified Rust 1.100.0/Cargo 1.100.0 at the user cargo path after refreshing PATH within the session. Verified SDK registry and WebView2 executable. MSVC Build Tools not discoverable. Initialized Tauri 2 and started native dependency check.

2026-11-14: `cargo check --manifest-path src-tauri\Cargo.toml` passed after 3m47s. This did not link or package a Windows executable.

2026-11-14: Recovered the proper MSVC x64 environment using `vcvars64.bat`; confirmed compiler, linker, SDK, WebView2 and MSVC Rust host. Started linked `cargo build`; it is still active at checkpoint time.

2026-11-14: Found the completed debug executable and launched its native window. Debug Tauri required Vite at localhost; started Vite after observing the expected absent-server error.

2026-11-14: Diagnosed the 404 as a malformed manual Vite command setting root to `127.0.0.1`. Canonical `npm run dev` returned HTTP 200 with correct application HTML. Frontend build and unit tests passed.

2026-11-14: Added native host-key pinning commands and tests. Unknown/mismatched keys cannot authenticate through this policy; explicit first-trust is required. Native test execution started.

2026-11-15 (Claude Code takeover): Audited the repo and found the UI mostly placeholder, a hardcoded fixture password in App.tsx, and a session registry bug (opening a terminal removed the SSH handle). Rebuilt the backend into modules: ssh, hostkeys, credentials, terminal, sftp, tree, admin, database, ai, storage, redact. Rewrote the React UI with all modules. Added CentOS 7 legacy and MariaDB fixtures. Fixed bugs found by tests: cron double-space parsing, /sbin PATH on CentOS 7, flex min-width blocking terminal resize, transfer progress race, fixture DNS (UseDNS no). Results: Rust 43/43, Vitest 15/15, desktop E2E 25/25 on the release build; NSIS install/launch/uninstall verified; MSI built.
