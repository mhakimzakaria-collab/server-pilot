# Decisions

- **Agentless remote management.** Everything uses SSH exec/PTY/SFTP channels and `direct-tcpip` tunnels; nothing is installed on servers.
- **russh 0.65 + russh-sftp 3** for transport. Shared `Arc<Handle>` per connection, one channel per terminal, SFTP or exec.
- **Strict host-key pinning without legacy algorithm fallback.** Negotiation failure is reported to the user, never silently downgraded.
- **Database access is tunnel-only for remote hosts** (mysql_async through a loopback listener bridged to SSH). There is no TLS stack for direct remote DB connections by design.
- **Anthropic Messages API over raw HTTPS** (no official Rust SDK), `anthropic-version: 2026-10-21`, default model `claude-opus-5-5`, server-side refusal fallback enabled.
- **Desktop E2E through the WebView2 DevTools protocol.** OS-level UI automation was unavailable, so the release build is driven by DOM events over CDP.
- **cargo `-j 4`**: works around intermittent rustc metadata failures at higher parallelism on this machine.
