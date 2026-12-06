# Security review (2026-11-15)

## Defects found and fixed this session
1. **Hardcoded fixture password in the renderer** (`App.tsx` called `store_credential` with a literal password on every Connect). Removed. Secrets are now entered only in the profile editor, stored in Credential Manager, and never read back. A static test (`domain.test.ts`) fails if fixture credentials or browser storage appear in `src/`.
2. **Session registry corruption.** `open_ssh_terminal` removed the SSH handle from the registry, so Disconnect failed and a second terminal (or React StrictMode remount) failed. Replaced with `Arc<Handle>` and per-channel use.
3. **Idle disconnects.** `inactivity_timeout: 15s` dropped idle terminals. Replaced with 20s keepalives (3 misses).
4. **Mismatch indistinguishable from unknown host.** Both returned the same string, so the UI looked up pending trust after any error. Errors are now structured. Mismatch never creates an approvable request (tested).
5. **Trust request ids were predictable** (`host-port-fingerprint`). Now random.
6. **CSP was `null`.** A restrictive CSP is now set in `tauri.conf.json`.
7. **Tests deleted the user's real `known_hosts.json`.** Fixture tests now use isolated temp stores.
8. **Unbounded disconnect** could hang shutdown on a dead peer. Now bounded by timeouts.

## Controls in place
- Host-key pinning in the handshake before authentication. Approval only by backend-held request id. Pin removal requires the current fingerprint and is audited.
- No legacy algorithm enablement. Negotiation failures are reported, not downgraded. RSA user-key signatures use SHA-2 only.
- Remote commands are constant templates plus validated, `sh_quote`d arguments. SFTP and SQL use their own protocols, not the shell.
- Destructive operations require backend `confirmed`/`approved` flags. The UI adds typed confirmation for production profiles and destructive actions.
- Audit log (`audit.jsonl`) for connections, trust decisions, file changes, service actions, cron edits, modifying SQL, AI requests and approved commands. Entries are redacted.
- AI: off by default, explicit context only, redacted, no automatic execution.
- Database: tunnel-only for remote hosts, read-only profiles enforced in the backend, single-statement policy, CSV formula-injection neutralisation, history never stores credential statements.

## Residual risks
- sudo with the stored SSH password (opt-in checkbox) passes the password over the encrypted channel's stdin to `sudo -S`. Compromised server software could capture it.
- AI suggestions run through `run_approved_command` execute arbitrary shell text after explicit approval. The risk classifier is a heuristic.
- `known_hosts.json` integrity relies on the user's profile ACLs (`%LOCALAPPDATA%`).
