# Crash analysis — Connect terminates the app (0xC0000409 / BEX64)

**Status: root cause identified, fixed in 7ff0c74, verified by reproduction (crashing build fails, fixed build passes).**

## Evidence
| Source | Finding |
|---|---|
| Event Viewer (Application, ID 1000/1001) | 3 crashes on 2026-11-15 at 12:24:57, 12:26:34 (`src-tauri\target\release`), 12:36:19 (installed copy). Same signature: `serverpilot-studio.exe` 0.1.0.0, PE timestamp `6af92839`, exception `0xc0000409`, fault offset `0xedb4bb`, bucket 1759345503390358884. |
| WER report (`ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_serverpilot-stud_*`) | `Exception Data = 0x7` → `__fastfail(FAST_FAIL_FATAL_APP_EXIT)`. No minidump was collected (LocalDumps not configured). |
| Symbolization | `src-tauri\target\release\serverpilot-studio.exe` had the identical PE timestamp `6af92839`; with its PDB and the OS `dbghelp.dll`, offset `0xedb4bb` → `std::panicking::panic_with_hook+0x217` (`library/std/src/panicking.rs:833`) — Rust's *abort-on-panic-that-cannot-unwind* path. |
| Reproduction | A loopback dev SSH server (`src-tauri/examples/devsshd.rs`) let the real UI connect without Docker or production. `tests/e2e/connect-regression.mjs` against a preserved copy of build `6af92839` → process exit `0xc0000409` right after Connect → Trust. Capturing stderr with `RUST_BACKTRACE=1` produced the panic below. |

```
thread 'main' panicked at src\metrics.rs:210:9:
there is no reactor running, must be called from the context of a Tokio 1.x runtime
  2: tokio::task::spawn::spawn<Monitors::start::{closure}>
  3: app_lib::metrics::Monitors::start
  6: tauri::webview::Webview::on_message
 11: webview2_com ... ICoreWebView2 ... Invoke     (COM callback, cannot unwind)
```

## Root cause
Phase 2 added `metrics_start` as a **synchronous** Tauri command. Tauri executes synchronous commands on the main thread inside WebView2's IPC callback, where no Tokio runtime is entered. `Monitors::start` called `tokio::spawn`, which panics outside a runtime. The panic occurred inside a COM callback that cannot unwind, so Rust aborted the process with `__fastfail(7)`, reported by Windows as `STATUS_STACK_BUFFER_OVERRUN (0xC0000409)` — not an actual buffer overrun. Connect triggered it because the Dashboard (landing page) starts the background metrics sampler as soon as a session exists. Phase 1 never spawned from a synchronous command, which is why it did not crash.

Not involved: SSH initialisation, host-key verification, credential retrieval, FFI in russh/keyring.

## Fix (7ff0c74)
1. `rt::spawn` uses the current Tokio runtime when entered, otherwise Tauri's global runtime — it cannot panic from any thread. Every `tokio::spawn` in application code now uses it.
2. **All** Tauri commands are `async`, so they run on the async runtime; an unexpected panic is contained in its task instead of aborting on the WebView2 thread.
3. Recoverable SSH errors are returned to the UI (and logged) — they never terminate the process.

## Regression tests
- `rt::tests::plain_tokio_spawn_outside_runtime_panics` (documents the failure mode), `rt::tests::spawn_from_thread_without_runtime_does_not_panic`, `rt::tests::spawn_inside_runtime_uses_current_runtime`.
- `tests/e2e/connect-regression.mjs` (real UI, release exe, devsshd): build `6af92839` → exit `0xc0000409`; fixed 0.3.0 build → 8/8 PASS (connect, dashboard + sampler + charts, terminal, theme switch, reconnect, diagnostic log).

## Diagnostics added (so the next crash is diagnosable)
Redacted rotating log, panic hook (message + location + backtrace + `last-panic.txt`), and a `session.lock` clean-shutdown marker that lets the next start classify the previous session as clean / Rust panic / unexpected termination (native crash, kill). A panic hook **cannot** rescue a process from a non-unwinding panic or a native fault; it only records the cause. See ARCHITECTURE.md → Diagnostics.

## Limits of verification
The fix was verified against a local dev SSH server that emulates the dashboard output. It was not re-tested against a production server (by policy) or the Docker fixtures (Docker unavailable).
