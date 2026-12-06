//! Runtime-safe task spawning.
//!
//! Root cause of the Phase 2 Connect crash (0xC0000409): `tokio::spawn` was called from a *synchronous* Tauri
//! command. Tauri runs sync commands on the main thread inside WebView2's IPC callback, where no Tokio
//! runtime is entered; `tokio::spawn` panics there ("no reactor running"), and a panic cannot unwind through
//! the COM callback, so Rust aborts the process via `__fastfail(7)`.
//!
//! `spawn` uses the current Tokio runtime when one is entered (async commands, tests) and otherwise falls back
//! to Tauri's global runtime, so it never panics regardless of the calling thread.
use std::future::Future;

pub type JoinHandle<T> = tauri::async_runtime::JoinHandle<T>;

pub fn spawn<F>(task: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => tauri::async_runtime::JoinHandle::Tokio(handle.spawn(task)),
        Err(_) => tauri::async_runtime::spawn(task),
    }
}

#[cfg(test)]
mod tests {
    /// Regression test for the Connect crash: spawning from a thread without a Tokio runtime (exactly like a
    /// synchronous Tauri command on the WebView2 main thread) must not panic.
    #[test]
    fn spawn_from_thread_without_runtime_does_not_panic() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err(), "precondition: no runtime on this thread");
            let r = std::panic::catch_unwind(|| {
                let tx = tx.clone();
                super::spawn(async move {
                    tx.send(42).unwrap();
                });
            });
            assert!(r.is_ok(), "rt::spawn panicked outside a runtime");
        })
        .join()
        .unwrap();
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(), 42);
    }

    /// Documents the original failure mode: plain `tokio::spawn` panics outside a runtime.
    #[test]
    fn plain_tokio_spawn_outside_runtime_panics() {
        let r = std::thread::spawn(|| std::panic::catch_unwind(|| drop(tokio::spawn(async {})))).join().unwrap();
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn spawn_inside_runtime_uses_current_runtime() {
        let h = super::spawn(async { tokio::runtime::Handle::current().id() });
        let inner = h.await.unwrap();
        assert_eq!(inner, tokio::runtime::Handle::current().id());
    }
}
