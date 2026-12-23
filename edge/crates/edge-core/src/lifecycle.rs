//! Three-line orphan-process defense and graceful shutdown coordinator.
//!
//! 1. **Stdin EOF Watchdog**: Dedicated OS blocking thread reading `stdin` until EOF.
//!    When the parent desktop process crashes or closes the pipe, triggers graceful shutdown
//!    with a bounded 500ms flush window.
//! 2. **Parent Process Exit Watchdog**:
//!    - macOS: dedicated OS thread using `kqueue` `EVFILT_PROC` (`NOTE_EXIT`) on `getppid()`,
//!      with `getppid() == 1` / parent PID change fallback.
//!    - Linux/other Unix: dedicated OS thread polling `getppid()`.
//!      **CRITICAL**: We NEVER call `prctl(PR_SET_PDEATHSIG)` on a Tokio worker thread,
//!      because Tokio runtime threads can be parked/reaped independently and trigger
//!      spurious death signals to the entire process.
//!    - Windows: cooperates with parent Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)
//!      and handles console Ctrl-C / Ctrl-Break events.
//! 3. **OS Signals & IPC `/v1/shutdown`**: Tokio signal listeners (`SIGINT`, `SIGTERM`)
//!    and explicit IPC shutdown endpoint share the same `ShutdownController`.

use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// Default graceful flush window after shutdown is triggered (500ms).
pub const DEFAULT_FLUSH_GRACE_MS: u64 = 500;

/// Reason why the edge sidecar or daemon initiated graceful shutdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownReason {
    StdinEof,
    ParentExited,
    Signal,
    IpcRequest,
    AuthRevoked,
    Manual,
}

/// Coordinates graceful shutdown across all async tasks and blocking watchdogs.
#[derive(Clone)]
pub struct ShutdownController {
    token: CancellationToken,
    reason_tx: watch::Sender<Option<ShutdownReason>>,
    reason_rx: watch::Receiver<Option<ShutdownReason>>,
    flush_grace: Duration,
}

impl Default for ShutdownController {
    fn default() -> Self {
        Self::new(Duration::from_millis(DEFAULT_FLUSH_GRACE_MS))
    }
}

impl ShutdownController {
    pub fn new(flush_grace: Duration) -> Self {
        let token = CancellationToken::new();
        let (reason_tx, reason_rx) = watch::channel(None);
        Self {
            token,
            reason_tx,
            reason_rx,
            flush_grace,
        }
    }

    /// Returns a clonable `CancellationToken` that resolves when shutdown begins.
    pub fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    /// Returns the configured graceful flush window.
    pub fn flush_grace(&self) -> Duration {
        self.flush_grace
    }

    /// Returns whether shutdown has already been triggered.
    pub fn is_triggered(&self) -> bool {
        self.token.is_cancelled()
    }

    /// Returns the first recorded shutdown reason, if any.
    pub fn reason(&self) -> Option<ShutdownReason> {
        self.reason_rx.borrow().clone()
    }

    /// Triggers graceful shutdown idempotently; only the first reason is recorded.
    pub fn trigger(&self, reason: ShutdownReason) {
        let mut set = false;
        self.reason_tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(reason.clone());
                set = true;
                true
            } else {
                false
            }
        });
        if set {
            info!(?reason, "graceful shutdown triggered");
        }
        self.token.cancel();
    }

    /// Waits until shutdown is triggered and returns the reason.
    pub async fn wait(&self) -> ShutdownReason {
        self.token.cancelled().await;
        self.reason().unwrap_or(ShutdownReason::Manual)
    }

    /// Runs `flush_future` bounded by `self.flush_grace` so teardown never hangs indefinitely.
    pub async fn run_bounded_flush<F, Fut>(&self, flush_fn: F)
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        if tokio::time::timeout(self.flush_grace, flush_fn())
            .await
            .is_err()
        {
            warn!(
                grace_ms = self.flush_grace.as_millis() as u64,
                "shutdown flush exceeded grace period; proceeding to exit"
            );
        }
    }

    /// Defense line 1: Spawns a dedicated OS blocking thread watching an arbitrary `Read`
    /// stream (typically the remaining `stdin` after IPC handshake) for EOF.
    pub fn spawn_stdin_eof_watcher<R>(&self, mut reader: R)
    where
        R: Read + Send + 'static,
    {
        let controller = self.clone();
        let res = std::thread::Builder::new()
            .name("fdbase-stdin-eof".to_string())
            .spawn(move || {
                let mut buf = [0u8; 256];
                loop {
                    if controller.is_triggered() {
                        break;
                    }
                    match reader.read(&mut buf) {
                        Ok(0) => {
                            controller.trigger(ShutdownReason::StdinEof);
                            break;
                        }
                        Ok(_) => continue,
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            controller.trigger(ShutdownReason::StdinEof);
                            break;
                        }
                    }
                }
            });
        if let Err(err) = res {
            warn!(%err, "failed to spawn stdin EOF watchdog thread");
        }
    }

    /// Defense line 2: Spawns a dedicated OS thread watching parent process exit.
    ///
    /// - macOS: uses `kqueue` `EVFILT_PROC` (`NOTE_EXIT`) with `getppid()` fallback.
    /// - Other Unix (Linux): polls `getppid()` on a dedicated OS thread (never calls
    ///   `PR_SET_PDEATHSIG` on Tokio worker threads).
    /// - Windows: no-op here because Windows parent launchers assign the sidecar into a
    ///   Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, backed by stdin EOF.
    pub fn spawn_parent_exit_watcher(&self) {
        #[cfg(target_os = "macos")]
        {
            let controller = self.clone();
            let initial_ppid = unsafe { libc::getppid() };
            if initial_ppid <= 1 {
                return;
            }
            let _ = std::thread::Builder::new()
                .name("fdbase-macos-ppid-kqueue".to_string())
                .spawn(move || {
                    watch_parent_macos_kqueue(initial_ppid, controller);
                });
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let controller = self.clone();
            let initial_ppid = unsafe { libc::getppid() };
            if initial_ppid <= 1 {
                return;
            }
            let _ = std::thread::Builder::new()
                .name("fdbase-unix-ppid-watch".to_string())
                .spawn(move || {
                    while !controller.is_triggered() {
                        std::thread::sleep(Duration::from_millis(500));
                        let current_ppid = unsafe { libc::getppid() };
                        if current_ppid != initial_ppid || current_ppid <= 1 {
                            controller.trigger(ShutdownReason::ParentExited);
                            break;
                        }
                    }
                });
        }

        #[cfg(windows)]
        {
            // On Windows, the parent launcher binds the sidecar to a Job Object configured with
            // `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, complemented by Defense Line 1 (stdin EOF).
        }
    }

    /// Defense line 3: Attaches Tokio OS signal handlers (`SIGINT`, `SIGTERM` on Unix).
    pub fn spawn_signal_handlers(&self) {
        let controller = self.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                tokio::select! {
                    _ = controller.token.cancelled() => {}
                    _ = tokio::signal::ctrl_c() => {
                        controller.trigger(ShutdownReason::Signal);
                    }
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        controller.trigger(ShutdownReason::Signal);
                    }
                }
            }

            #[cfg(not(unix))]
            {
                tokio::select! {
                    _ = controller.token.cancelled() => {}
                    _ = tokio::signal::ctrl_c() => {
                        controller.trigger(ShutdownReason::Signal);
                    }
                }
            }
        });
    }
}

#[cfg(target_os = "macos")]
fn watch_parent_macos_kqueue(initial_ppid: libc::pid_t, controller: ShutdownController) {
    // SAFETY: Standard POSIX/BSD kqueue syscalls on a dedicated non-Tokio OS thread.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        fallback_poll_ppid(initial_ppid, controller);
        return;
    }

    let change = libc::kevent {
        ident: initial_ppid as libc::uintptr_t,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };

    let reg = unsafe {
        libc::kevent(
            kq,
            &change,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if reg < 0 {
        unsafe { libc::close(kq) };
        // Parent may have already exited (ESRCH) or refused registration -> verify via getppid.
        let current = unsafe { libc::getppid() };
        if current != initial_ppid || current <= 1 {
            controller.trigger(ShutdownReason::ParentExited);
        } else {
            fallback_poll_ppid(initial_ppid, controller);
        }
        return;
    }

    let mut event: libc::kevent = unsafe { std::mem::zeroed() };
    let timeout = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };

    loop {
        if controller.is_triggered() {
            break;
        }
        let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut event, 1, &timeout) };
        if n > 0 {
            controller.trigger(ShutdownReason::ParentExited);
            break;
        }
        let current = unsafe { libc::getppid() };
        if current != initial_ppid || current <= 1 {
            controller.trigger(ShutdownReason::ParentExited);
            break;
        }
    }

    unsafe { libc::close(kq) };
}

#[cfg(target_os = "macos")]
fn fallback_poll_ppid(initial_ppid: libc::pid_t, controller: ShutdownController) {
    while !controller.is_triggered() {
        std::thread::sleep(Duration::from_millis(500));
        let current = unsafe { libc::getppid() };
        if current != initial_ppid || current <= 1 {
            controller.trigger(ShutdownReason::ParentExited);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn stdin_eof_triggers_graceful_shutdown() {
        let controller = ShutdownController::new(Duration::from_millis(200));
        controller.spawn_stdin_eof_watcher(Cursor::new(Vec::<u8>::new()));
        let reason = tokio::time::timeout(Duration::from_secs(2), controller.wait())
            .await
            .expect("shutdown should trigger promptly on EOF");
        assert_eq!(reason, ShutdownReason::StdinEof);
        assert!(controller.is_triggered());
    }

    #[tokio::test]
    async fn bounded_flush_enforces_grace_period() {
        let controller = ShutdownController::new(Duration::from_millis(50));
        let start = std::time::Instant::now();
        controller
            .run_bounded_flush(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
            })
            .await;
        assert!(start.elapsed() < Duration::from_millis(300));
    }
}
