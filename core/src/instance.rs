//! Single-instance lock (`instance.lock`) and local wake IPC (Unix socket / Windows named pipe).

use std::{
    fs::File,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};

use anyhow::{Context, Result};

/// Held by the running instance; dropping it lets another start.
pub struct Guard {
    _lock: File,
    #[cfg(unix)]
    socket: PathBuf,
    #[cfg(windows)]
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    #[cfg(windows)]
    listener: Option<windows_pipe::ListenerHandle>,
}

#[cfg(unix)]
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

#[cfg(windows)]
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.listener.take() {
            handle.stop();
        }
    }
}

pub enum Claim {
    First(Guard),
    AlreadyRunning,
}

fn paths(settings_path: &Path) -> (PathBuf, PathBuf) {
    let dir = settings_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    (dir.join("instance.lock"), dir.join("instance.sock"))
}

#[cfg(windows)]
fn pipe_name_for(lock_path: &Path) -> String {
    use sha2::{Digest, Sha256};
    // `lock_path` is created before calling this helper, so canonicalize()
    // consistently succeeds on both the first launch and later launches.
    let canonical = lock_path.canonicalize().unwrap_or_else(|_| lock_path.to_path_buf());
    let mut hasher = Sha256::new();
    if let Ok(domain) = std::env::var("USERDOMAIN") {
        hasher.update(domain.to_ascii_lowercase().as_bytes());
        hasher.update(b"\\");
    }
    if let Ok(user) = std::env::var("USERNAME") {
        hasher.update(user.to_ascii_lowercase().as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(canonical.to_string_lossy().to_ascii_lowercase().as_bytes());
    let hex = hex::encode(hasher.finalize());
    format!("\\\\.\\pipe\\add-on-me-{}", &hex[..24])
}

/// Claims the per-settings lock, or signals the running instance to show itself if `show` is true.
pub fn claim(settings_path: &Path, show: bool, on_show: impl Fn() + Send + 'static) -> Result<Claim> {
    claim_on_runtime(settings_path, show, None, on_show)
}

/// Like [`claim`], reusing an existing Tokio runtime on Windows instead of spawning a second one.
pub fn claim_on_runtime(
    settings_path: &Path,
    show: bool,
    runtime: Option<&tokio::runtime::Handle>,
    on_show: impl Fn() + Send + 'static,
) -> Result<Claim> {
    let _ = runtime;
    let (lock_path, socket_path) = paths(settings_path);
    if let Some(dir) = lock_path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let lock = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            if show {
                #[cfg(unix)]
                ask_to_show(&socket_path);
                #[cfg(windows)]
                {
                    let _ = windows_pipe::send(&pipe_name_for(&lock_path), b"show\n");
                }
            }
            return Ok(Claim::AlreadyRunning);
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(e).with_context(|| format!("locking {}", lock_path.display()));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        // We hold the lock, so a leftover socket file is stale.
        let _ = std::fs::remove_file(&socket_path);
        match UnixListener::bind(&socket_path) {
            Ok(listener) => {
                // Restrict the wake socket to the current user only.
                let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
                std::thread::Builder::new()
                    .name("single-instance".into())
                    .stack_size(128 * 1024)
                    .spawn(move || {
                        for stream in listener.incoming().flatten() {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut line = String::new();
                            if BufReader::new(stream.take(64)).read_line(&mut line).is_ok() && line.trim() == "show" {
                                on_show();
                            }
                        }
                    })
                    .context("starting the single-instance listener")?;
            }
            // Still the only instance; we just can't be woken by a second one.
            Err(e) => eprintln!("could not listen on {}: {e}", socket_path.display()),
        }
        Ok(Claim::First(Guard {
            _lock: lock,
            socket: socket_path,
        }))
    }
    #[cfg(windows)]
    {
        let _ = &socket_path;
        let pipe_name = pipe_name_for(&lock_path);
        let (stop, listener) = match windows_pipe::spawn_listener(pipe_name, runtime, on_show)? {
            Some((tx, handle)) => (Some(tx), Some(handle)),
            None => (None, None),
        };
        Ok(Claim::First(Guard {
            _lock: lock,
            stop,
            listener,
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (&socket_path, on_show);
        Ok(Claim::First(Guard { _lock: lock }))
    }
}

#[cfg(unix)]
fn ask_to_show(socket_path: &Path) {
    if let Ok(mut stream) = std::os::unix::net::UnixStream::connect(socket_path) {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = stream.write_all(b"show\n");
    }
}

#[cfg(windows)]
mod windows_pipe {
    use std::{io::Write, thread::JoinHandle, time::Duration};

    use anyhow::{Context, Result};
    use tokio::{
        io::AsyncReadExt,
        net::windows::named_pipe::{NamedPipeServer, ServerOptions},
        sync::oneshot,
    };

    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_NO_DATA: i32 = 232;

    pub enum ListenerHandle {
        Thread(JoinHandle<()>),
        Task(tokio::task::JoinHandle<()>),
    }

    impl ListenerHandle {
        pub fn stop(self) {
            match self {
                ListenerHandle::Thread(h) => {
                    let _ = h.join();
                }
                ListenerHandle::Task(t) => {
                    t.abort();
                }
            }
        }
    }

    fn create_pipe(pipe_name: &str) -> std::io::Result<NamedPipeServer> {
        ServerOptions::new()
            .first_pipe_instance(true)
            .access_outbound(false)
            .reject_remote_clients(true)
            .max_instances(1)
            .in_buffer_size(128)
            .out_buffer_size(0)
            .create(pipe_name)
    }

    async fn serve_pipe(
        mut server: NamedPipeServer,
        mut stop_rx: oneshot::Receiver<()>,
        on_show: impl Fn() + Send + 'static,
    ) {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = server.connect() => {
                    // Fast clients can write+close before connect() runs (ERROR_NO_DATA).
                    if let Err(e) = res {
                        if e.raw_os_error() != Some(ERROR_NO_DATA) {
                            break;
                        }
                    }
                }
            }
            let mut buf = [0u8; 64];
            let read_res = tokio::select! {
                _ = &mut stop_rx => break,
                res = tokio::time::timeout(std::time::Duration::from_secs(2), server.read(&mut buf)) => {
                    match res {
                        Ok(inner) => inner,
                        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "pipe read timed out")),
                    }
                }
            };
            let _ = server.disconnect();
            if let Ok(n) = read_res {
                if n > 0 && String::from_utf8_lossy(&buf[..n]).trim() == "show" {
                    on_show();
                }
            }
        }
    }

    pub fn spawn_listener(
        pipe_name: String,
        runtime: Option<&tokio::runtime::Handle>,
        on_show: impl Fn() + Send + 'static,
    ) -> Result<Option<(oneshot::Sender<()>, ListenerHandle)>> {
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        if let Some(handle) = runtime {
            let server = {
                let _enter = handle.enter();
                create_pipe(&pipe_name)
            };
            return match server {
                Ok(server) => {
                    let task = handle.spawn(serve_pipe(server, stop_rx, on_show));
                    Ok(Some((stop_tx, ListenerHandle::Task(task))))
                }
                Err(e) => {
                    eprintln!("could not listen on {pipe_name}: {e}");
                    Ok(None)
                }
            };
        }

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
        let pipe_name_thread = pipe_name.clone();
        let thread = std::thread::Builder::new()
            .name("single-instance".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                rt.block_on(async move {
                    // Create synchronously before signaling readiness and reuse one handle so
                    // `first_pipe_instance` + `max_instances(1)` guarantees sole ownership.
                    let server = match create_pipe(&pipe_name_thread) {
                        Ok(s) => {
                            let _ = ready_tx.send(Ok(()));
                            s
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e.to_string()));
                            return;
                        }
                    };
                    serve_pipe(server, stop_rx, on_show).await;
                });
            })
            .context("starting the Windows single-instance listener")?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Some((stop_tx, ListenerHandle::Thread(thread)))),
            Ok(Err(e)) => {
                eprintln!("could not listen on {pipe_name}: {e}");
                let _ = thread.join();
                Ok(None)
            }
            Err(_) => {
                let _ = thread.join();
                Ok(None)
            }
        }
    }

    pub fn send(pipe_name: &str, msg: &[u8]) -> bool {
        for _ in 0..20 {
            match std::fs::OpenOptions::new().write(true).open(pipe_name) {
                Ok(mut file) => return file.write_all(msg).is_ok(),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => return false,
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[test]
    fn second_claim_is_refused_and_wakes_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.kdl");
        let shown = Arc::new(AtomicUsize::new(0));
        let counter = shown.clone();
        let first = claim(&settings, true, move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        assert!(matches!(first, Claim::First(_)));

        assert!(matches!(claim(&settings, true, || {}).unwrap(), Claim::AlreadyRunning));
        #[cfg(any(unix, windows))]
        {
            for _ in 0..50 {
                if shown.load(Ordering::SeqCst) == 1 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert_eq!(
                shown.load(Ordering::SeqCst),
                1,
                "the first instance was asked to show itself"
            );
        }
        assert!(matches!(claim(&settings, false, || {}).unwrap(), Claim::AlreadyRunning));

        drop(first);
        assert!(matches!(claim(&settings, true, || {}).unwrap(), Claim::First(_)));
    }

    #[test]
    fn claim_on_runtime_reuses_handle_and_wakes_first() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.kdl");
        let shown = Arc::new(AtomicUsize::new(0));
        let counter = shown.clone();
        let first = claim_on_runtime(&settings, true, Some(rt.handle()), move || {
            counter.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        assert!(matches!(first, Claim::First(_)));
        assert!(matches!(
            claim_on_runtime(&settings, true, Some(rt.handle()), || {}).unwrap(),
            Claim::AlreadyRunning
        ));
        #[cfg(any(unix, windows))]
        {
            for _ in 0..50 {
                if shown.load(Ordering::SeqCst) == 1 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            assert_eq!(shown.load(Ordering::SeqCst), 1);
        }
        drop(first);
        drop(rt);
    }
}
