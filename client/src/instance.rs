//! Keeps to one running Addon Manager per settings file.
//!
//! The first instance holds a lock on `instance.lock` next to the settings
//! file for as long as it runs (the system releases it if the program dies),
//! and listens on a local IPC endpoint (`instance.sock` on Unix, or a local
//! named pipe `\\.\pipe\add-on-me-<hash>` on Windows). A second instance finds
//! the lock taken, asks the first to show its window, and exits.

#[cfg(unix)]
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};

/// Held by the running instance; dropping it lets another start.
pub struct Guard {
    _lock: File,
    #[cfg(unix)]
    socket: PathBuf,
    #[cfg(windows)]
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    listener: Option<std::thread::JoinHandle<()>>,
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
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let Some(handle) = self.listener.take() else {
            return;
        };
        if windows_pipe::send(&self.pipe_name, b"quit\n") {
            let _ = handle.join();
        }
    }
}

pub enum Claim {
    /// We are the only one; keep the guard for the program's lifetime.
    First(Guard),
    /// Another instance is running (and was asked to show its window if
    /// `show` was set).
    AlreadyRunning,
}

fn paths(settings_path: &Path) -> (PathBuf, PathBuf) {
    let dir = settings_path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    (dir.join("instance.lock"), dir.join("instance.sock"))
}

#[cfg(windows)]
fn pipe_name_for(lock_path: &Path) -> String {
    use sha2::{Digest, Sha256};
    // `lock_path` is created before calling this helper, so canonicalize()
    // consistently succeeds on both the first launch and later launches.
    let canonical = lock_path
        .canonicalize()
        .unwrap_or_else(|_| lock_path.to_path_buf());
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

/// Claims the single-instance lock for `settings_path`. If another instance
/// has it, tells that one to show its window (when `show`) and returns
/// [`Claim::AlreadyRunning`]. `on_show` runs (on a background thread) when a
/// later instance asks this one to show itself.
pub fn claim(settings_path: &Path, show: bool, on_show: impl Fn() + Send + 'static) -> Result<Claim> {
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
        Ok(Claim::First(Guard { _lock: lock, socket: socket_path }))
    }
    #[cfg(windows)]
    {
        let _ = &socket_path;
        let pipe_name = pipe_name_for(&lock_path);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let listener = windows_pipe::spawn_listener(pipe_name.clone(), stop.clone(), on_show)?;
        Ok(Claim::First(Guard {
            _lock: lock,
            stop,
            pipe_name,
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
    use std::{
        ptr::{null, null_mut},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread::JoinHandle,
    };

    use anyhow::{Context, Result};
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
            INVALID_HANDLE_VALUE,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_WRITE_DATA, OPEN_EXISTING,
            PIPE_ACCESS_INBOUND, ReadFile, SYNCHRONIZE, WriteFile,
        },
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
        },
    };

    /// Owns an open named pipe handle and closes it when the listener exits.
    struct PipeHandle(HANDLE);

    // SAFETY: Windows kernel HANDLEs are process-wide and safe to move to the
    // dedicated listener thread that exclusively uses this pipe.
    unsafe impl Send for PipeHandle {}

    impl PipeHandle {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for PipeHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn spawn_listener(
        pipe_name: String,
        stop: Arc<AtomicBool>,
        on_show: impl Fn() + Send + 'static,
    ) -> Result<Option<JoinHandle<()>>> {
        let wide_name = wide(&pipe_name);
        // Create the pipe synchronously before returning so an immediate second
        // launch can connect right away, and reuse the single handle across
        // connections so FILE_FLAG_FIRST_PIPE_INSTANCE holds for our full run.
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                128,
                0,
                null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            eprintln!("could not listen on {pipe_name}: {}", std::io::Error::last_os_error());
            return Ok(None);
        }
        let pipe = PipeHandle(handle);
        let thread = std::thread::Builder::new()
            .name("single-instance".into())
            .spawn(move || loop {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let connected = unsafe {
                    if ConnectNamedPipe(pipe.raw(), null_mut()) != 0 {
                        true
                    } else {
                        // A fast client may connect (ERROR_PIPE_CONNECTED) or
                        // write and close (ERROR_NO_DATA) before ConnectNamedPipe
                        // runs; any buffered message is still readable.
                        matches!(GetLastError(), ERROR_PIPE_CONNECTED | ERROR_NO_DATA)
                    }
                };
                if !connected {
                    break;
                }
                let mut buf = [0u8; 64];
                let mut read: u32 = 0;
                let ok = unsafe {
                    ReadFile(pipe.raw(), buf.as_mut_ptr(), buf.len() as u32, &mut read, null_mut()) != 0
                };
                unsafe {
                    DisconnectNamedPipe(pipe.raw());
                }
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if ok && read > 0 {
                    let msg = String::from_utf8_lossy(&buf[..read as usize]);
                    if msg.trim() == "show" {
                        on_show();
                    }
                }
            })
            .context("starting the Windows single-instance listener")?;
        Ok(Some(thread))
    }

    pub fn send(pipe_name: &str, msg: &[u8]) -> bool {
        let wide_name = wide(pipe_name);
        for _ in 0..20 {
            let handle = unsafe {
                CreateFileW(
                    wide_name.as_ptr(),
                    FILE_WRITE_DATA | SYNCHRONIZE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                let mut written: u32 = 0;
                let ok = unsafe { WriteFile(handle, msg.as_ptr(), msg.len() as u32, &mut written, null_mut()) != 0 };
                unsafe {
                    CloseHandle(handle);
                }
                return ok;
            }
            if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
                unsafe {
                    WaitNamedPipeW(wide_name.as_ptr(), 100);
                }
            } else {
                return false;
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
            assert_eq!(shown.load(Ordering::SeqCst), 1, "the first instance was asked to show itself");
        }
        // --tray style start: refused without waking anyone.
        assert!(matches!(claim(&settings, false, || {}).unwrap(), Claim::AlreadyRunning));

        // Once the first goes away, a new one can start.
        drop(first);
        assert!(matches!(claim(&settings, true, || {}).unwrap(), Claim::First(_)));
    }
}
