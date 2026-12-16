//! Rolling client diagnostic log (`last.log`), panic hook, and OpenGL crash-loop canary.
//!
//! Windows release builds run under `#![windows_subsystem = "windows"]` with no console attached,
//! so writing startup/renderer/tray diagnostics and panic details to a size-capped log next to
//! `settings.kdl` gives users and maintainers actionable crash info without unbounded disk growth.

use std::{
    cell::Cell,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, TryLockError},
};

const MAX_LOG_BYTES: u64 = 256 * 1024;
const LOG_FILE_NAME: &str = "last.log";
const PREV_LOG_FILE_NAME: &str = "last.log.prev";
const GL_CANARY_FILE_NAME: &str = ".gl-init-canary";

struct LogSink {
    path: PathBuf,
    lock: Mutex<()>,
}

static SINK: OnceLock<LogSink> = OnceLock::new();
static PANIC_HOOK_INSTALLED: OnceLock<()> = OnceLock::new();

thread_local! {
    static IN_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
}

struct PanicHookGuard;

impl Drop for PanicHookGuard {
    fn drop(&mut self) {
        IN_PANIC_HOOK.with(|flag| flag.set(false));
    }
}

/// Path to the rolling diagnostic log file next to `settings_path`.
pub fn log_path_for(settings_path: &Path) -> PathBuf {
    settings_path.with_file_name(LOG_FILE_NAME)
}

/// Path to the short-lived OpenGL startup canary file next to `settings_path`.
pub fn gl_canary_path_for(settings_path: &Path) -> PathBuf {
    settings_path.with_file_name(GL_CANARY_FILE_NAME)
}

/// Initializes the rolling log sink and installs a chained panic hook.
pub fn init(settings_path: &Path) {
    let path = log_path_for(settings_path);
    let _ = SINK.set(LogSink {
        path,
        lock: Mutex::new(()),
    });
    PANIC_HOOK_INSTALLED.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !IN_PANIC_HOOK.with(|flag| flag.replace(true)) {
                let _guard = PanicHookGuard;
                let thread = std::thread::current();
                let thread_name = thread.name().unwrap_or("unnamed");
                let loc = info
                    .location()
                    .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                    .unwrap_or_else(|| "unknown location".into());
                let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = info.payload().downcast_ref::<String>() {
                    s.clone()
                } else {
                    "non-string panic payload".into()
                };
                try_append_to_sink("PANIC", &format!("thread '{thread_name}' panicked at {loc}: {payload}"));
            }
            prev(info);
        }));
    });
    append_to_sink(
        "INFO",
        &format!(
            "add on me v{} starting ({}/{})",
            addon_core::self_update::CURRENT_VERSION,
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
    );
}

/// Appends a timestamped diagnostic entry to `last.log` (and mirrors `WARN`/`ERROR` to stderr).
pub fn log_line(level: &str, msg: &str) {
    if matches!(level, "WARN" | "ERROR" | "PANIC") {
        eprintln!("{msg}");
    }
    append_to_sink(level, msg);
}

fn append_to_sink(level: &str, msg: &str) {
    let Some(sink) = SINK.get() else {
        return;
    };
    let _guard = sink.lock.lock().unwrap_or_else(|e| e.into_inner());
    let _ = write_log_entry(&sink.path, level, msg, MAX_LOG_BYTES);
}

fn try_append_to_sink(level: &str, msg: &str) {
    let Some(sink) = SINK.get() else {
        return;
    };
    let _guard = match sink.lock.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => return,
    };
    let _ = write_log_entry(&sink.path, level, msg, MAX_LOG_BYTES);
}

fn is_symlink_or_reparse_meta(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn is_symlink_path(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse_meta(&m))
}

#[cfg(unix)]
fn apply_unix_open_flags(opts: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    opts.mode(0o600);
    #[cfg(target_os = "linux")]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        // POSIX O_NOFOLLOW on Darwin and BSD targets.
        const O_NOFOLLOW: i32 = 0x0100;
        opts.custom_flags(O_NOFOLLOW);
    }
}

fn write_log_entry(path: &Path, level: &str, msg: &str, max_bytes: u64) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if is_symlink_path(parent) {
                return Ok(());
            }
            std::fs::create_dir_all(parent)?;
        }
    }
    if is_symlink_path(path) {
        return Ok(());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.len() >= max_bytes {
            let prev = path.with_file_name(PREV_LOG_FILE_NAME);
            if !is_symlink_path(&prev) {
                #[cfg(not(unix))]
                let _ = std::fs::remove_file(&prev);
                let _ = std::fs::rename(path, &prev);
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    let ts = addon_shared::format_utc_timestamp_secs(addon_shared::now_unix_secs());
    let clean = msg.replace('\r', "");
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    apply_unix_open_flags(&mut opts);
    let mut file = opts.open(path)?;
    writeln!(file, "[{ts}] [{level}] {clean}")
}

/// Checks whether the previous OpenGL startup crashed before completing window initialization.
///
/// - When `!wants_gpu || forced`, clears any stale canary and returns `false`.
/// - When a canary file is already present from an interrupted launch, removes it, logs a warning,
///   and returns `true` so the caller falls back to the software renderer.
/// - Otherwise returns `false` without arming a new canary (call `arm_gl_canary` right before
///   creating a GPU-backed window).
pub fn consume_gl_canary(settings_path: &Path, wants_gpu: bool, forced: bool) -> bool {
    let canary = gl_canary_path_for(settings_path);
    if !wants_gpu || forced {
        clear_gl_canary(settings_path);
        return false;
    }
    if is_symlink_path(&canary) {
        return false;
    }
    if std::fs::symlink_metadata(&canary).is_ok_and(|m| !is_symlink_or_reparse_meta(&m) && m.is_file()) {
        let _ = std::fs::remove_file(&canary);
        log_line(
            "WARN",
            "Previous OpenGL startup did not finish; falling back to CPU (software) drawing.",
        );
        return true;
    }
    false
}

/// Arms the short-lived OpenGL startup canary right before creating a GPU-backed window.
pub fn arm_gl_canary(settings_path: &Path) {
    let canary = gl_canary_path_for(settings_path);
    if let Some(parent) = canary.parent() {
        if !parent.as_os_str().is_empty() {
            if is_symlink_path(parent) {
                return;
            }
            let _ = std::fs::create_dir_all(parent);
        }
    }
    if is_symlink_path(&canary) {
        return;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    apply_unix_open_flags(&mut opts);
    if let Ok(mut file) = opts.open(&canary) {
        let _ = file.write_all(b"1\n");
    }
}

/// Clears the OpenGL startup canary once window creation and the first event-loop turn succeed.
pub fn clear_gl_canary(settings_path: &Path) {
    let canary = gl_canary_path_for(settings_path);
    if std::fs::symlink_metadata(&canary).is_ok_and(|m| !is_symlink_or_reparse_meta(&m) && m.is_file()) {
        let _ = std::fs::remove_file(&canary);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_rotates_at_cap_and_refuses_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let settings_path = tmp.path().join("settings.kdl");
        let log_path = log_path_for(&settings_path);
        assert_eq!(log_path, tmp.path().join("last.log"));

        write_log_entry(&log_path, "INFO", "first line", 64).unwrap();
        assert!(std::fs::read_to_string(&log_path).unwrap().contains("first line"));

        // Exceed the 64-byte cap so the next write rotates `last.log` to `last.log.prev`.
        write_log_entry(&log_path, "WARN", &"x".repeat(80), 64).unwrap();
        write_log_entry(&log_path, "ERROR", "after rotation", 64).unwrap();
        assert!(tmp.path().join(PREV_LOG_FILE_NAME).is_file());
        let current = std::fs::read_to_string(&log_path).unwrap();
        assert!(current.contains("after rotation"));
        assert!(!current.contains("first line"));

        #[cfg(unix)]
        {
            let target = tmp.path().join("secret.txt");
            std::fs::write(&target, "untouched").unwrap();
            let link = tmp.path().join("link.log");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            write_log_entry(&link, "ERROR", "should not write", 1024).unwrap();
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");

            // Opening directly with apply_unix_open_flags (O_NOFOLLOW) must also fail on a symlink.
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            apply_unix_open_flags(&mut opts);
            assert!(opts.open(&link).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        }
    }

    #[test]
    fn gl_canary_arms_detects_crash_and_clears() {
        let tmp = tempfile::tempdir().unwrap();
        let settings_path = tmp.path().join("settings.kdl");
        let canary = gl_canary_path_for(&settings_path);

        // Initial check without a prior canary returns false and does not arm prematurely.
        assert!(!consume_gl_canary(&settings_path, true, false));
        assert!(!canary.exists());

        // Arming right before window creation writes the canary.
        arm_gl_canary(&settings_path);
        assert!(canary.is_file());

        // Simulated crash before clear -> second launch detects it, clears it, and falls back.
        assert!(consume_gl_canary(&settings_path, true, false));
        assert!(!canary.exists());

        // Normal launch arms and then clears after first frame.
        arm_gl_canary(&settings_path);
        assert!(canary.is_file());
        clear_gl_canary(&settings_path);
        assert!(!canary.exists());

        // Software mode or forced backend clears any stale canary and never triggers fallback.
        arm_gl_canary(&settings_path);
        assert!(canary.is_file());
        assert!(!consume_gl_canary(&settings_path, false, false));
        assert!(!canary.exists());

        arm_gl_canary(&settings_path);
        assert!(canary.is_file());
        assert!(!consume_gl_canary(&settings_path, true, true));
        assert!(!canary.exists());

        #[cfg(unix)]
        {
            let target = tmp.path().join("canary-target.txt");
            std::fs::write(&target, "untouched").unwrap();
            std::os::unix::fs::symlink(&target, &canary).unwrap();
            arm_gl_canary(&settings_path);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
            assert!(!consume_gl_canary(&settings_path, true, false));
            clear_gl_canary(&settings_path);
            assert!(std::fs::symlink_metadata(&canary).is_ok());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
            std::fs::remove_file(&canary).unwrap();

            // Dangling symlink must also not be followed or create the target file.
            let missing = tmp.path().join("should-not-be-created.txt");
            std::os::unix::fs::symlink(&missing, &canary).unwrap();
            arm_gl_canary(&settings_path);
            assert!(!missing.exists());
            std::fs::remove_file(&canary).unwrap();
        }
    }
}
