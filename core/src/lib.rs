//! Core non-GUI client logic for `add-on-me` (HTTP API, catalog & install engine,
//! publishing, settings, credentials, markdown parsing, and signed self-updates).
//!
//! Kept free of Slint / GUI dependencies so logic and integration tests compile and run
//! without linking the desktop UI crate.

pub mod addons_txt;
pub mod api;
pub mod app;
pub mod autostart;
pub mod credentials;
pub mod detected;
pub mod installer;
pub mod instance;
#[cfg(test)]
mod integration_tests;
pub mod markdown;
pub mod self_update;
pub mod settings;
pub mod spool;
#[cfg(test)]
pub(crate) mod test_support;

pub use reqwest::Url;

use std::sync::{Mutex, RwLock};

pub trait MutexExt<T> {
    /// Acquires the mutex, recovering the inner guard if a previous holder panicked.
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn lock_or_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub trait RwLockExt<T> {
    /// Acquires a read lock, recovering the inner guard if a previous writer panicked.
    fn read_or_recover(&self) -> std::sync::RwLockReadGuard<'_, T>;
    /// Acquires a write lock, recovering the inner guard if a previous writer panicked.
    fn write_or_recover(&self) -> std::sync::RwLockWriteGuard<'_, T>;
}

impl<T> RwLockExt<T> for RwLock<T> {
    fn read_or_recover(&self) -> std::sync::RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_or_recover(&self) -> std::sync::RwLockWriteGuard<'_, T> {
        self.write().unwrap_or_else(|e| e.into_inner())
    }
}

/// Serde helper that treats JSON `null` as `T::default()` (used for Go-marshaled Classic/CAM JSON).
pub(crate) fn null_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::Deserialize<'de>,
{
    use serde::Deserialize;
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

/// Drops empty or Go zero-value timestamps (`0001-01-01...`).
pub(crate) fn normalize_go_time(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.starts_with("0001-01-01") {
        None
    } else {
        Some(s.to_string())
    }
}

/// Atomically writes `data` to `target` via a same-directory temp file, rejecting symlinks.
/// When `preserve_unix_mode` is true, keeps existing Unix mode bits (or `0o644` for new files).
pub(crate) fn write_atomic_file(target: &std::path::Path, data: &[u8], preserve_unix_mode: bool) -> anyhow::Result<()> {
    use anyhow::{bail, Context};
    use std::io::Write;

    let dir = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;

    #[cfg(unix)]
    let existing_mode = match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to write through symbolic link {}", target.display());
            }
            use std::os::unix::fs::MetadataExt;
            Some(meta.mode() & 0o777)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(anyhow::Error::new(e).context(format!("inspecting {}", target.display()))),
    };

    #[cfg(not(unix))]
    match std::fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to write through symbolic link {}", target.display());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::new(e).context(format!("inspecting {}", target.display()))),
    }

    let prefix = format!(
        ".{}.tmp-",
        target.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
    );
    let mut tmp = tempfile::Builder::new()
        .prefix(&prefix)
        .tempfile_in(dir)
        .with_context(|| format!("creating temporary file in {}", dir.display()))?;

    #[cfg(unix)]
    if preserve_unix_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = existing_mode.unwrap_or(0o644);
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions for {}", target.display()))?;
    }
    #[cfg(not(unix))]
    let _ = preserve_unix_mode;

    tmp.write_all(data)
        .with_context(|| format!("writing temporary file for {}", target.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("syncing temporary file for {}", target.display()))?;
    tmp.persist(target)
        .map_err(|e| e.error)
        .with_context(|| format!("replacing {}", target.display()))?;
    Ok(())
}
