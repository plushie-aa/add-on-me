//! Platform-specific game addon folder detection and default settings path.

use std::path::{Path, PathBuf};

#[cfg(any(windows, test))]
pub fn pick_highest_install(names: &[String]) -> Option<String> {
    fn suffix(m: &str) -> Option<&str> {
        let rest = m.strip_prefix("AAClassic")?;
        rest.bytes().all(|b| b.is_ascii_digit()).then_some(rest)
    }
    let mut highest: Option<String> = None;
    for m in names {
        let Some(h) = highest.clone() else {
            highest = Some(m.clone());
            continue;
        };
        let (Some(cur), Some(hi)) = (suffix(m), suffix(&h)) else {
            if *m > h {
                highest = Some(m.clone());
            }
            continue;
        };
        let cur_n: i64 = cur.parse().unwrap_or(0);
        let hi_n: i64 = hi.parse().unwrap_or(0);
        if cur_n > hi_n || (cur_n == hi_n && !cur.is_empty() && hi.is_empty()) {
            highest = Some(m.clone());
        }
    }
    highest
}

/// Steam/Proton ArcheAge Classic Documents directory relative to `$HOME` on Linux.
#[cfg(any(target_os = "linux", test))]
pub const LINUX_AAC_DOCS_SUBPATH: &str =
    ".local/share/AAClassic/steam-compatdata/pfx/drive_c/users/steamuser/Documents/AAClassic";

/// Detects a Windows ArcheAge Classic addon folder (OneDrive, Documents, redirected, or `AAClassic*`).
#[cfg(any(windows, test))]
pub fn detect_aac_addon_dir_windows(
    home_dir: Option<&Path>,
    document_dir: Option<&Path>,
    install_root: &Path,
) -> Option<PathBuf> {
    let mut docs_candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !docs_candidates.contains(&p) {
            docs_candidates.push(p);
        }
    };
    if let Some(home) = home_dir {
        push_unique(home.join("OneDrive").join("Documents").join("AAClassic"));
        push_unique(home.join("Documents").join("AAClassic"));
    }
    if let Some(docs) = document_dir {
        push_unique(docs.join("AAClassic"));
    }
    for dir in &docs_candidates {
        let addon = dir.join("Addon");
        if addon.is_dir() {
            return Some(addon);
        }
    }
    for dir in &docs_candidates {
        if dir.is_dir() {
            return Some(dir.join("Addon"));
        }
    }

    let mut names: Vec<String> = std::fs::read_dir(install_root)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("AAClassic"))
        .collect();
    names.sort();
    pick_highest_install(&names).map(|n| install_root.join(n).join("Documents").join("Addon"))
}

/// Detects a Linux Steam/Proton ArcheAge Classic addon folder under `home_dir`.
#[cfg(any(target_os = "linux", test))]
pub fn detect_aac_addon_dir_linux(home_dir: &Path) -> Option<PathBuf> {
    let docs = home_dir.join(LINUX_AAC_DOCS_SUBPATH);
    docs.is_dir().then(|| docs.join("Addon"))
}

/// Auto-detects the ArcheAge Classic `Addon` folder on this OS.
pub fn detect_aac_addon_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        detect_aac_addon_dir_windows(
            dirs::home_dir().as_deref(),
            dirs::document_dir().as_deref(),
            Path::new("C:\\"),
        )
    }
    #[cfg(target_os = "linux")]
    {
        dirs::home_dir().and_then(|h| detect_aac_addon_dir_linux(&h))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

pub fn suggested_install_dir() -> Option<PathBuf> {
    detect_aac_addon_dir().or_else(|| dirs::home_dir().map(|h| h.join("addons")))
}

/// Settings file path (`$ADD_ON_ME_SETTINGS`, legacy `$ADDON_MANAGER_SETTINGS`, or config dir).
pub fn default_path() -> PathBuf {
    if let Some(p) = std::env::var_os("ADD_ON_ME_SETTINGS").or_else(|| std::env::var_os("ADDON_MANAGER_SETTINGS")) {
        return PathBuf::from(p);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("add-on-me")
        .join("settings.kdl")
}
