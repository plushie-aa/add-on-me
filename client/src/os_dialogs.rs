//! Native OS shell helpers, `rfd` file/folder choosers, and dropped-path validation.

use std::path::Path;

use anyhow::Result;

#[derive(Clone, Copy)]
pub struct FileDialogSpec {
    pub title: &'static str,
    pub filter_name: &'static str,
    pub extensions: &'static [&'static str],
    pub default_name: &'static str,
    pub save: bool,
}

pub const ZIP_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Choose an addon zip",
    filter_name: "Addon zips",
    extensions: &["zip"],
    default_name: "",
    save: false,
};

pub const ICON_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Choose an addon icon",
    filter_name: "Images",
    extensions: &["png", "webp", "jpg", "jpeg"],
    default_name: "",
    save: false,
};

pub const OPEN_PROFILE_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Import addon profile",
    filter_name: "Addon profiles",
    extensions: &["kdl"],
    default_name: "",
    save: false,
};

pub const SAVE_PROFILE_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Export addon profile",
    filter_name: "Addon profiles",
    extensions: &["kdl"],
    default_name: "add-on-me-profile.kdl",
    save: true,
};

pub const SYNC_FILE_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Choose a file to sync with this addon",
    filter_name: "All files",
    extensions: &[],
    default_name: "",
    save: false,
};

/// Opens a validated `https://` URL (or `http://` when `allow_http`) in the default browser.
pub fn open_external_url(raw: &str, allow_http: bool) -> Result<()> {
    let url = addon_core::Url::parse(raw.trim()).map_err(|_| anyhow::anyhow!("not a valid URL: {raw:?}"))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        "http" => anyhow::bail!(
            "refusing to open plain http:// link (enable Settings → Development → Allow plain http to allow it)"
        ),
        other => anyhow::bail!("refusing to open non-web link: {other}"),
    }
    let url_str = url.as_str();
    open::that_detached(url_str).map_err(|e| anyhow::anyhow!("could not open {url_str} in your browser: {e}"))?;
    Ok(())
}

fn is_unsafe_folder_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(addon_shared::is_unsafe_bundle_name)
}

/// Opens a verified existing local directory (refusing symlinks, UNC paths, and bundle folders) in the OS file manager.
pub fn open_local_folder(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        anyhow::bail!("no folder path is set");
    }
    let raw = path.to_string_lossy();
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        anyhow::bail!("refusing to open network/UNC path {}", path.display());
    }
    if !path.is_absolute() {
        anyhow::bail!("refusing to open relative folder path {}", path.display());
    }
    if is_unsafe_folder_name(path) {
        anyhow::bail!("refusing to open shell-handled folder {}", path.display());
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("The folder {} does not exist yet.", path.display());
        }
        Err(e) => anyhow::bail!("could not open folder {}: {e}", path.display()),
    };
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing to open symlink folder {}", path.display());
    }
    if !meta.is_dir() {
        anyhow::bail!("{} is not a folder", path.display());
    }
    // Check ancestor directories for symlinks before invoking OS file manager.
    let mut anc = path.parent();
    while let Some(p) = anc {
        if let Ok(m) = std::fs::symlink_metadata(p) {
            if m.file_type().is_symlink() {
                anyhow::bail!("refusing to open folder under symlink ancestor {}", p.display());
            }
        }
        anc = p.parent();
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if is_unsafe_folder_name(&canonical) {
        anyhow::bail!("refusing to open shell-handled folder {}", canonical.display());
    }
    #[cfg(windows)]
    {
        // Strip Windows `\\?\` verbatim prefix that Explorer / ShellExecuteExW rejects.
        let win_str = canonical.to_string_lossy();
        let display_str = win_str.strip_prefix("\\\\?\\").unwrap_or(&win_str);
        if display_str.starts_with("\\\\") || display_str.starts_with("UNC\\") {
            anyhow::bail!("refusing to open network/UNC path {}", path.display());
        }
        open::with_detached(display_str, "explorer.exe")
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        // Reveal in Finder (`-R`) so macOS never executes a directory as a bundle.
        std::process::Command::new("open")
            .args(["-R", "--"])
            .arg(&canonical)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        open::that_detached(&canonical)
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
}

/// The desktop's file chooser capability, if available.
pub fn file_chooser() -> Option<&'static str> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        Some("rfd")
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let has_desktop = std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var_os("DISPLAY").is_some();
        has_desktop.then_some("rfd")
    }
}

/// Shows one native open/save file dialog described by `spec` via `rfd`.
pub fn choose_file(spec: FileDialogSpec) -> Option<String> {
    let mut dialog = rfd::FileDialog::new().set_title(spec.title);
    if !spec.extensions.is_empty() {
        dialog = dialog.add_filter(spec.filter_name, spec.extensions);
    }
    if !spec.default_name.is_empty() {
        dialog = dialog.set_file_name(spec.default_name);
    }
    let picked = if spec.save {
        dialog.save_file()
    } else {
        dialog.pick_file()
    }?;
    let path = picked.to_string_lossy().trim().to_string();
    (!path.is_empty()).then_some(path)
}

/// Shows one native save-file dialog with a dynamic suggested filename via `rfd`.
pub fn choose_save_file(title: &str, filter_name: &str, extensions: &[&str], default_name: &str) -> Option<String> {
    let mut dialog = rfd::FileDialog::new().set_title(title);
    if !extensions.is_empty() {
        dialog = dialog.add_filter(filter_name, extensions);
    }
    if !default_name.is_empty() {
        dialog = dialog.set_file_name(default_name);
    }
    let picked = dialog.save_file()?;
    let path = picked.to_string_lossy().trim().to_string();
    (!path.is_empty()).then_some(path)
}

/// Shows one native folder picker dialog via `rfd`.
pub fn choose_folder(title: &str) -> Option<String> {
    let picked = rfd::FileDialog::new().set_title(title).pick_folder()?;
    let path = picked.to_string_lossy().trim().to_string();
    (!path.is_empty()).then_some(path)
}

/// Validates a file path dropped onto the window for "Install from file".
pub fn validate_dropped_zip_path(path: &Path) -> Result<String, String> {
    if path.is_dir() {
        return Err("Drop a .zip file, not a folder.".into());
    }
    let is_zip = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    if !is_zip {
        return Err("Only .zip addon files can be dropped here.".into());
    }
    Ok(path.to_string_lossy().into_owned())
}

/// Validates a `.zip` file or addon folder dropped onto Publish Studio.
pub fn validate_dropped_publish_path(path: &Path) -> Result<String, String> {
    if path.is_dir() {
        return Ok(path.to_string_lossy().into_owned());
    }
    let is_zip = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    if !is_zip {
        return Err("Drop an addon .zip archive or addon folder here.".into());
    }
    Ok(path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dropped_zip_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("MyAddon.ZIP");
        std::fs::write(&zip, b"zip").unwrap();
        assert_eq!(validate_dropped_zip_path(&zip).unwrap(), zip.to_string_lossy());
        assert_eq!(validate_dropped_publish_path(&zip).unwrap(), zip.to_string_lossy());
        assert_eq!(
            validate_dropped_publish_path(tmp.path()).unwrap(),
            tmp.path().to_string_lossy()
        );

        let txt = tmp.path().join("readme.txt");
        std::fs::write(&txt, b"hi").unwrap();
        assert!(validate_dropped_zip_path(&txt).unwrap_err().contains(".zip"));
        assert!(validate_dropped_publish_path(&txt).unwrap_err().contains(".zip"));

        assert!(validate_dropped_zip_path(tmp.path())
            .unwrap_err()
            .contains("not a folder"));
    }
}
