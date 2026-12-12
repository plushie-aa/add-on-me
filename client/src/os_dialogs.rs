//! Native OS shell helpers, `rfd` file/folder choosers, and dropped-path validation.

use std::path::Path;

use anyhow::{Context, Result};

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
    if is_unc_path(path) {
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
    let canonical =
        std::fs::canonicalize(path).with_context(|| format!("could not resolve folder {}", path.display()))?;
    if is_unsafe_folder_name(&canonical) {
        anyhow::bail!("refusing to open shell-handled folder {}", canonical.display());
    }
    #[cfg(windows)]
    {
        // Strip Windows `\\?\` verbatim prefix that Explorer / ShellExecuteW rejects.
        let win_str = canonical.to_string_lossy();
        let display_str = win_str.strip_prefix("\\\\?\\").unwrap_or(&win_str);
        if is_unc_str(display_str)
            || display_str
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("UNC\\") || p.eq_ignore_ascii_case("UNC/"))
        {
            anyhow::bail!("refusing to open network/UNC path {}", path.display());
        }
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb: Vec<u16> = "explore\0".encode_utf16().collect();
        let file: Vec<u16> = display_str.encode_utf16().chain(std::iter::once(0)).collect();
        // Invoke ShellExecuteW directly with the "explore" verb so Windows never resolves an
        // unqualified `explorer.exe` path or parses commas in directory names as command arguments.
        let res =
            unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) } as isize;
        if res <= 32 {
            anyhow::bail!("could not open folder {} (ShellExecuteW code {res})", path.display());
        }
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

fn is_unc_str(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    matches!(bytes, [b'\\' | b'/', b'\\' | b'/', ..])
}

fn is_canonical_unc_or_device(canonical: &Path) -> bool {
    let s = canonical.to_string_lossy();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        return is_unc_str(rest)
            || rest
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case("UNC\\") || p.eq_ignore_ascii_case("UNC/"));
    }
    is_unc_str(&s)
}

pub fn is_unc_path(path: &Path) -> bool {
    is_unc_str(&path.to_string_lossy())
}

/// Validates a file path dropped onto the window for "Install from file".
pub fn validate_dropped_zip_path(path: &Path) -> Result<String, String> {
    if is_unc_path(path) {
        return Err("Network/UNC paths cannot be dropped here; copy the file locally first.".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Could not access dropped file.".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("Refusing to open a symlinked file.".into());
    }
    if meta.is_dir() {
        return Err("Drop a .zip file, not a folder.".into());
    }
    if !meta.is_file() {
        return Err("Drop a regular .zip file.".into());
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| "Could not resolve dropped file path.".to_string())?;
    if is_canonical_unc_or_device(&canonical) {
        return Err("Network/UNC paths cannot be dropped here; copy the file locally first.".into());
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
    if is_unc_path(path) {
        return Err("Network/UNC paths cannot be dropped here; copy the addon locally first.".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Could not access dropped path.".to_string())?;
    if meta.file_type().is_symlink() {
        return Err("Refusing to open a symlinked file or folder.".into());
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| "Could not resolve dropped path.".to_string())?;
    if is_canonical_unc_or_device(&canonical) {
        return Err("Network/UNC paths cannot be dropped here; copy the addon locally first.".into());
    }
    if meta.is_dir() {
        return Ok(path.to_string_lossy().into_owned());
    }
    if !meta.is_file() {
        return Err("Drop an addon .zip archive or addon folder here.".into());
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

        assert!(validate_dropped_zip_path(Path::new(r"\\evil.example\share\addon.zip"))
            .unwrap_err()
            .contains("Network/UNC"));
        assert!(validate_dropped_zip_path(Path::new(r"\/evil.example\share\addon.zip"))
            .unwrap_err()
            .contains("Network/UNC"));
        assert!(validate_dropped_zip_path(Path::new(r"/\evil.example/share/addon.zip"))
            .unwrap_err()
            .contains("Network/UNC"));
        assert!(validate_dropped_publish_path(Path::new("//evil.example/share/MyAddon"))
            .unwrap_err()
            .contains("Network/UNC"));
        assert!(validate_dropped_zip_path(&tmp.path().join("does-not-exist.zip")).is_err());
    }
}
