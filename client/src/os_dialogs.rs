//! Native OS shell helpers, `rfd` file/folder choosers, and dropped-path validation.

use std::path::Path;

use anyhow::{Context, Result};

#[derive(Clone, Copy)]
pub struct FileDialogSpec<'a> {
    pub title: &'a str,
    pub filter_name: &'a str,
    pub extensions: &'a [&'a str],
    pub default_name: &'a str,
    pub save: bool,
}

pub const ZIP_DIALOG: FileDialogSpec<'static> = FileDialogSpec {
    title: "Choose an addon zip",
    filter_name: "Addon zips",
    extensions: &["zip"],
    default_name: "",
    save: false,
};

pub const ICON_DIALOG: FileDialogSpec<'static> = FileDialogSpec {
    title: "Choose an addon icon",
    filter_name: "Images",
    extensions: &["png", "webp", "jpg", "jpeg"],
    default_name: "",
    save: false,
};

pub const OPEN_PROFILE_DIALOG: FileDialogSpec<'static> = FileDialogSpec {
    title: "Import addon profile",
    filter_name: "Addon profiles",
    extensions: &["kdl"],
    default_name: "",
    save: false,
};

pub const SAVE_PROFILE_DIALOG: FileDialogSpec<'static> = FileDialogSpec {
    title: "Export addon profile",
    filter_name: "Addon profiles",
    extensions: &["kdl"],
    default_name: "add-on-me-profile.kdl",
    save: true,
};

pub const SYNC_FILE_DIALOG: FileDialogSpec<'static> = FileDialogSpec {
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

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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

fn has_extension_ci(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(expected))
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
    if is_symlink_or_reparse(&meta) {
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
        let Some(display_str) = canonical_windows_local_path(&canonical) else {
            anyhow::bail!("refusing to open network/UNC or device path {}", path.display());
        };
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
        if is_canonical_unc_or_device(&canonical) {
            anyhow::bail!("refusing to open network/UNC path {}", path.display());
        }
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
        if is_canonical_unc_or_device(&canonical) {
            anyhow::bail!("refusing to open network/UNC path {}", path.display());
        }
        open::that_detached(&canonical)
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
}

/// Opens an existing local `.log` text file (refusing symlinks, UNC paths, and non-`.log` targets).
pub fn open_local_log_file(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        anyhow::bail!("no log path is set");
    }
    if is_unc_path(path) {
        anyhow::bail!("refusing to open network/UNC path {}", path.display());
    }
    if !path.is_absolute() {
        anyhow::bail!("refusing to open relative log path {}", path.display());
    }
    if !has_extension_ci(path, "log") {
        anyhow::bail!("refusing to open non-log file {}", path.display());
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            anyhow::bail!("The diagnostic log {} does not exist yet.", path.display());
        }
        Err(e) => anyhow::bail!("could not open log {}: {e}", path.display()),
    };
    if is_symlink_or_reparse(&meta) {
        anyhow::bail!("refusing to open symlink log {}", path.display());
    }
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    let canonical = std::fs::canonicalize(path).with_context(|| format!("could not resolve log {}", path.display()))?;
    if !has_extension_ci(&canonical, "log") {
        anyhow::bail!("refusing to open non-log file {}", canonical.display());
    }
    if is_unsafe_folder_name(&canonical) {
        anyhow::bail!("refusing to open shell-handled file {}", canonical.display());
    }
    #[cfg(windows)]
    {
        let Some(display_str) = canonical_windows_local_path(&canonical) else {
            anyhow::bail!("refusing to open network/UNC or device path {}", path.display());
        };
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let file: Vec<u16> = display_str.encode_utf16().chain(std::iter::once(0)).collect();
        let res =
            unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) } as isize;
        if res <= 32 {
            anyhow::bail!("could not open log {} (ShellExecuteW code {res})", path.display());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if is_canonical_unc_or_device(&canonical) {
            anyhow::bail!("refusing to open network/UNC path {}", path.display());
        }
        open::that_detached(&canonical).map_err(|e| anyhow::anyhow!("could not open log {}: {e}", path.display()))?;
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
pub fn choose_file(spec: FileDialogSpec<'_>) -> Option<String> {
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

fn has_windows_drive_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes(), [b'A'..=b'Z' | b'a'..=b'z', b':', b'\\', ..])
}

/// Strips a Windows `\\?\` verbatim prefix and requires an explicit local drive-letter path.
#[cfg(windows)]
fn canonical_windows_local_path(canonical: &Path) -> Option<String> {
    let s = canonical.to_string_lossy();
    let rest = s.strip_prefix("\\\\?\\").unwrap_or(&s);
    if !has_windows_drive_prefix(rest) || is_unc_str(rest) {
        return None;
    }
    Some(rest.to_string())
}

fn is_canonical_unc_or_device(canonical: &Path) -> bool {
    let s = canonical.to_string_lossy();
    if let Some(rest) = s.strip_prefix("\\\\?\\") {
        return !has_windows_drive_prefix(rest);
    }
    #[cfg(windows)]
    {
        if !has_windows_drive_prefix(&s) {
            return true;
        }
    }
    is_unc_str(&s)
}

pub fn is_unc_path(path: &Path) -> bool {
    is_unc_str(&path.to_string_lossy())
}

/// Validates a dropped `.zip` file (or addon folder when `allow_dir` is true).
pub fn validate_dropped_path(path: &Path, allow_dir: bool) -> Result<String, String> {
    let unc_err = || "Network/UNC paths cannot be dropped here; copy the addon locally first.".to_string();
    if is_unc_path(path) {
        return Err(unc_err());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "Could not access dropped path.".to_string())?;
    if is_symlink_or_reparse(&meta) {
        return Err("Refusing to open a symlinked file or folder.".into());
    }
    if meta.is_dir() && !allow_dir {
        return Err("Drop a .zip file, not a folder.".into());
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| "Could not resolve dropped path.".to_string())?;
    if is_canonical_unc_or_device(&canonical) {
        return Err(unc_err());
    }
    if meta.is_dir() {
        return Ok(path.to_string_lossy().into_owned());
    }
    let is_zip = meta.is_file() && has_extension_ci(path, "zip") && has_extension_ci(&canonical, "zip");
    if !is_zip {
        return Err(if allow_dir {
            "Drop an addon .zip archive or addon folder here.".into()
        } else {
            "Only .zip addon files can be dropped here.".into()
        });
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
        assert_eq!(validate_dropped_path(&zip, false).unwrap(), zip.to_string_lossy());
        assert_eq!(validate_dropped_path(&zip, true).unwrap(), zip.to_string_lossy());
        assert_eq!(
            validate_dropped_path(tmp.path(), true).unwrap(),
            tmp.path().to_string_lossy()
        );

        let txt = tmp.path().join("readme.txt");
        std::fs::write(&txt, b"hi").unwrap();
        assert!(validate_dropped_path(&txt, false).unwrap_err().contains(".zip"));
        assert!(validate_dropped_path(&txt, true).unwrap_err().contains(".zip"));

        assert!(validate_dropped_path(tmp.path(), false)
            .unwrap_err()
            .contains("not a folder"));

        assert!(
            validate_dropped_path(Path::new(r"\\evil.example\share\addon.zip"), false)
                .unwrap_err()
                .contains("Network/UNC")
        );
        assert!(
            validate_dropped_path(Path::new(r"\/evil.example\share\addon.zip"), false)
                .unwrap_err()
                .contains("Network/UNC")
        );
        assert!(
            validate_dropped_path(Path::new(r"/\evil.example/share/addon.zip"), false)
                .unwrap_err()
                .contains("Network/UNC")
        );
        assert!(validate_dropped_path(Path::new("//evil.example/share/MyAddon"), true)
            .unwrap_err()
            .contains("Network/UNC"));
        assert!(validate_dropped_path(&tmp.path().join("does-not-exist.zip"), false).is_err());

        #[cfg(unix)]
        {
            let link_zip = tmp.path().join("link.zip");
            std::os::unix::fs::symlink(&zip, &link_zip).unwrap();
            assert!(validate_dropped_path(&link_zip, false).unwrap_err().contains("symlink"));
        }
    }

    #[test]
    fn canonical_unc_and_device_prefix_checks() {
        assert!(is_canonical_unc_or_device(Path::new(r"\\?\UNC\evil\share\addon.zip")));
        assert!(is_canonical_unc_or_device(Path::new(r"\\?\Volume{1234}\addon.zip")));
        assert!(is_canonical_unc_or_device(Path::new(
            r"\\?\GLOBALROOT\Device\Harddisk0"
        )));
        assert!(is_canonical_unc_or_device(Path::new(r"\\.\pipe\test")));
        assert!(is_canonical_unc_or_device(Path::new(r"\\evil\share\addon.zip")));
        assert!(is_canonical_unc_or_device(Path::new(r"\\?\C:relative.zip")));
        assert!(!is_canonical_unc_or_device(Path::new(r"\\?\C:\Users\test\addon.zip")));
        assert!(!is_canonical_unc_or_device(Path::new(r"\\?\d:\addon.zip")));
    }

    #[test]
    fn open_local_log_file_rejects_unsafe_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(open_local_log_file(Path::new("")).is_err());
        assert!(open_local_log_file(Path::new("relative.log")).is_err());
        assert!(open_local_log_file(Path::new(r"\\evil\share\last.log")).is_err());

        let txt = tmp.path().join("notes.txt");
        std::fs::write(&txt, "hi").unwrap();
        assert!(open_local_log_file(&txt).unwrap_err().to_string().contains("non-log"));
        assert!(open_local_log_file(&tmp.path().join("missing.log")).is_err());

        #[cfg(unix)]
        {
            let log = tmp.path().join("real.log");
            std::fs::write(&log, "ok").unwrap();
            let link = tmp.path().join("link.log");
            std::os::unix::fs::symlink(&log, &link).unwrap();
            assert!(open_local_log_file(&link).unwrap_err().to_string().contains("symlink"));

            let dangling = tmp.path().join("dangling.log");
            std::os::unix::fs::symlink(tmp.path().join("nope.log"), &dangling).unwrap();
            assert!(open_local_log_file(&dangling)
                .unwrap_err()
                .to_string()
                .contains("symlink"));
        }
    }
}
