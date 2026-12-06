//! Native OS shell helpers, Win32/zenity/kdialog file choosers, and dropped-zip validation.

use std::path::Path;

use anyhow::Result;

#[derive(Clone, Copy)]
pub struct FileDialogSpec {
    pub title: &'static str,
    /// Win32 double-NUL-terminated filter string.
    #[cfg(windows)]
    pub win_filter: &'static str,
    #[cfg(windows)]
    pub def_ext: Option<&'static str>,
    /// Zenity filter spec (e.g. `"Addon zips | *.zip"`).
    #[cfg(not(windows))]
    pub zenity_filter: &'static str,
    /// kdialog glob pattern (e.g. `"*.zip"`).
    #[cfg(not(windows))]
    pub kdialog_glob: &'static str,
    pub default_name: &'static str,
    pub save: bool,
}

pub const ZIP_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Choose an addon zip",
    #[cfg(windows)]
    win_filter: "Addon zips (*.zip)\0*.zip\0All files (*.*)\0*.*\0\0",
    #[cfg(windows)]
    def_ext: Some("zip"),
    #[cfg(not(windows))]
    zenity_filter: "Addon zips | *.zip",
    #[cfg(not(windows))]
    kdialog_glob: "*.zip",
    default_name: "",
    save: false,
};

pub const ICON_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Choose an addon icon",
    #[cfg(windows)]
    win_filter: "Images (*.png;*.webp;*.jpg;*.jpeg)\0*.png;*.webp;*.jpg;*.jpeg\0All files (*.*)\0*.*\0\0",
    #[cfg(windows)]
    def_ext: Some("png"),
    #[cfg(not(windows))]
    zenity_filter: "Images | *.png *.webp *.jpg *.jpeg",
    #[cfg(not(windows))]
    kdialog_glob: "*.png *.webp *.jpg *.jpeg",
    default_name: "",
    save: false,
};

pub const OPEN_PROFILE_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Import addon profile",
    #[cfg(windows)]
    win_filter: "Addon profiles (*.kdl)\0*.kdl\0All files (*.*)\0*.*\0\0",
    #[cfg(windows)]
    def_ext: Some("kdl"),
    #[cfg(not(windows))]
    zenity_filter: "Addon profiles | *.kdl",
    #[cfg(not(windows))]
    kdialog_glob: "*.kdl",
    default_name: "",
    save: false,
};

pub const SAVE_PROFILE_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Export addon profile",
    #[cfg(windows)]
    win_filter: "Addon profiles (*.kdl)\0*.kdl\0All files (*.*)\0*.*\0\0",
    #[cfg(windows)]
    def_ext: Some("kdl"),
    #[cfg(not(windows))]
    zenity_filter: "Addon profiles | *.kdl",
    #[cfg(not(windows))]
    kdialog_glob: "*.kdl",
    default_name: "add-on-me-profile.kdl",
    save: true,
};

pub const SYNC_FILE_DIALOG: FileDialogSpec = FileDialogSpec {
    title: "Choose a file to sync with this addon",
    #[cfg(windows)]
    win_filter: "All files (*.*)\0*.*\0Data files (*.json;*.txt;*.csv;*.kdl;*.lua)\0*.json;*.txt;*.csv;*.kdl;*.lua\0\0",
    #[cfg(windows)]
    def_ext: None,
    #[cfg(not(windows))]
    zenity_filter: "All files | *",
    #[cfg(not(windows))]
    kdialog_glob: "*",
    default_name: "",
    save: false,
};

/// Opens a validated `https://` URL (or `http://` when `allow_http`) in the default browser.
pub fn open_external_url(raw: &str, allow_http: bool) -> Result<()> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| anyhow::anyhow!("not a valid URL: {raw:?}"))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        "http" => anyhow::bail!(
            "refusing to open plain http:// link (enable Settings → Development → Allow plain http to allow it)"
        ),
        other => anyhow::bail!("refusing to open non-web link: {other}"),
    }
    let url_str = url.as_str();
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url_str.encode_utf16().chain(std::iter::once(0)).collect();
        let com_hr = unsafe {
            CoInitializeEx(
                null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if com_hr >= 0 {
            unsafe { CoUninitialize() };
        }
        if (res as isize) <= 32 {
            anyhow::bail!("could not open {url_str} in your browser");
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url_str)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not open {url_str}: {e}"))?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url_str)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not open {url_str}: {e}"))?;
        Ok(())
    }
}

fn is_unsafe_folder_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    // Reject macOS executable/installer bundle suffixes and Windows Shell CLSID namespace folders.
    const BUNDLE_EXTS: &[&str] = &[
        ".app", ".workflow", ".action", ".pkg", ".mpkg", ".prefpane", ".bundle", ".command",
    ];
    if BUNDLE_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    lower.contains(".{") && lower.ends_with('}')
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
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        // Strip Windows `\\?\` verbatim prefix that ShellExecuteW rejects.
        let win_str = canonical.to_string_lossy();
        let display_str = win_str.strip_prefix("\\\\?\\").unwrap_or(&win_str);
        if display_str.starts_with("\\\\") || display_str.starts_with("UNC\\") {
            anyhow::bail!("refusing to open network/UNC path {}", path.display());
        }
        let verb: Vec<u16> = "explore\0".encode_utf16().collect();
        let target: Vec<u16> = display_str.encode_utf16().chain(std::iter::once(0)).collect();
        let com_hr = unsafe {
            CoInitializeEx(
                null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            )
        };
        let res = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        if com_hr >= 0 {
            unsafe { CoUninitialize() };
        }
        if (res as isize) <= 32 {
            anyhow::bail!("could not open folder {}", path.display());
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
        std::process::Command::new("xdg-open")
            .arg(&canonical)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
}

/// The desktop's file chooser capability, if available.
pub fn file_chooser() -> Option<&'static str> {
    #[cfg(windows)]
    {
        Some("win32")
    }
    #[cfg(not(windows))]
    {
        ["zenity", "kdialog"].into_iter().find(|program| {
            std::env::var_os("PATH")
                .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
        })
    }
}

#[cfg(windows)]
fn win32_file_dialog(
    title: &str,
    filter: &str,
    def_ext: Option<&str>,
    default_name: &str,
    save: bool,
) -> Option<String> {
    use windows_sys::Win32::{
        System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
        UI::Controls::Dialogs::{
            GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
            OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        },
    };
    let com_hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let filter_w: Vec<u16> = filter.encode_utf16().collect();
    let def_ext_w: Option<Vec<u16>> = def_ext.map(|e| e.encode_utf16().chain(std::iter::once(0)).collect());
    let mut file_buf = vec![0u16; 4096];
    for (i, unit) in default_name.encode_utf16().take(file_buf.len() - 1).enumerate() {
        file_buf[i] = unit;
    }
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter_w.as_ptr();
    ofn.nFilterIndex = 1;
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.lpstrDefExt = def_ext_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    ofn.Flags = if save {
        OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR
    } else {
        OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR
    };
    let ok = unsafe { if save { GetSaveFileNameW(&mut ofn) } else { GetOpenFileNameW(&mut ofn) } };
    if com_hr >= 0 {
        unsafe {
            CoUninitialize();
        }
    }
    if ok == 0 {
        return None;
    }
    let len = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..len]).trim().to_string();
    (!path.is_empty()).then_some(path)
}

/// Shows one native open/save file dialog described by `spec`.
pub fn choose_file(spec: FileDialogSpec) -> Option<String> {
    #[cfg(windows)]
    {
        win32_file_dialog(spec.title, spec.win_filter, spec.def_ext, spec.default_name, spec.save)
    }
    #[cfg(not(windows))]
    {
        let output = match file_chooser()? {
            "zenity" => {
                let mut args = vec!["--file-selection".to_string()];
                if spec.save {
                    args.push("--save".into());
                    args.push("--confirm-overwrite".into());
                }
                args.push(format!("--title={}", spec.title));
                if !spec.default_name.is_empty() {
                    args.push(format!("--filename={}", spec.default_name));
                }
                args.push(format!("--file-filter={}", spec.zenity_filter));
                if spec.zenity_filter != "All files | *" {
                    args.push("--file-filter=All files | *".into());
                }
                std::process::Command::new("zenity").args(&args).output()
            }
            _ => {
                let mode = if spec.save { "--getsavefilename" } else { "--getopenfilename" };
                let start = if spec.default_name.is_empty() { "." } else { spec.default_name };
                std::process::Command::new("kdialog")
                    .args(["--title", spec.title, mode, start, spec.kdialog_glob])
                    .output()
            }
        }
        .ok()?;
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (output.status.success() && !path.is_empty()).then_some(path)
    }
}

#[cfg(windows)]
fn win32_folder_dialog(title: &str) -> Option<String> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::core::{GUID, HRESULT, PCWSTR, PWSTR};
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows_sys::Win32::UI::Shell::{
        FileOpenDialog, FILEOPENDIALOGOPTIONS, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR,
        FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, SIGDN, SIGDN_FILESYSPATH,
    };

    const IID_IFILEDIALOG: GUID = GUID::from_u128(0x42f85136_db7e_439c_85f1_e4075d135fc8);

    #[repr(C)]
    struct ComObject {
        vtable: *const *const c_void,
    }

    unsafe fn vtable_fn(obj: *mut c_void, index: usize) -> *const c_void {
        let vtable = (*(obj as *const ComObject)).vtable;
        *vtable.add(index)
    }

    unsafe fn com_release(obj: *mut c_void) {
        if !obj.is_null() {
            let release = std::mem::transmute::<*const c_void, unsafe extern "system" fn(*mut c_void) -> u32>(
                vtable_fn(obj, 2),
            );
            release(obj);
        }
    }

    let com_hr = unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        )
    };

    let result = (|| -> Option<String> {
        let mut dialog: *mut c_void = null_mut();
        let hr = unsafe {
            CoCreateInstance(
                &FileOpenDialog,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IFILEDIALOG,
                &mut dialog,
            )
        };
        if hr < 0 || dialog.is_null() {
            return None;
        }

        let picked = (|| -> Option<String> {
            unsafe {
                // IFileDialog::GetOptions (vtable index 10) / SetOptions (index 9)
                let get_options = std::mem::transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*mut c_void, *mut FILEOPENDIALOGOPTIONS) -> HRESULT,
                >(vtable_fn(dialog, 10));
                let set_options = std::mem::transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*mut c_void, FILEOPENDIALOGOPTIONS) -> HRESULT,
                >(vtable_fn(dialog, 9));
                let mut opts: FILEOPENDIALOGOPTIONS = 0;
                if get_options(dialog, &mut opts) < 0 {
                    return None;
                }
                opts |= FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
                if set_options(dialog, opts) < 0 {
                    return None;
                }

                // IFileDialog::SetTitle (vtable index 17)
                let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
                let set_title = std::mem::transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*mut c_void, PCWSTR) -> HRESULT,
                >(vtable_fn(dialog, 17));
                let _ = set_title(dialog, title_w.as_ptr());

                // IModalWindow::Show (vtable index 3)
                let show = std::mem::transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*mut c_void, HWND) -> HRESULT,
                >(vtable_fn(dialog, 3));
                if show(dialog, null_mut()) < 0 {
                    return None;
                }

                // IFileDialog::GetResult (vtable index 20)
                let get_result = std::mem::transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
                >(vtable_fn(dialog, 20));
                let mut item: *mut c_void = null_mut();
                if get_result(dialog, &mut item) < 0 || item.is_null() {
                    return None;
                }

                // IShellItem::GetDisplayName (vtable index 5)
                let get_name = std::mem::transmute::<
                    *const c_void,
                    unsafe extern "system" fn(*mut c_void, SIGDN, *mut PWSTR) -> HRESULT,
                >(vtable_fn(item, 5));
                let mut psz: PWSTR = null_mut();
                let hr_name = get_name(item, SIGDN_FILESYSPATH, &mut psz);
                com_release(item);
                if hr_name < 0 || psz.is_null() {
                    return None;
                }

                let mut len = 0usize;
                while *psz.add(len) != 0 {
                    len += 1;
                }
                let path = String::from_utf16_lossy(std::slice::from_raw_parts(psz, len))
                    .trim()
                    .to_string();
                CoTaskMemFree(psz as *const c_void);
                (!path.is_empty()).then_some(path)
            }
        })();

        unsafe { com_release(dialog) };
        picked
    })();

    if com_hr >= 0 {
        unsafe { CoUninitialize() };
    }
    result
}

/// Shows one native folder picker dialog.
pub fn choose_folder(title: &str) -> Option<String> {
    #[cfg(windows)]
    {
        win32_folder_dialog(title)
    }
    #[cfg(not(windows))]
    {
        let output = match file_chooser()? {
            "zenity" => std::process::Command::new("zenity")
                .args(["--file-selection", "--directory", &format!("--title={title}")])
                .output(),
            _ => std::process::Command::new("kdialog")
                .args(["--title", title, "--getexistingdirectory", "."])
                .output(),
        }
        .ok()?;
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        (output.status.success() && !path.is_empty()).then_some(path)
    }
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

        assert!(validate_dropped_zip_path(tmp.path()).unwrap_err().contains("not a folder"));
    }
}
