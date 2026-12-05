//! Optional login autostart (`HKCU\...\Run` on Windows, XDG autostart `.desktop` on Linux).

use std::path::Path;

use anyhow::{Context, Result};

pub fn is_supported() -> bool {
    cfg!(any(windows, target_os = "linux"))
}

pub fn is_enabled() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_enabled()
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::is_enabled()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

pub fn set_enabled(enable: bool) -> Result<()> {
    let exe = std::env::current_exe().context("locating the running executable")?;
    set_enabled_for_exe(&exe, enable)
}

pub fn set_enabled_for_exe(exe: &Path, enable: bool) -> Result<()> {
    if enable {
        let raw = exe.to_string_lossy();
        if raw.chars().any(char::is_control) {
            anyhow::bail!("refusing to register autostart for executable path containing control characters");
        }
    }
    #[cfg(windows)]
    {
        windows_impl::set_enabled(exe, enable)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::set_enabled(exe, enable)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (exe, enable);
        anyhow::bail!("starting at login is not supported on this operating system")
    }
}

/// Formats the command line stored in the Windows Run key or `.desktop` file.
pub fn autostart_command(exe: &Path) -> String {
    let raw: String = exe
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if cfg!(windows) {
        // Windows Run values do not backslash-escape backslashes.
        format!("\"{}\" --tray", raw.replace('"', ""))
    } else {
        // Two-level XDG Desktop Entry escaping: keyfile string unescaping runs before `Exec=`
        // double-quote unescaping, so backslashes must be escaped twice (`\\` -> `\\\\`, etc.).
        let mut escaped = String::with_capacity(raw.len());
        for ch in raw.chars() {
            match ch {
                '\\' => escaped.push_str("\\\\\\\\"),
                '"' => escaped.push_str("\\\\\""),
                '$' => escaped.push_str("\\\\$"),
                '`' => escaped.push_str("\\\\`"),
                '%' => escaped.push_str("%%"),
                other => escaped.push(other),
            }
        }
        format!("\"{escaped}\" --tray")
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::{path::Path, ptr::null_mut};

    use anyhow::{bail, Result};
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegCreateKeyExW,
            RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        },
    };

    const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "AddOnMe";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn is_enabled() -> bool {
        let subkey = wide(RUN_SUBKEY);
        let value = wide(VALUE_NAME);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return false;
        }
        let mut typ: u32 = 0;
        let mut size: u32 = 0;
        let q = unsafe { RegQueryValueExW(hkey, value.as_ptr(), null_mut(), &mut typ, null_mut(), &mut size) };
        unsafe {
            RegCloseKey(hkey);
        }
        q == ERROR_SUCCESS && size > 2
    }

    pub fn set_enabled(exe: &Path, enable: bool) -> Result<()> {
        let subkey = wide(RUN_SUBKEY);
        let value = wide(VALUE_NAME);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                null_mut(),
                0,
                KEY_SET_VALUE,
                null_mut(),
                &mut hkey,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            bail!("could not open the Windows startup registry key (error {rc})");
        }
        let result = if enable {
            let cmd = super::autostart_command(exe);
            let data = wide(&cmd);
            let bytes = (data.len() * std::mem::size_of::<u16>()) as u32;
            let rc = unsafe {
                RegSetValueExW(
                    hkey,
                    value.as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr().cast::<u8>(),
                    bytes,
                )
            };
            if rc != ERROR_SUCCESS {
                Err(anyhow::anyhow!(
                    "could not write the Windows startup entry (error {rc})"
                ))
            } else {
                Ok(())
            }
        } else {
            let rc = unsafe { RegDeleteValueW(hkey, value.as_ptr()) };
            if rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND {
                Err(anyhow::anyhow!(
                    "could not remove the Windows startup entry (error {rc})"
                ))
            } else {
                Ok(())
            }
        };
        unsafe {
            RegCloseKey(hkey);
        }
        result
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result};

    fn desktop_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("autostart").join("add-on-me.desktop"))
    }

    pub fn is_enabled() -> bool {
        desktop_path().is_some_and(|p| p.is_file())
    }

    pub fn desktop_contents(exe: &Path) -> String {
        let exec = super::autostart_command(exe);
        format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=add on me\n\
             Comment=Addon manager for ArcheAge Classic\n\
             Exec={exec}\n\
             Terminal=false\n\
             X-GNOME-Autostart-enabled=true\n"
        )
    }

    pub fn set_enabled(exe: &Path, enable: bool) -> Result<()> {
        use std::io::Write;
        let path = desktop_path().context("could not find your ~/.config/autostart directory")?;
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                anyhow::bail!("refusing to overwrite symlinked autostart entry {}", path.display());
            }
        }
        if enable {
            let parent = path
                .parent()
                .context("autostart entry has no parent directory")?;
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
            let mut tmp = tempfile::Builder::new()
                .prefix(".add-on-me-autostart-")
                .tempfile_in(parent)
                .with_context(|| format!("creating temp autostart file in {}", parent.display()))?;
            tmp.write_all(desktop_contents(exe).as_bytes())
                .with_context(|| format!("writing {}", path.display()))?;
            tmp.as_file()
                .sync_all()
                .with_context(|| format!("syncing {}", path.display()))?;
            tmp.persist(&path)
                .map_err(|e| e.error)
                .with_context(|| format!("saving {}", path.display()))?;
        } else if path.exists() {
            std::fs::remove_file(&path)
                .with_context(|| format!("removing {}", path.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_autostart_command_with_tray_flag() {
        let cmd = autostart_command(Path::new("/opt/my apps/add-on-me"));
        assert!(cmd.ends_with(" --tray"));
        assert!(cmd.contains("add-on-me"));
        #[cfg(not(windows))]
        {
            let tricky = autostart_command(Path::new("/opt/100% $HOME `id`/add-on-me"));
            assert!(tricky.contains("100%%"));
            assert!(tricky.contains("\\\\$HOME"));
            assert!(tricky.contains("\\\\`id\\\\`"));
        }
        assert!(set_enabled_for_exe(Path::new("/opt/bad\nExec=evil"), true).is_err());
    }
}
