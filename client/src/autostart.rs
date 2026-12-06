//! Optional login autostart via `auto-launch` (`HKCU\...\Run` on Windows,
//! XDG autostart `.desktop` on Linux, LaunchAgent on macOS).

use std::path::Path;

use anyhow::{Context, Result};
use auto_launch::{AutoLaunch, AutoLaunchBuilder};

#[cfg(windows)]
const APP_NAME: &str = "AddOnMe";
#[cfg(not(windows))]
const APP_NAME: &str = "add-on-me";

pub fn is_supported() -> bool {
    AutoLaunch::is_support()
}

fn build_auto_launch(exe: &Path) -> Result<AutoLaunch> {
    let raw = exe
        .to_str()
        .context("executable path is not valid UTF-8")?;
    if raw.chars().any(char::is_control) {
        anyhow::bail!("refusing to register autostart for executable path containing control characters");
    }
    let mut builder = AutoLaunchBuilder::new();
    builder
        .set_app_name(APP_NAME)
        .set_app_path(raw)
        .set_args(&["--tray"]);
    #[cfg(windows)]
    builder.set_windows_enable_mode(auto_launch::WindowsEnableMode::CurrentUser);
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    builder.set_linux_launch_mode(auto_launch::LinuxLaunchMode::XdgAutostart);
    #[cfg(target_os = "macos")]
    builder.set_macos_launch_mode(auto_launch::MacOSLaunchMode::LaunchAgent);
    builder
        .build()
        .map_err(|e| anyhow::anyhow!("configuring autostart: {e}"))
}

pub fn is_enabled() -> bool {
    if !is_supported() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(auto) = build_auto_launch(&exe) else {
        return false;
    };
    auto.is_enabled().unwrap_or(false)
}

pub fn set_enabled(enable: bool) -> Result<()> {
    let exe = std::env::current_exe().context("locating the running executable")?;
    set_enabled_for_exe(&exe, enable)
}

pub fn set_enabled_for_exe(exe: &Path, enable: bool) -> Result<()> {
    if !is_supported() {
        anyhow::bail!("starting at login is not supported on this operating system");
    }
    let auto = build_auto_launch(exe)?;
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(home) = dirs::home_dir() {
        let config_dir = home.join(".config");
        let autostart_dir = config_dir.join("autostart");
        let desktop = autostart_dir.join(format!("{APP_NAME}.desktop"));
        for candidate in [&config_dir, &autostart_dir, &desktop] {
            if let Ok(meta) = std::fs::symlink_metadata(candidate) {
                if meta.file_type().is_symlink() {
                    anyhow::bail!(
                        "refusing to write autostart through symlinked path {}",
                        candidate.display()
                    );
                }
            }
        }
    }
    if enable {
        auto.enable()
            .map_err(|e| anyhow::anyhow!("enabling login autostart: {e}"))?;
    } else if auto.is_enabled().unwrap_or(false) {
        auto.disable()
            .map_err(|e| anyhow::anyhow!("disabling login autostart: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_autostart_with_tray_flag_and_rejects_control_chars() {
        let auto = build_auto_launch(Path::new("/opt/my apps/add-on-me")).unwrap();
        assert_eq!(auto.get_app_name(), APP_NAME);
        assert_eq!(auto.get_app_path(), "/opt/my apps/add-on-me");
        assert_eq!(auto.get_args(), &["--tray".to_string()]);
        assert!(set_enabled_for_exe(Path::new("/opt/bad\nExec=evil"), true).is_err());
    }
}
