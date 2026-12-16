//! System tray icon and menu (Linux StatusNotifierItem with X11 XEmbed fallback, Win32 `Shell_NotifyIconW`, no-op elsewhere).

#[cfg(target_os = "linux")]
mod sni;
#[cfg(windows)]
mod windows;
#[cfg(target_os = "linux")]
mod x11;

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// What the user did with the tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    CheckNow,
    Quit,
}

#[cfg(any(target_os = "linux", windows))]
const MENU_ITEMS: [(&str, TrayEvent); 3] = [
    ("Open add on me", TrayEvent::Open),
    ("Check for updates now", TrayEvent::CheckNow),
    ("Quit", TrayEvent::Quit),
];

/// Handle to the tray thread.
pub struct Tray {
    available: Arc<AtomicBool>,
    #[cfg(windows)]
    shutdown: Option<windows::Shutdown>,
}

impl Tray {
    /// No-op tray handle for `--preview` mode and headless tests (avoids spawning an OS tray icon).
    pub fn noop() -> Tray {
        Tray {
            available: Arc::new(AtomicBool::new(false)),
            #[cfg(windows)]
            shutdown: None,
        }
    }

    /// True once docked in a system tray (otherwise closing the window quits).
    pub fn available(&self) -> bool {
        self.available.load(Ordering::Relaxed)
    }

    /// Best-effort OS tray/desktop notification (`Shell_NotifyIconW` / `org.freedesktop.Notifications`).
    pub fn notify(&self, title: &str, body: &str) {
        if title.trim().is_empty() && body.trim().is_empty() {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            linux_notify(title, body);
        }
        #[cfg(windows)]
        {
            if let Some(handle) = &self.shutdown {
                handle.notify(title, body);
            }
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = (title, body);
        }
    }
}

/// Copies `text` as null-terminated UTF-16 into `dst` without splitting surrogate pairs.
#[cfg(any(windows, test))]
fn copy_wide_truncated(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_units = dst.len() - 1;
    let mut pos = 0;
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        let units = ch.encode_utf16(&mut buf);
        if pos + units.len() > max_units {
            break;
        }
        dst[pos..pos + units.len()].copy_from_slice(units);
        pos += units.len();
    }
    dst[pos] = 0;
}

#[cfg(windows)]
impl Drop for Tray {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            shutdown.stop();
        }
    }
}

/// Starts the tray thread with icon `accent` (`0xRRGGBB`).
pub fn start(accent: u32, on_event: impl Fn(TrayEvent) + Send + Sync + 'static) -> Tray {
    let available = Arc::new(AtomicBool::new(false));

    #[cfg(target_os = "linux")]
    linux_spawn(accent, available.clone(), Arc::new(on_event));

    #[cfg(windows)]
    let shutdown = Some(windows::spawn(accent, available.clone(), Arc::new(on_event)));

    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = (accent, on_event);

    Tray {
        available,
        #[cfg(windows)]
        shutdown,
    }
}

/// Pre-rendered square program icons in network-byte-order ARGB32 (`[A, R, G, B]` per pixel).
#[cfg(any(target_os = "linux", test))]
const APP_ICON_24_ARGB: &[u8] = include_bytes!("../../assets/icon_24.argb");
#[cfg(any(windows, test))]
const APP_ICON_32_ARGB: &[u8] = include_bytes!("../../assets/icon_32.argb");
#[cfg(any(target_os = "linux", test))]
const APP_ICON_48_ARGB: &[u8] = include_bytes!("../../assets/icon_48.argb");

/// Returns the embedded square program icon in ARGB32 (`[A, R, G, B]` per pixel).
#[cfg(any(target_os = "linux", windows, test))]
fn app_icon_argb32(size: usize) -> Vec<u8> {
    match size {
        #[cfg(any(target_os = "linux", test))]
        24 => APP_ICON_24_ARGB.to_vec(),
        #[cfg(any(windows, test))]
        32 => APP_ICON_32_ARGB.to_vec(),
        #[cfg(any(target_os = "linux", test))]
        48 => APP_ICON_48_ARGB.to_vec(),
        _ => unreachable!("unsupported tray icon size {size}"),
    }
}

#[cfg(target_os = "linux")]
fn linux_notify(title: &str, body: &str) {
    let title = title.to_string();
    let body = body.to_string();
    let _ = std::thread::Builder::new().name("tray-notify".into()).spawn(move || {
        use std::collections::HashMap;
        let Ok(conn) = zbus::blocking::Connection::session() else {
            return;
        };
        let actions: Vec<&str> = Vec::new();
        let hints: HashMap<&str, zbus::zvariant::Value<'_>> = HashMap::new();
        let _ = conn.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                "add on me",
                0u32,
                "add-on-me",
                title.as_str(),
                body.as_str(),
                actions,
                hints,
                5000i32,
            ),
        );
    });
}

#[cfg(target_os = "linux")]
fn linux_spawn(accent: u32, available: Arc<AtomicBool>, on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>) {
    std::thread::Builder::new()
        .name("tray".into())
        .spawn(move || {
            let debug = std::env::var_os("ADDON_MANAGER_DEBUG").is_some();
            // Keep trying: the panel/watcher may start after us, or restart.
            loop {
                // 1. Prefer StatusNotifierItem over D-Bus (works on Wayland
                //    compositors like KDE, GNOME+AppIndicator, Waybar, COSMIC,
                //    and modern X11 panels).
                match sni::run(accent, &available, &on_event) {
                    Ok(()) => {}
                    Err(e) => {
                        if debug {
                            crate::diagnostics::log_line(
                                "INFO",
                                &format!("sni tray unavailable ({e:#}), trying X11 fallback"),
                            );
                        }
                        // 2. Fall back to X11 XEmbed tray for minimal X11 panels.
                        match x11::TrayIcon::new(accent) {
                            Ok(mut icon) => {
                                available.store(true, Ordering::Relaxed);
                                let result = icon.run(on_event.as_ref());
                                available.store(false, Ordering::Relaxed);
                                if let Err(e) = result {
                                    crate::diagnostics::log_line("WARN", &format!("tray icon stopped: {e:#}"));
                                }
                            }
                            Err(xe) if debug => {
                                crate::diagnostics::log_line("INFO", &format!("no X11 system tray either: {xe:#}"));
                            }
                            Err(_) => {}
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
        })
        .expect("spawning the tray thread");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_tray_icons_are_valid_argb32() {
        for size in [24usize, 32, 48] {
            let bytes = app_icon_argb32(size);
            assert_eq!(bytes.len(), size * size * 4);
            assert_eq!(bytes[0], 0);
            let mid = ((size / 2) * size + (size / 2)) * 4;
            assert!(bytes[mid] > 200, "centre pixel should be opaque for size {size}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sni_menu_layout_matches_items() {
        let (rev, (id, props, children)) = sni::build_menu_layout(0);
        assert_eq!(rev, 1);
        assert_eq!(id, 0);
        assert!(props.contains_key("children-display"));
        assert_eq!(children.len(), MENU_ITEMS.len());
    }

    #[test]
    fn wide_notification_truncation_preserves_utf16_boundaries() {
        let mut buf = [0xFFFFu16; 6]; // holds at most 5 UTF-16 units + null
        copy_wide_truncated(&mut buf, "hello world");
        assert_eq!(String::from_utf16_lossy(&buf[..5]), "hello");
        assert_eq!(buf[5], 0);

        copy_wide_truncated(&mut buf, "abcd🚀z");
        assert_eq!(String::from_utf16_lossy(&buf[..4]), "abcd");
        assert_eq!(buf[4], 0);
        assert_eq!(buf[5], 0);
    }
}
