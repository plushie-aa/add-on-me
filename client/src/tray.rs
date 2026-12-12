//! System tray icon and menu (Linux StatusNotifierItem with X11 XEmbed fallback, Win32 `Shell_NotifyIconW`, no-op elsewhere).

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
    /// The icon appeared in (true) or left (false) a system tray.
    Available(bool),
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
    shutdown: Option<win::Shutdown>,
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
            linux::notify(title, body);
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
    linux::spawn(accent, available.clone(), Arc::new(on_event));

    #[cfg(windows)]
    let shutdown = Some(win::spawn(accent, available.clone(), Arc::new(on_event)));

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
const APP_ICON_24_ARGB: &[u8] = include_bytes!("../assets/icon_24.argb");
#[cfg(any(windows, test))]
const APP_ICON_32_ARGB: &[u8] = include_bytes!("../assets/icon_32.argb");
#[cfg(any(target_os = "linux", test))]
const APP_ICON_48_ARGB: &[u8] = include_bytes!("../assets/icon_48.argb");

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
mod linux {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        thread,
        time::Duration,
    };

    use super::TrayEvent;

    pub(super) fn notify(title: &str, body: &str) {
        let title = title.to_string();
        let body = body.to_string();
        let _ = thread::Builder::new().name("tray-notify".into()).spawn(move || {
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

    pub(super) fn spawn(accent: u32, available: Arc<AtomicBool>, on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>) {
        thread::Builder::new()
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
                                eprintln!("sni tray unavailable ({e:#}), trying X11 fallback");
                            }
                            // 2. Fall back to X11 XEmbed tray for minimal X11 panels.
                            match x11::TrayIcon::new(accent) {
                                Ok(mut icon) => {
                                    available.store(true, Ordering::Relaxed);
                                    on_event(TrayEvent::Available(true));
                                    let result = icon.run(on_event.as_ref());
                                    available.store(false, Ordering::Relaxed);
                                    on_event(TrayEvent::Available(false));
                                    if let Err(e) = result {
                                        eprintln!("tray icon stopped: {e:#}");
                                    }
                                }
                                Err(xe) if debug => {
                                    eprintln!("no X11 system tray either: {xe:#}");
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    thread::sleep(Duration::from_secs(5));
                }
            })
            .expect("spawning the tray thread");
    }

    mod sni {
        use std::{
            collections::HashMap,
            sync::{
                atomic::{AtomicBool, AtomicU32, Ordering},
                Arc,
            },
            thread,
            time::Duration,
        };

        use anyhow::{bail, Context, Result};
        use zbus::{
            blocking::{fdo::DBusProxy, Connection, Proxy},
            interface,
            zvariant::{OwnedObjectPath, OwnedValue, Value},
        };

        use super::super::{app_icon_argb32, TrayEvent, MENU_ITEMS};

        static ITEM_COUNTER: AtomicU32 = AtomicU32::new(1);

        const WATCHER_NAME: &str = "org.kde.StatusNotifierWatcher";
        const WATCHER_PATH: &str = "/StatusNotifierWatcher";
        const ITEM_PATH: &str = "/StatusNotifierItem";
        const MENU_PATH: &str = "/MenuBar";

        type SniPixmap = (i32, i32, Vec<u8>);
        type SniToolTip = (String, Vec<SniPixmap>, String, String);
        type DbusMenuNode = (i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

        struct StatusNotifierItem {
            pixmaps: Vec<SniPixmap>,
            on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
        }

        #[interface(name = "org.kde.StatusNotifierItem")]
        impl StatusNotifierItem {
            #[zbus(property)]
            fn category(&self) -> &'static str {
                "ApplicationStatus"
            }

            #[zbus(property)]
            fn id(&self) -> &'static str {
                "add-on-me"
            }

            #[zbus(property)]
            fn title(&self) -> &'static str {
                "add on me"
            }

            #[zbus(property)]
            fn status(&self) -> &'static str {
                "Active"
            }

            #[zbus(property)]
            fn window_id(&self) -> u32 {
                0
            }

            #[zbus(property)]
            fn icon_name(&self) -> &'static str {
                ""
            }

            #[zbus(property)]
            fn icon_pixmap(&self) -> Vec<SniPixmap> {
                self.pixmaps.clone()
            }

            #[zbus(property)]
            fn overlay_icon_name(&self) -> &'static str {
                ""
            }

            #[zbus(property)]
            fn overlay_icon_pixmap(&self) -> Vec<SniPixmap> {
                Vec::new()
            }

            #[zbus(property)]
            fn attention_icon_name(&self) -> &'static str {
                ""
            }

            #[zbus(property)]
            fn attention_icon_pixmap(&self) -> Vec<SniPixmap> {
                Vec::new()
            }

            #[zbus(property)]
            fn tool_tip(&self) -> SniToolTip {
                (String::new(), Vec::new(), "add on me".into(), String::new())
            }

            #[zbus(property)]
            fn item_is_menu(&self) -> bool {
                false
            }

            #[zbus(property)]
            fn menu(&self) -> OwnedObjectPath {
                OwnedObjectPath::try_from(MENU_PATH).expect("valid menu object path")
            }

            fn activate(&self, _x: i32, _y: i32) {
                (self.on_event)(TrayEvent::Open);
            }

            fn secondary_activate(&self, _x: i32, _y: i32) {
                (self.on_event)(TrayEvent::Open);
            }

            fn context_menu(&self, _x: i32, _y: i32) {}

            fn scroll(&self, _delta: i32, _orientation: &str) {}
        }

        struct DbusMenu {
            on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
        }

        pub(super) fn menu_item_props(id: i32) -> HashMap<String, OwnedValue> {
            let mut props = HashMap::new();
            if id == 0 {
                props.insert(
                    "children-display".to_string(),
                    Value::from("submenu").try_to_owned().expect("owned value"),
                );
            } else if let Some((label, _)) = id
                .checked_sub(1)
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| MENU_ITEMS.get(i))
            {
                props.insert(
                    "label".to_string(),
                    Value::from(*label).try_to_owned().expect("owned value"),
                );
                props.insert("enabled".to_string(), OwnedValue::from(true));
                props.insert("visible".to_string(), OwnedValue::from(true));
            }
            props
        }

        pub(super) fn build_menu_layout(parent_id: i32) -> (u32, DbusMenuNode) {
            if parent_id != 0 {
                return (1, (parent_id, menu_item_props(parent_id), Vec::new()));
            }
            let children: Vec<OwnedValue> = (1..=MENU_ITEMS.len() as i32)
                .map(|id| {
                    let props = menu_item_props(id);
                    Value::from((id, props, Vec::<OwnedValue>::new()))
                        .try_to_owned()
                        .expect("owned menu item")
                })
                .collect();
            (1, (0, menu_item_props(0), children))
        }

        #[interface(name = "com.canonical.dbusmenu")]
        impl DbusMenu {
            #[zbus(property)]
            fn version(&self) -> u32 {
                3
            }

            #[zbus(property)]
            fn text_direction(&self) -> &'static str {
                "ltr"
            }

            #[zbus(property)]
            fn status(&self) -> &'static str {
                "normal"
            }

            #[zbus(property)]
            fn icon_theme_path(&self) -> Vec<String> {
                Vec::new()
            }

            fn get_layout(
                &self,
                parent_id: i32,
                _recursion_depth: i32,
                _property_names: Vec<String>,
            ) -> (u32, DbusMenuNode) {
                build_menu_layout(parent_id)
            }

            fn get_group_properties(
                &self,
                ids: Vec<i32>,
                _property_names: Vec<String>,
            ) -> Vec<(i32, HashMap<String, OwnedValue>)> {
                ids.into_iter().map(|id| (id, menu_item_props(id))).collect()
            }

            fn get_property(&self, id: i32, name: &str) -> zbus::fdo::Result<OwnedValue> {
                menu_item_props(id)
                    .remove(name)
                    .ok_or_else(|| zbus::fdo::Error::Failed(format!("unknown property {name} on item {id}")))
            }

            fn event(&self, id: i32, event_id: &str, _data: OwnedValue, _timestamp: u32) {
                if event_id == "clicked" {
                    if let Some((_, ev)) = id
                        .checked_sub(1)
                        .and_then(|i| usize::try_from(i).ok())
                        .and_then(|i| MENU_ITEMS.get(i))
                    {
                        (self.on_event)(*ev);
                    }
                }
            }

            fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
                for (id, event_id, _, _) in events {
                    if event_id == "clicked" {
                        if let Some((_, ev)) = id
                            .checked_sub(1)
                            .and_then(|i| usize::try_from(i).ok())
                            .and_then(|i| MENU_ITEMS.get(i))
                        {
                            (self.on_event)(*ev);
                        }
                    }
                }
                Vec::new()
            }

            fn about_to_show(&self, _id: i32) -> bool {
                false
            }

            fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
                (Vec::new(), Vec::new())
            }
        }

        pub(super) fn run(
            _accent: u32,
            available: &AtomicBool,
            on_event: &Arc<dyn Fn(TrayEvent) + Send + Sync>,
        ) -> Result<()> {
            let conn = Connection::session().context("connecting to session D-Bus")?;
            let dbus = DBusProxy::new(&conn).context("creating DBus proxy")?;
            let watcher_bus_name = zbus::names::BusName::try_from(WATCHER_NAME)?;
            let initial_owner = dbus
                .get_name_owner(watcher_bus_name.clone())
                .context("StatusNotifierWatcher is not running")?;

            let service_name = format!(
                "org.kde.StatusNotifierItem-{}-{}",
                std::process::id(),
                ITEM_COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            conn.request_name(service_name.as_str())
                .with_context(|| format!("requesting D-Bus name {service_name}"))?;

            let pixmaps = vec![(24, 24, app_icon_argb32(24)), (48, 48, app_icon_argb32(48))];
            conn.object_server()
                .at(
                    ITEM_PATH,
                    StatusNotifierItem {
                        pixmaps,
                        on_event: on_event.clone(),
                    },
                )
                .context("exporting StatusNotifierItem")?;
            conn.object_server()
                .at(
                    MENU_PATH,
                    DbusMenu {
                        on_event: on_event.clone(),
                    },
                )
                .context("exporting DBusMenu")?;

            let watcher = Proxy::new(&conn, WATCHER_NAME, WATCHER_PATH, WATCHER_NAME)
                .context("creating StatusNotifierWatcher proxy")?;
            let _: () = watcher
                .call("RegisterStatusNotifierItem", &(service_name.as_str(),))
                .context("registering StatusNotifierItem")?;

            available.store(true, Ordering::Relaxed);
            on_event(TrayEvent::Available(true));

            // Keep the connection alive while the watcher stays up. `zbus`'s
            // internal thread dispatches Activate / DBusMenu calls immediately.
            loop {
                thread::sleep(Duration::from_secs(3));
                match dbus.get_name_owner(watcher_bus_name.clone()) {
                    Ok(owner) if owner == initial_owner => {}
                    _ => {
                        available.store(false, Ordering::Relaxed);
                        on_event(TrayEvent::Available(false));
                        bail!("StatusNotifierWatcher went away or restarted");
                    }
                }
            }
        }
    }

    mod x11 {
        use anyhow::{Context, Result};
        use x11rb::{
            connection::Connection,
            protocol::{
                xproto::{
                    AtomEnum, ButtonPressEvent, ButtonReleaseEvent, ClientMessageData, ClientMessageEvent,
                    ColormapAlloc, ConfigureNotifyEvent, ConnectionExt, CreateGCAux, CreateWindowAux, EventMask,
                    ExposeEvent, Gcontext, GrabMode, MotionNotifyEvent, PropMode, Screen, Window, WindowClass,
                    CLIENT_MESSAGE_EVENT,
                },
                Event,
            },
            rust_connection::RustConnection,
            wrapper::ConnectionExt as _,
            COPY_DEPTH_FROM_PARENT, COPY_FROM_PARENT, CURRENT_TIME,
        };

        use super::super::{app_icon_argb32, TrayEvent, MENU_ITEMS};

        const MENU_WIDTH: u16 = 240;
        const MENU_ROW: u16 = 26;

        pub(super) struct TrayIcon {
            conn: RustConnection,
            screen: Screen,
            window: Window,
            gc: Gcontext,
            depth: u8,
            width: u16,
            height: u16,
            accent: u32,
            /// Bits set on every colour for a 32-bit (translucent) tray visual.
            alpha: u32,
            menu: Option<Menu>,
        }

        struct Menu {
            window: Window,
            gc: Gcontext,
            font: Option<x11rb::protocol::xproto::Font>,
            highlighted: Option<usize>,
            /// False until the pointer moved or a button was pressed after opening,
            /// so the release of the click that opened the menu doesn't choose.
            armed: bool,
        }

        impl TrayIcon {
            pub(super) fn new(accent: u32) -> Result<Self> {
                let (conn, screen_num) = x11rb::connect(None).context("connecting to the X display")?;
                let screen = conn.setup().roots[screen_num].clone();
                let atom = |name: &str| -> Result<u32> { Ok(conn.intern_atom(false, name.as_bytes())?.reply()?.atom) };
                let selection = atom(&format!("_NET_SYSTEM_TRAY_S{screen_num}"))?;
                let tray_opcode = atom("_NET_SYSTEM_TRAY_OPCODE")?;
                let xembed_info = atom("_XEMBED_INFO")?;
                let tray_visual = atom("_NET_SYSTEM_TRAY_VISUAL")?;

                let owner = conn.get_selection_owner(selection)?.reply()?.owner;
                if owner == x11rb::NONE {
                    anyhow::bail!("no system tray on this display");
                }

                // The tray may ask for a translucent (32-bit) visual; otherwise we
                // inherit the parent's background.
                let wanted_visual = conn
                    .get_property(false, owner, tray_visual, AtomEnum::VISUALID, 0, 1)?
                    .reply()
                    .ok()
                    .and_then(|r| r.value32().and_then(|mut v| v.next()));
                let (create_depth, actual_depth, visual, alpha, aux) =
                    match wanted_visual.and_then(|v| visual_depth(&screen, v).map(|d| (v, d))) {
                        Some((visual, 32)) => {
                            let colormap = conn.generate_id()?;
                            conn.create_colormap(ColormapAlloc::NONE, colormap, screen.root, visual)?;
                            (
                                32,
                                32,
                                visual,
                                0xff00_0000,
                                CreateWindowAux::new()
                                    .background_pixel(0)
                                    .border_pixel(0)
                                    .colormap(colormap)
                                    .event_mask(icon_events()),
                            )
                        }
                        _ => (
                            COPY_DEPTH_FROM_PARENT,
                            screen.root_depth,
                            COPY_FROM_PARENT,
                            0,
                            CreateWindowAux::new()
                                .background_pixmap(x11rb::protocol::xproto::BackPixmap::PARENT_RELATIVE)
                                .event_mask(icon_events()),
                        ),
                    };
                let window = conn.generate_id()?;
                conn.create_window(
                    create_depth,
                    window,
                    screen.root,
                    0,
                    0,
                    24,
                    24,
                    0,
                    WindowClass::INPUT_OUTPUT,
                    visual,
                    &aux,
                )?;
                conn.change_property8(
                    PropMode::REPLACE,
                    window,
                    AtomEnum::WM_NAME,
                    AtomEnum::STRING,
                    b"add on me",
                )?;
                // XEmbed: version 0, and "please map me".
                conn.change_property32(PropMode::REPLACE, window, xembed_info, xembed_info, &[0, 1])?;

                let gc = conn.generate_id()?;
                let font = conn.generate_id()?;
                let mut have_font = false;
                for name in ["-*-helvetica-bold-r-normal-*-12-*", "9x15bold", "9x15", "fixed"] {
                    if conn.open_font(font, name.as_bytes())?.check().is_ok() {
                        have_font = true;
                        break;
                    }
                }
                let mut gc_aux = CreateGCAux::new().foreground(accent | alpha).graphics_exposures(0);
                if have_font {
                    gc_aux = gc_aux.font(font);
                }
                conn.create_gc(gc, window, &gc_aux)?;

                // Ask the tray to take the icon.
                let message = ClientMessageEvent {
                    response_type: CLIENT_MESSAGE_EVENT,
                    format: 32,
                    sequence: 0,
                    window: owner,
                    type_: tray_opcode,
                    data: ClientMessageData::from([CURRENT_TIME, 0 /* SYSTEM_TRAY_REQUEST_DOCK */, window, 0, 0]),
                };
                conn.send_event(false, owner, EventMask::NO_EVENT, message)?;
                conn.flush()?;

                Ok(TrayIcon {
                    conn,
                    screen,
                    window,
                    gc,
                    depth: actual_depth,
                    width: 24,
                    height: 24,
                    accent,
                    alpha,
                    menu: None,
                })
            }

            pub(super) fn run(&mut self, on_event: &(dyn Fn(TrayEvent) + Send + Sync)) -> Result<()> {
                loop {
                    let event = self.conn.wait_for_event()?;
                    match event {
                        Event::Expose(ExposeEvent { window, count: 0, .. }) if window == self.window => {
                            self.draw_icon()?
                        }
                        Event::Expose(ExposeEvent { window, count: 0, .. }) => {
                            if self.menu.as_ref().is_some_and(|m| m.window == window) {
                                self.draw_menu()?;
                            }
                        }
                        Event::ConfigureNotify(ConfigureNotifyEvent {
                            window, width, height, ..
                        }) if window == self.window => {
                            self.width = width.max(1);
                            self.height = height.max(1);
                        }
                        Event::ButtonPress(ButtonPressEvent {
                            event,
                            detail,
                            root_x,
                            root_y,
                            event_x,
                            event_y,
                            ..
                        }) => {
                            if let Some(menu) = &mut self.menu {
                                // While the menu is open the pointer is grabbed, so
                                // every press arrives relative to the menu window.
                                menu.armed = true;
                                if event != menu.window || item_at(event_x, event_y).is_none() {
                                    self.close_menu()?;
                                }
                            } else if event == self.window {
                                match detail {
                                    1 => on_event(TrayEvent::Open),
                                    3 => self.open_menu(root_x, root_y)?,
                                    _ => {}
                                }
                            }
                        }
                        Event::MotionNotify(MotionNotifyEvent {
                            event,
                            event_x,
                            event_y,
                            ..
                        }) => {
                            if let Some(menu) = &mut self.menu {
                                menu.armed = true;
                                if event == menu.window {
                                    let item = item_at(event_x, event_y);
                                    if item != menu.highlighted {
                                        menu.highlighted = item;
                                        self.draw_menu()?;
                                    }
                                }
                            }
                        }
                        Event::LeaveNotify(e) => {
                            if let Some(menu) = &mut self.menu {
                                if e.event == menu.window && menu.highlighted.is_some() {
                                    menu.highlighted = None;
                                    self.draw_menu()?;
                                }
                            }
                        }
                        Event::ButtonRelease(ButtonReleaseEvent {
                            event,
                            event_x,
                            event_y,
                            ..
                        }) => {
                            if let Some(menu) = &mut self.menu {
                                if !menu.armed {
                                    // The release of the right-click that opened the menu.
                                    menu.armed = true;
                                    continue;
                                }
                                let chosen = if event == menu.window {
                                    item_at(event_x, event_y)
                                } else {
                                    None
                                };
                                self.close_menu()?;
                                if let Some(i) = chosen {
                                    on_event(MENU_ITEMS[i].1);
                                }
                            }
                        }
                        // The tray went away (panel closed): start over.
                        Event::DestroyNotify(e) if e.window == self.window => {
                            anyhow::bail!("the tray removed the icon")
                        }
                        Event::ReparentNotify(e) if e.window == self.window && e.parent == self.screen.root => {
                            anyhow::bail!("the tray let go of the icon")
                        }
                        Event::Error(e) if std::env::var_os("ADDON_MANAGER_DEBUG").is_some() => {
                            eprintln!("tray: X error {e:?}");
                        }
                        Event::Error(_) => {}
                        _ => {}
                    }
                }
            }

            fn draw_icon(&self) -> Result<()> {
                let conn = &self.conn;
                let _ = (self.accent, self.alpha);
                const SRC: usize = 24;
                let argb = app_icon_argb32(SRC);
                let dst_size = (self.width.min(self.height) as usize).clamp(1, 64);
                let mut bgra = Vec::with_capacity(dst_size * dst_size * 4);
                for dy in 0..dst_size {
                    let sy = dy * SRC / dst_size;
                    for dx in 0..dst_size {
                        let sx = dx * SRC / dst_size;
                        let off = (sy * SRC + sx) * 4;
                        let (a, r, g, b) = (argb[off], argb[off + 1], argb[off + 2], argb[off + 3]);
                        if self.depth == 32 {
                            // Premultiplied BGRA for 32-bit X11 ARGB visuals.
                            let af = a as u16;
                            bgra.push(((b as u16 * af) / 255) as u8);
                            bgra.push(((g as u16 * af) / 255) as u8);
                            bgra.push(((r as u16 * af) / 255) as u8);
                            bgra.push(a);
                        } else {
                            // Composite onto dark panel background (#1f1f23) for 24-bit visuals.
                            let af = a as u16;
                            let inv = 255 - af;
                            bgra.push(((b as u16 * af + 0x23 * inv) / 255) as u8);
                            bgra.push(((g as u16 * af + 0x1f * inv) / 255) as u8);
                            bgra.push(((r as u16 * af + 0x1f * inv) / 255) as u8);
                            bgra.push(0xff);
                        }
                    }
                }
                let x = ((self.width as i16) - (dst_size as i16)) / 2;
                let y = ((self.height as i16) - (dst_size as i16)) / 2;
                conn.put_image(
                    x11rb::protocol::xproto::ImageFormat::Z_PIXMAP,
                    self.window,
                    self.gc,
                    dst_size as u16,
                    dst_size as u16,
                    x,
                    y,
                    0,
                    self.depth,
                    &bgra,
                )?;
                conn.flush()?;
                Ok(())
            }

            fn open_menu(&mut self, root_x: i16, root_y: i16) -> Result<()> {
                if self.menu.is_some() {
                    return Ok(());
                }
                let conn = &self.conn;
                let height = MENU_ROW * MENU_ITEMS.len() as u16;
                // Keep the menu on screen, above the pointer when it is near the bottom.
                let x = root_x
                    .min(self.screen.width_in_pixels as i16 - MENU_WIDTH as i16 - 2)
                    .max(0);
                let y = if root_y + height as i16 + 2 > self.screen.height_in_pixels as i16 {
                    (root_y - height as i16 - 2).max(0)
                } else {
                    root_y
                };
                let window = conn.generate_id()?;
                conn.create_window(
                    COPY_DEPTH_FROM_PARENT,
                    window,
                    self.screen.root,
                    x,
                    y,
                    MENU_WIDTH,
                    height,
                    1,
                    WindowClass::INPUT_OUTPUT,
                    COPY_FROM_PARENT,
                    &CreateWindowAux::new()
                        .override_redirect(1)
                        .background_pixel(0x2b2b2b)
                        .border_pixel(0x555555)
                        .save_under(1)
                        .event_mask(
                            EventMask::EXPOSURE
                                | EventMask::BUTTON_PRESS
                                | EventMask::BUTTON_RELEASE
                                | EventMask::POINTER_MOTION
                                | EventMask::LEAVE_WINDOW,
                        ),
                )?;
                let gc = conn.generate_id()?;
                let mut aux = CreateGCAux::new()
                    .foreground(0xe6e6e6)
                    .background(0x2b2b2b)
                    .graphics_exposures(0);
                let font = self.font_id()?;
                if let Some(f) = font {
                    aux = aux.font(f);
                }
                conn.create_gc(gc, window, &aux)?;
                conn.map_window(window)?;
                // Take the pointer so a click anywhere else closes the menu.
                conn.grab_pointer(
                    false,
                    window,
                    EventMask::BUTTON_PRESS
                        | EventMask::BUTTON_RELEASE
                        | EventMask::POINTER_MOTION
                        | EventMask::LEAVE_WINDOW,
                    GrabMode::ASYNC,
                    GrabMode::ASYNC,
                    x11rb::NONE,
                    x11rb::NONE,
                    CURRENT_TIME,
                )?
                .reply()?;
                conn.flush()?;
                self.menu = Some(Menu {
                    window,
                    gc,
                    font,
                    highlighted: None,
                    armed: false,
                });
                Ok(())
            }

            fn font_id(&self) -> Result<Option<x11rb::protocol::xproto::Font>> {
                let font = self.conn.generate_id()?;
                for name in ["-*-helvetica-medium-r-normal-*-12-*", "9x15", "fixed"] {
                    if self.conn.open_font(font, name.as_bytes())?.check().is_ok() {
                        return Ok(Some(font));
                    }
                }
                Ok(None)
            }

            fn close_menu(&mut self) -> Result<()> {
                if let Some(menu) = self.menu.take() {
                    self.conn.ungrab_pointer(CURRENT_TIME)?;
                    self.conn.destroy_window(menu.window)?;
                    self.conn.free_gc(menu.gc)?;
                    if let Some(font) = menu.font {
                        let _ = self.conn.close_font(font);
                    }
                    self.conn.flush()?;
                }
                Ok(())
            }

            fn draw_menu(&self) -> Result<()> {
                let Some(menu) = &self.menu else { return Ok(()) };
                let conn = &self.conn;
                let change = |color: u32| x11rb::protocol::xproto::ChangeGCAux::new().foreground(color);
                for (i, (label, _)) in MENU_ITEMS.iter().enumerate() {
                    let top = (i as u16 * MENU_ROW) as i16;
                    let bg = if menu.highlighted == Some(i) {
                        self.accent & 0xffffff
                    } else {
                        0x2b2b2b
                    };
                    conn.change_gc(menu.gc, &change(bg))?;
                    conn.poly_fill_rectangle(
                        menu.window,
                        menu.gc,
                        &[x11rb::protocol::xproto::Rectangle {
                            x: 0,
                            y: top,
                            width: MENU_WIDTH,
                            height: MENU_ROW,
                        }],
                    )?;
                    let fg = if menu.highlighted == Some(i) {
                        0x111111
                    } else {
                        0xe6e6e6
                    };
                    conn.change_gc(menu.gc, &change(fg))?;
                    conn.poly_text8(menu.window, menu.gc, 12, top + 17, &text_item(label.as_bytes()))?;
                }
                conn.flush()?;
                Ok(())
            }
        }

        fn icon_events() -> EventMask {
            EventMask::EXPOSURE | EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE | EventMask::STRUCTURE_NOTIFY
        }

        fn item_at(x: i16, y: i16) -> Option<usize> {
            if x < 0 || x >= MENU_WIDTH as i16 || y < 0 {
                return None;
            }
            let i = (y as u16 / MENU_ROW) as usize;
            (i < MENU_ITEMS.len()).then_some(i)
        }

        fn visual_depth(screen: &Screen, visual: u32) -> Option<u8> {
            screen
                .allowed_depths
                .iter()
                .find(|d| d.visuals.iter().any(|v| v.visual_id == visual))
                .map(|d| d.depth)
        }

        fn text_item(text: &[u8]) -> Vec<u8> {
            let mut item = Vec::with_capacity(text.len() + 2);
            item.push(text.len().min(254) as u8);
            item.push(0);
            item.extend_from_slice(&text[..text.len().min(254)]);
            item
        }
    }

    #[cfg(test)]
    pub(super) fn test_sni_layout() {
        let (rev, (id, props, children)) = sni::build_menu_layout(0);
        assert_eq!(rev, 1);
        assert_eq!(id, 0);
        assert!(props.contains_key("children-display"));
        assert_eq!(children.len(), super::MENU_ITEMS.len());
    }
}

#[cfg(windows)]
mod win {
    use std::{
        cell::RefCell,
        collections::VecDeque,
        ffi::c_void,
        mem::size_of,
        ptr::{null, null_mut},
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc, Mutex,
        },
        thread,
        time::Duration,
    };

    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        Graphics::Gdi::{
            CreateBitmap, CreateDIBSection, DeleteObject, GetDC, ReleaseDC, BITMAPV5HEADER, BI_BITFIELDS,
            DIB_RGB_COLORS,
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Shell::{
                Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
                NIM_MODIFY, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
                DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, PostMessageW, PostQuitMessage,
                RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, HICON,
                ICONINFO, MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, WM_APP,
                WM_CLOSE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
            },
        },
    };

    use super::{app_icon_argb32, copy_wide_truncated, TrayEvent, MENU_ITEMS};
    use crate::MutexExt;

    const WM_TRAYICON: u32 = WM_APP + 1;
    const WM_NOTIFY_BALLOON: u32 = WM_APP + 2;
    const TRAY_UID: u32 = 1;

    pub(super) struct Shutdown {
        hwnd: Arc<AtomicUsize>,
        closing: Arc<AtomicBool>,
        pending_notify: Arc<Mutex<VecDeque<(String, String)>>>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl Shutdown {
        pub(super) fn notify(&self, title: &str, body: &str) {
            if self.closing.load(Ordering::SeqCst) {
                return;
            }
            let h = self.hwnd.load(Ordering::SeqCst);
            if h == 0 {
                return;
            }
            {
                let mut q = self.pending_notify.lock_or_recover();
                if q.len() >= 16 {
                    q.pop_front();
                }
                q.push_back((title.to_string(), body.to_string()));
            }
            unsafe {
                PostMessageW(h as HWND, WM_NOTIFY_BALLOON, 0, 0);
            }
        }

        pub(super) fn stop(mut self) {
            self.closing.store(true, Ordering::SeqCst);
            let h = self.hwnd.load(Ordering::SeqCst);
            if h != 0 {
                unsafe {
                    PostMessageW(h as HWND, WM_CLOSE, 0, 0);
                }
            }
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    struct WinState {
        on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
        available: Arc<AtomicBool>,
        pending_notify: Arc<Mutex<VecDeque<(String, String)>>>,
        taskbar_created: u32,
        nid: NOTIFYICONDATAW,
        icon_added: bool,
    }

    thread_local! {
        static STATE: RefCell<Option<WinState>> = const { RefCell::new(None) };
    }

    pub(super) fn spawn(
        accent: u32,
        available: Arc<AtomicBool>,
        on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
    ) -> Shutdown {
        let hwnd = Arc::new(AtomicUsize::new(0));
        let closing = Arc::new(AtomicBool::new(false));
        let pending_notify: Arc<Mutex<VecDeque<(String, String)>>> = Arc::default();
        let hwnd_t = hwnd.clone();
        let closing_t = closing.clone();
        let notify_t = pending_notify.clone();
        let handle = thread::Builder::new()
            .name("tray".into())
            .spawn(move || unsafe {
                run_win_tray(accent, available, &hwnd_t, &closing_t, notify_t, on_event);
            })
            .expect("spawning the tray thread");
        Shutdown {
            hwnd,
            closing,
            pending_notify,
            handle: Some(handle),
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn create_tray_hicon() -> HICON {
        const SIZE: usize = 32;
        let argb = app_icon_argb32(SIZE);

        let mut header: BITMAPV5HEADER = std::mem::zeroed();
        header.bV5Size = size_of::<BITMAPV5HEADER>() as u32;
        header.bV5Width = SIZE as i32;
        header.bV5Height = -(SIZE as i32); // top-down DIB
        header.bV5Planes = 1;
        header.bV5BitCount = 32;
        header.bV5Compression = BI_BITFIELDS;
        header.bV5RedMask = 0x00ff_0000;
        header.bV5GreenMask = 0x0000_ff00;
        header.bV5BlueMask = 0x0000_00ff;
        header.bV5AlphaMask = 0xff00_0000;

        let hdc = GetDC(null_mut());
        let mut bits: *mut c_void = null_mut();
        let color_bmp = CreateDIBSection(
            hdc,
            &header as *const BITMAPV5HEADER as *const _,
            DIB_RGB_COLORS,
            &mut bits,
            null_mut(),
            0,
        );
        ReleaseDC(null_mut(), hdc);
        if color_bmp.is_null() || bits.is_null() {
            return null_mut();
        }

        // Write BGRA pixels into the DIB.
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, SIZE * SIZE * 4);
        for (&[a, r, g, b], out) in argb
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dst.as_chunks_mut::<4>().0.iter_mut())
        {
            *out = [b, g, r, a];
        }

        let mask_bmp = CreateBitmap(SIZE as i32, SIZE as i32, 1, 1, null());
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let hicon = CreateIconIndirect(&info);
        DeleteObject(color_bmp);
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp);
        }
        hicon
    }

    unsafe fn run_win_tray(
        _accent: u32,
        available: Arc<AtomicBool>,
        hwnd_slot: &AtomicUsize,
        closing: &AtomicBool,
        pending_notify: Arc<Mutex<VecDeque<(String, String)>>>,
        on_event: Arc<dyn Fn(TrayEvent) + Send + Sync>,
    ) {
        let hinstance = GetModuleHandleW(null());
        let class_name = wide("AddOnMeTrayWindow");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            return;
        }

        let hicon = create_tray_hicon();
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = hicon;
        let tip = wide("add on me");
        let len = tip.len().min(nid.szTip.len());
        nid.szTip[..len].copy_from_slice(&tip[..len]);

        let taskbar_created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        // Retry briefly at login when Explorer's taskbar is still starting up, and keep the
        // hidden message loop alive regardless so `TaskbarCreated` adds the icon as soon as it starts.
        let mut icon_added = false;
        for attempt in 0..5 {
            if closing.load(Ordering::SeqCst) {
                break;
            }
            if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
                icon_added = true;
                break;
            }
            if attempt < 4 {
                thread::sleep(Duration::from_millis(500));
            }
        }

        STATE.with(|s| {
            *s.borrow_mut() = Some(WinState {
                on_event: on_event.clone(),
                available: available.clone(),
                pending_notify,
                taskbar_created,
                nid,
                icon_added,
            });
        });
        hwnd_slot.store(hwnd as usize, Ordering::SeqCst);
        if icon_added {
            available.store(true, Ordering::Relaxed);
            on_event(TrayEvent::Available(true));
        }

        if !closing.load(Ordering::SeqCst) {
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        hwnd_slot.store(0, Ordering::SeqCst);
        let was_added = STATE.with(|s| s.borrow().as_ref().is_some_and(|st| st.icon_added));
        if was_added {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        if !hicon.is_null() {
            DestroyIcon(hicon);
        }
        available.store(false, Ordering::Relaxed);
        on_event(TrayEvent::Available(false));
        STATE.with(|s| *s.borrow_mut() = None);
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if msg == WM_CLOSE {
            DestroyWindow(hwnd);
            return 0;
        }
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        if msg == WM_NOTIFY_BALLOON {
            let payload = STATE.with(|s| {
                let borrow = s.borrow();
                let st = borrow.as_ref()?;
                if !st.icon_added {
                    return None;
                }
                let (title, body) = st.pending_notify.lock_or_recover().pop_front()?;
                Some((st.nid, title, body))
            });
            if let Some((mut nid, title, body)) = payload {
                nid.uFlags = NIF_INFO;
                nid.dwInfoFlags = NIIF_INFO;
                copy_wide_truncated(&mut nid.szInfoTitle, &title);
                copy_wide_truncated(&mut nid.szInfo, &body);
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
            return 0;
        }
        if msg == WM_TRAYICON {
            let mouse_msg = (lparam as u32) & 0xffff;
            if mouse_msg == WM_LBUTTONUP || mouse_msg == WM_LBUTTONDBLCLK || mouse_msg == NIN_BALLOONUSERCLICK {
                STATE.with(|s| {
                    if let Some(st) = s.borrow().as_ref() {
                        (st.on_event)(TrayEvent::Open);
                    }
                });
                return 0;
            }
            if mouse_msg == WM_RBUTTONUP {
                let menu = CreatePopupMenu();
                if !menu.is_null() {
                    for (idx, (label, _)) in MENU_ITEMS.iter().enumerate() {
                        let w = wide(label);
                        AppendMenuW(menu, MF_STRING, idx + 1, w.as_ptr());
                    }
                    let mut pt: POINT = std::mem::zeroed();
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    let cmd = TrackPopupMenu(
                        menu,
                        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        null(),
                    );
                    PostMessageW(hwnd, WM_NULL, 0, 0);
                    DestroyMenu(menu);
                    if cmd > 0 {
                        if let Some((_, ev)) = MENU_ITEMS.get((cmd - 1) as usize) {
                            STATE.with(|s| {
                                if let Some(st) = s.borrow().as_ref() {
                                    (st.on_event)(*ev);
                                }
                            });
                        }
                    }
                }
                return 0;
            }
        }
        let re_add = STATE.with(|s| {
            s.borrow()
                .as_ref()
                .filter(|st| st.taskbar_created != 0 && msg == st.taskbar_created)
                .map(|st| st.nid)
        });
        if let Some(nid) = re_add {
            if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
                let notify_avail = STATE.with(|s| {
                    let mut borrow = s.borrow_mut();
                    let st = borrow.as_mut()?;
                    st.icon_added = true;
                    let was_avail = st.available.swap(true, Ordering::Relaxed);
                    (!was_avail).then(|| st.on_event.clone())
                });
                if let Some(on_event) = notify_avail {
                    on_event(TrayEvent::Available(true));
                }
            }
            return 0;
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }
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
        linux::test_sni_layout();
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
