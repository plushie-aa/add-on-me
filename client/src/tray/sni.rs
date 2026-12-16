//! Linux D-Bus StatusNotifierItem (`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`) tray backend.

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

use super::{app_icon_argb32, TrayEvent, MENU_ITEMS};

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

    fn get_layout(&self, parent_id: i32, _recursion_depth: i32, _property_names: Vec<String>) -> (u32, DbusMenuNode) {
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

pub(super) fn run(_accent: u32, available: &AtomicBool, on_event: &Arc<dyn Fn(TrayEvent) + Send + Sync>) -> Result<()> {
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

    let watcher =
        Proxy::new(&conn, WATCHER_NAME, WATCHER_PATH, WATCHER_NAME).context("creating StatusNotifierWatcher proxy")?;
    let _: () = watcher
        .call("RegisterStatusNotifierItem", &(service_name.as_str(),))
        .context("registering StatusNotifierItem")?;

    available.store(true, Ordering::Relaxed);

    // Keep the connection alive while the watcher stays up. `zbus`'s
    // internal thread dispatches Activate / DBusMenu calls immediately.
    loop {
        thread::sleep(Duration::from_secs(3));
        match dbus.get_name_owner(watcher_bus_name.clone()) {
            Ok(owner) if owner == initial_owner => {}
            _ => {
                available.store(false, Ordering::Relaxed);
                bail!("StatusNotifierWatcher went away or restarted");
            }
        }
    }
}
