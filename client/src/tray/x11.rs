//! Linux X11 XEmbed system tray fallback backend.

use anyhow::{Context, Result};
use x11rb::{
    connection::Connection,
    protocol::{
        xproto::{
            AtomEnum, ButtonPressEvent, ButtonReleaseEvent, ClientMessageData, ClientMessageEvent, ColormapAlloc,
            ConfigureNotifyEvent, ConnectionExt, CreateGCAux, CreateWindowAux, EventMask, ExposeEvent, Gcontext,
            GrabMode, MotionNotifyEvent, PropMode, Screen, Window, WindowClass, CLIENT_MESSAGE_EVENT,
        },
        Event,
    },
    rust_connection::RustConnection,
    wrapper::ConnectionExt as _,
    COPY_DEPTH_FROM_PARENT, COPY_FROM_PARENT, CURRENT_TIME,
};

use super::{app_icon_argb32, TrayEvent, MENU_ITEMS};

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
                Event::Expose(ExposeEvent { window, count: 0, .. }) if window == self.window => self.draw_icon()?,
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
                    crate::diagnostics::log_line("WARN", &format!("tray: X error {e:?}"));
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
            EventMask::BUTTON_PRESS | EventMask::BUTTON_RELEASE | EventMask::POINTER_MOTION | EventMask::LEAVE_WINDOW,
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
