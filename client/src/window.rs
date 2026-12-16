//! Desktop window lifecycle, frameless title-bar controls, responsive grid sizing, OS drag-and-drop, and close-to-tray.

use std::{cell::RefCell, rc::Rc, sync::atomic::Ordering};

use slint::{winit_030::WinitWindowAccessor, ComponentHandle};

use crate::{
    diagnostics,
    os_dialogs::{self, file_chooser, validate_dropped_path},
    publish_callbacks::{self, inspect_publish_source_async},
    refresh_view, settings, show_toast, spawn_icon_fetches_for, ui_callbacks,
    view_model::{self, apply, grid_columns_for_width, set_status, sync_custom_theme_inputs},
    AppWindow, Ctx, MutexExt, PublishState, RwLockExt, SettingsState,
};

thread_local! {
    pub(crate) static WINDOW: RefCell<Option<AppWindow>> = const { RefCell::new(None) };
}

fn is_file_drop_blocked(ui: &AppWindow) -> bool {
    ui.get_busy()
        || ui.get_show_bundled_prompt()
        || ui.get_show_bundled_discord_prompt()
        || ui.get_show_autostart_prompt()
        || ui.get_show_profile_import()
        || ui.get_show_update_preview()
        || ui.get_show_readme()
        || ui.get_show_shortcuts()
        || ui.global::<PublishState>().get_inspect_modal_open()
        || ui.global::<SettingsState>().get_color_picker_open()
}

/// Creates the window (or brings the existing one to the front). Returns `false` if window creation failed.
pub(crate) fn open_window(ctx: &Ctx) -> bool {
    ctx.close_gen.fetch_add(1, Ordering::SeqCst);
    if let Some(existing) = WINDOW.with(|w| w.borrow().as_ref().map(|ui| ui.as_weak())) {
        if let Some(ui) = existing.upgrade() {
            *ctx.ui.lock_or_recover() = Some(ui.as_weak());
            let _ = ui.show();
            ui.window().with_winit_window(|w| {
                w.set_minimized(false);
                w.focus_window();
            });
            return true;
        }
    }
    if ctx.drawing.gpu && !ctx.drawing.forced && !ctx.preview {
        let sp = ctx.shared.read_or_recover().settings_path.clone();
        diagnostics::arm_gl_canary(&sp);
    }
    let ui = match AppWindow::new() {
        Ok(ui) => ui,
        Err(e) => {
            diagnostics::log_line("ERROR", &format!("Failed to create app window: {e}"));
            if !ctx.tray.available() {
                let _ = slint::quit_event_loop();
            }
            return false;
        }
    };
    *ctx.ui.lock_or_recover() = Some(ui.as_weak());
    ctx.window_gen.send_modify(|g| *g = g.wrapping_add(1));
    let (first, saved_query, saved_size) = {
        let mut app = ctx.shared.write_or_recover();
        // Activate lazy README Markdown parsing in the GUI (parse only the expanded card).
        app.set_expanded_key(String::new());
        (app.snapshot(), app.query.clone(), app.saved_window_size())
    };
    let signing_in = ctx.signing_in.lock_or_recover().clone();
    ui.window()
        .set_size(slint::LogicalSize::new(saved_size.0 as f32, saved_size.1 as f32));
    {
        let ss = ui.global::<SettingsState>();
        ss.set_install_dir(first.install_dir.clone().into());
        ss.set_accent_text(first.accent.clone().into());
        ss.set_self_update_url(first.self_update_url.clone().into());
        ss.set_self_update_key(first.self_update_key.clone().into());
        ss.set_running_gpu(ctx.drawing.gpu);
        ss.set_renderer_forced(ctx.drawing.forced);
        sync_custom_theme_inputs(&ui, first.theme, &first.custom_theme);
    }
    ui.set_search(saved_query.into());
    ui.set_can_browse(file_chooser().is_some());
    // Compute initial grid column count and compact layout flag for the restored logical window width.
    let cols = grid_columns_for_width(saved_size.0 as f32, first.sidebar_open);
    ctx.grid_columns.store(cols, Ordering::Relaxed);
    let initial_content_w = saved_size.0 as f32 - if first.sidebar_open { 224.0 } else { 0.0 };
    ui.set_compact_window(initial_content_w < 560.0);
    view_model::init_static_models(&ui);
    let initial_icons = first.icon_targets.clone();
    apply(&ui, first, cols, &signing_in);
    spawn_icon_fetches_for(ctx, initial_icons);

    ui_callbacks::wire_ui_callbacks(&ui, ctx);
    publish_callbacks::wire_publish_callbacks(&ui, ctx);
    wire_titlebar_controls(&ui, ctx);
    wire_window_events(&ui, ctx);

    // Closing the window hides it in the tray and frees it; without a tray,
    // closing quits.
    ui.window().on_close_requested({
        let ctx = ctx.clone();
        move || {
            if ctx.tray.available() {
                close_to_tray(&ctx);
            } else {
                let _ = slint::quit_event_loop();
            }
            slint::CloseRequestResponse::HideWindow
        }
    });

    let _ = ui.show();
    let sync_ctx = ctx.clone();
    let sync_weak = ui.as_weak();
    let _ = slint::invoke_from_event_loop(move || {
        let sp = sync_ctx.shared.read_or_recover().settings_path.clone();
        diagnostics::clear_gl_canary(&sp);
        if let Some(ui) = sync_weak.upgrade() {
            sync_grid_columns(&sync_ctx, &ui, None);
        }
    });
    WINDOW.with(|w| *w.borrow_mut() = Some(ui));
    true
}

/// Wires custom frameless title bar controls (drag, edge-resize, minimize, maximize/restore, close).
fn wire_titlebar_controls(ui: &AppWindow, ctx: &Ctx) {
    ui.on_window_drag({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.window().with_winit_window(|w| {
                    let _ = w.drag_window();
                });
            }
        }
    });
    ui.on_window_resize({
        let weak = ui.as_weak();
        move |edge| {
            use slint::winit_030::winit::window::ResizeDirection;
            let dir = match edge.as_str() {
                "n" => ResizeDirection::North,
                "s" => ResizeDirection::South,
                "e" => ResizeDirection::East,
                "w" => ResizeDirection::West,
                "ne" => ResizeDirection::NorthEast,
                "nw" => ResizeDirection::NorthWest,
                "se" => ResizeDirection::SouthEast,
                "sw" => ResizeDirection::SouthWest,
                _ => return,
            };
            if let Some(ui) = weak.upgrade() {
                ui.window().with_winit_window(|w| {
                    let _ = w.drag_resize_window(dir);
                });
            }
        }
    });
    ui.on_window_minimize({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.window().with_winit_window(|w| w.set_minimized(true));
            }
        }
    });
    ui.on_window_toggle_maximize({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                let next = !ui.window().is_maximized();
                ui.window().set_maximized(next);
                ui.set_window_maximized(next);
            }
        }
    });
    ui.on_window_close({
        let ctx = ctx.clone();
        move || {
            if ctx.tray.available() {
                close_to_tray(&ctx);
            } else {
                let _ = slint::quit_event_loop();
            }
        }
    });
}

/// Wires native OS file drag-and-drop, window-size persistence, and live responsive Grid recalculation.
fn wire_window_events(ui: &AppWindow, ctx: &Ctx) {
    let resize_save_timer = Rc::new(slint::Timer::default());
    ui.window().on_winit_window_event({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let resize_save_timer = resize_save_timer.clone();
        move |_win, event| {
            use slint::winit_030::{winit::event::WindowEvent, EventResult};
            let Some(ui) = weak.upgrade() else {
                return EventResult::Propagate;
            };
            match event {
                WindowEvent::Resized(size) => {
                    let scale = ui.window().scale_factor().max(0.5);
                    let logical_w = size.width as f32 / scale;
                    let logical_h = size.height as f32 / scale;
                    sync_responsive_layout(&ctx, &ui, logical_w);
                    let is_max = ui.window().is_maximized();
                    if ui.get_window_maximized() != is_max {
                        ui.set_window_maximized(is_max);
                    }
                    let w = logical_w.round() as u32;
                    let h = logical_h.round() as u32;
                    // Ignore minimized (0x0), maximized, or transient tiny sizes on Windows.
                    if !is_max && w >= settings::MIN_WINDOW_WIDTH && h >= settings::MIN_WINDOW_HEIGHT {
                        *ctx.window_size.lock_or_recover() = Some((w, h));
                        let save_ctx = ctx.clone();
                        resize_save_timer.start(
                            slint::TimerMode::SingleShot,
                            std::time::Duration::from_millis(500),
                            move || flush_window_size(&save_ctx),
                        );
                    }
                }
                WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                    let scale = (*scale_factor as f32).max(0.5);
                    let logical_w = ui.window().size().width as f32 / scale;
                    sync_responsive_layout(&ctx, &ui, logical_w);
                }
                WindowEvent::HoveredFile(_) => {
                    let in_publish_submit = ui.get_show_publish()
                        && !ui.get_show_settings()
                        && ui.global::<PublishState>().get_publish_tab() == 0;
                    let on_addons_page = !ui.get_show_settings() && !ui.get_show_publish();
                    if !is_file_drop_blocked(&ui) && (ui.get_show_local() || in_publish_submit || on_addons_page) {
                        ui.set_dragging_file(true);
                    }
                }
                WindowEvent::HoveredFileCancelled => {
                    ui.set_dragging_file(false);
                }
                WindowEvent::DroppedFile(path) => {
                    handle_dropped_file(&ctx, &ui, path);
                }
                _ => {}
            }
            EventResult::Propagate
        }
    });
}

fn sync_responsive_layout(ctx: &Ctx, ui: &AppWindow, logical_w: f32) {
    if logical_w <= 0.0 {
        return;
    }
    if logical_w < 760.0 && ui.get_sidebar_open() {
        ctx.auto_collapsed_sidebar.store(true, Ordering::Relaxed);
        ui.set_sidebar_open(false);
    } else if logical_w >= 780.0 && ctx.auto_collapsed_sidebar.swap(false, Ordering::Relaxed) {
        let saved_open = ctx.shared.read_or_recover().settings.sidebar_open;
        ui.set_sidebar_open(saved_open);
    }
    let sidebar_now = ui.get_sidebar_open();
    let content_w = logical_w - if sidebar_now { 224.0 } else { 0.0 };
    let compact_now = content_w < 560.0;
    if ui.get_compact_window() != compact_now {
        ui.set_compact_window(compact_now);
    }
    let cols = grid_columns_for_width(logical_w, sidebar_now);
    let prev = ctx.grid_columns.swap(cols, Ordering::Relaxed);
    if prev != cols && ctx.shared.read_or_recover().settings.view_mode == settings::ViewMode::Grid {
        ui.set_expanded_row_y(-1.0);
        ui.set_expanded_base_viewport_h(0.0);
        refresh_view(ctx);
    }
}

fn handle_dropped_file(ctx: &Ctx, ui: &AppWindow, path: &std::path::Path) {
    ui.set_dragging_file(false);
    if is_file_drop_blocked(ui) || ui.get_show_settings() {
        return;
    }
    if os_dialogs::is_unc_path(path) {
        set_status(
            ui,
            "Network/UNC paths cannot be dropped here; copy the addon locally first.",
            true,
        );
        return;
    }
    let dropped = path.to_path_buf();
    if ui.get_show_publish() && !ui.get_show_local() {
        let ps = ui.global::<PublishState>();
        if !ps.get_server_publish_enabled() || !ps.get_server_signed_in() {
            set_status(
                ui,
                "Sign in to a publishing-enabled server before dropping an addon to publish.",
                true,
            );
            return;
        }
        let c = ctx.clone();
        ctx.runtime.spawn(async move {
            let res = tokio::task::spawn_blocking(move || validate_dropped_path(&dropped, true))
                .await
                .unwrap_or_else(|_| Err("Failed to inspect dropped path.".into()));
            match res {
                Ok(picked) => {
                    c.with_ui(|ui| ui.global::<PublishState>().set_publish_tab(0));
                    inspect_publish_source_async(&c, picked, true, true);
                }
                Err(msg) => c.with_ui(move |ui| set_status(&ui, &msg, true)),
            }
        });
        return;
    }
    let dialog_open = ui.get_show_local();
    let c = ctx.clone();
    ctx.runtime.spawn(async move {
        let res = tokio::task::spawn_blocking(move || validate_dropped_path(&dropped, false))
            .await
            .unwrap_or_else(|_| Err("Failed to inspect dropped file.".into()));
        c.with_ui(move |ui| match res {
            Ok(zip_str) => {
                ui.set_local_install_mode(0);
                ui.set_local_zip(zip_str.into());
                ui.set_local_error("".into());
                ui.set_show_local(true);
            }
            Err(msg) if dialog_open => {
                ui.set_local_error(msg.into());
            }
            Err(msg) => {
                set_status(&ui, &msg, true);
                show_toast(&ui, &msg, true);
            }
        });
    });
}

pub(crate) fn sync_grid_columns(ctx: &Ctx, ui: &AppWindow, sidebar_override: Option<bool>) {
    let scale = ui.window().scale_factor().max(0.5);
    let phys_w = ui.window().size().width;
    let logical_w = if phys_w > 0 { phys_w as f32 / scale } else { 1120.0 };
    let sidebar = sidebar_override.unwrap_or_else(|| ui.get_sidebar_open());
    let compact_now = (logical_w - if sidebar { 224.0 } else { 0.0 }) < 560.0;
    if ui.get_compact_window() != compact_now {
        ui.set_compact_window(compact_now);
    }
    let cols = grid_columns_for_width(logical_w, sidebar);
    let prev = ctx.grid_columns.swap(cols, Ordering::Relaxed);
    if prev != cols && ctx.shared.read_or_recover().settings.view_mode == settings::ViewMode::Grid {
        ui.set_expanded_row_y(-1.0);
        ui.set_expanded_base_viewport_h(0.0);
        refresh_view(ctx);
    }
}

/// Drops the window and trims UI/browsing caches; the update timer and tray icon carry on.
pub(crate) fn close_to_tray(ctx: &Ctx) {
    flush_window_size(ctx);
    let close_gen = ctx.close_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    let ctx = ctx.clone();
    // Dropped from the event loop rather than inside one of its own callbacks.
    let _ = slint::invoke_from_event_loop(move || {
        // If `open_window` ran before this deferred close executed, keep the re-opened window and its modal state intact.
        if ctx.close_gen.load(Ordering::SeqCst) != close_gen {
            return;
        }
        *ctx.ui.lock_or_recover() = None;
        ctx.window_gen.send_modify(|g| *g = g.wrapping_add(1));
        *ctx.changelog_cache.lock_or_recover() = None;
        {
            let mut pending = ctx.pending_updates.lock_or_recover();
            pending.clear();
            pending.shrink_to_fit();
        }
        *ctx.pending_profile_import.lock_or_recover() = None;
        ctx.shared.write_or_recover().trim_for_idle();
        ctx.api.trim_cache_for_idle();
        view_model::clear_image_cache();
        if let Some(ui) = WINDOW.with(|w| w.borrow_mut().take()) {
            let _ = ui.hide();
            drop(ui);
            // Hand the freed memory back to the OS so tray idle stays slim.
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            unsafe {
                libc::malloc_trim(0);
            }
            #[cfg(windows)]
            unsafe {
                use windows_sys::Win32::System::{Memory::SetProcessWorkingSetSizeEx, Threading::GetCurrentProcess};
                SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
            }
        }
    });
}

pub(crate) fn flush_window_size(ctx: &Ctx) {
    let Some((w, h)) = *ctx.window_size.lock_or_recover() else {
        return;
    };
    let _ = ctx.shared.write_or_recover().set_window_size(w, h);
}
