#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop GUI entrypoint (`add-on-me`), event loop, and system-tray lifecycle (`--tray`).

mod os_dialogs;
mod publish_callbacks;
mod tray;
mod ui_callbacks;
#[cfg(test)]
mod ui_tests;
mod view_model;

pub use addon_core::{
    addons_txt, api, app, autostart, credentials, detected, installer, instance, markdown, self_update, settings,
    MutexExt, RwLockExt,
};
pub use addon_ui::*;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    future::Future,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
};

use anyhow::Result;
use slint::{winit_030::WinitWindowAccessor, ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api::Api,
    app::{App, Shared},
    os_dialogs::{
        choose_file, choose_folder, file_chooser, open_external_url, open_local_folder, validate_dropped_path,
        FileDialogSpec, ICON_DIALOG, OPEN_PROFILE_DIALOG, SAVE_PROFILE_DIALOG, SYNC_FILE_DIALOG, ZIP_DIALOG,
    },
    publish_callbacks::{inspect_publish_source_async, sync_publish_view},
    view_model::{
        apply, apply_changelog, apply_publish, grid_columns_for_width, set_status, sync_custom_theme_inputs,
        sync_update_preview_ui, window_grid_columns, PublishViewData,
    },
};

type ChangelogCache = Option<(String, Vec<api::ChangelogRelease>)>;

#[derive(Clone)]
struct Ctx {
    shared: Shared,
    api: Api,
    runtime: tokio::runtime::Handle,
    /// `None` while closed to the tray.
    ui: Arc<Mutex<Option<slint::Weak<AppWindow>>>>,
    tray: Arc<tray::Tray>,
    drawing: Drawing,
    /// `(exe_path, expected_sha256)` set right before quitting to relaunch a self-update.
    restart_exe: Arc<Mutex<Option<(PathBuf, String)>>>,
    checking_app_update: Arc<AtomicBool>,
    file_dialog_open: Arc<AtomicBool>,
    /// Per-source generation counter so new Discord logins/sign-outs cancel older polls.
    discord_logins: Arc<Mutex<HashMap<String, u64>>>,
    signing_in: Arc<Mutex<HashSet<String>>>,
    pending_updates: Arc<Mutex<Vec<(app::PendingUpdate, bool)>>>,
    pending_profile_import: Arc<Mutex<Option<app::ProfileImportPreview>>>,
    grid_columns: Arc<AtomicUsize>,
    window_size: Arc<Mutex<Option<(u32, u32)>>>,
    notified_updates: Arc<Mutex<HashSet<String>>>,
    publish_server: Arc<Mutex<String>>,
    publish_inspect_seq: Arc<AtomicU64>,
    changelog_cache: Arc<Mutex<ChangelogCache>>,
    loading_changelog: Arc<AtomicBool>,
    refresh_pending: Arc<AtomicBool>,
    snapshot_seq: Arc<AtomicU64>,
    /// Incremented on every window open/close-to-tray to immediately cancel stale icon/README fetch loops.
    window_gen: Arc<tokio::sync::watch::Sender<u64>>,
    auto_collapsed_sidebar: Arc<AtomicBool>,
    preview: bool,
}

#[derive(Clone, Copy, Default)]
struct Drawing {
    gpu: bool,
    forced: bool,
}

thread_local! {
    static WINDOW: RefCell<Option<AppWindow>> = const { RefCell::new(None) };
    static TOAST_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
}

static TOAST_GEN: AtomicU64 = AtomicU64::new(0);

pub(crate) fn show_toast(ui: &AppWindow, text: &str, is_error: bool) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        ui.set_toast_visible(false);
        return;
    }
    let gen = TOAST_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    ui.set_toast_message(trimmed.into());
    ui.set_toast_is_error(is_error);
    ui.set_toast_visible(true);
    let weak = ui.as_weak();
    let duration = std::time::Duration::from_millis(if is_error { 7000 } else { 4000 });
    TOAST_TIMER.with(|cell| {
        let timer = slint::Timer::default();
        timer.start(slint::TimerMode::SingleShot, duration, move || {
            if TOAST_GEN.load(Ordering::SeqCst) == gen {
                if let Some(ui) = weak.upgrade() {
                    ui.set_toast_visible(false);
                }
            }
        });
        *cell.borrow_mut() = Some(timer);
    });
}

impl Ctx {
    fn new(
        shared: Shared,
        api: Api,
        runtime: tokio::runtime::Handle,
        ui: Option<slint::Weak<AppWindow>>,
        tray: tray::Tray,
        drawing: Drawing,
        preview: bool,
    ) -> Self {
        Self {
            shared,
            api,
            runtime,
            ui: Arc::new(Mutex::new(ui)),
            tray: Arc::new(tray),
            drawing,
            restart_exe: Arc::default(),
            checking_app_update: Arc::default(),
            file_dialog_open: Arc::default(),
            discord_logins: Arc::default(),
            signing_in: Arc::default(),
            pending_updates: Arc::default(),
            pending_profile_import: Arc::default(),
            grid_columns: Arc::new(AtomicUsize::new(2)),
            window_size: Arc::default(),
            notified_updates: Arc::default(),
            publish_server: Arc::default(),
            publish_inspect_seq: Arc::default(),
            changelog_cache: Arc::default(),
            loading_changelog: Arc::default(),
            refresh_pending: Arc::default(),
            snapshot_seq: Arc::default(),
            window_gen: Arc::new(tokio::sync::watch::channel(0u64).0),
            auto_collapsed_sidebar: Arc::default(),
            preview,
        }
    }

    fn with_ui(&self, f: impl FnOnce(AppWindow) + Send + 'static) {
        if let Some(weak) = self.ui.lock_or_recover().clone() {
            let _ = weak.upgrade_in_event_loop(f);
        }
    }

    /// Mutates shared `App` state, refreshes the view, and displays the status/toast result.
    fn apply_and_refresh(&self, f: impl FnOnce(&mut App) -> Result<String>) -> bool {
        let result = f(&mut self.shared.write_or_recover());
        let ok = result.is_ok();
        refresh_view(self);
        show_result(self, result);
        ok
    }
}

#[cfg(windows)]
fn harden_windows_dll_search_order() {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    unsafe {
        // Guard against DLL sideloading from cwd or the executable's directory (e.g. Downloads).
        let empty: [u16; 1] = [0];
        SetDllDirectoryW(empty.as_ptr());
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    harden_windows_dll_search_order();

    let preview = std::env::args().any(|a| a == "--preview");
    let start_in_tray = !preview && std::env::args().any(|a| a == "--tray");
    if !preview {
        self_update::cleanup_old_binaries();
    }

    let _preview_dir = if preview {
        Some(tempfile::Builder::new().prefix("add-on-me-preview-").tempdir()?)
    } else {
        None
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .thread_name("addon-rt")
        .enable_all()
        .build()?;
    let ctx_slot: Arc<Mutex<Option<Ctx>>> = Arc::default();
    let (settings_path, instance_guard) = if let Some(ref dir) = _preview_dir {
        (dir.path().join("settings.kdl"), None)
    } else {
        let settings_path = settings::default_path();
        let guard = match instance::claim_on_runtime(&settings_path, !start_in_tray, Some(runtime.handle()), {
            let ctx_slot = ctx_slot.clone();
            move || {
                if let Some(ctx) = ctx_slot.lock_or_recover().clone() {
                    let _ = slint::invoke_from_event_loop(move || open_window(&ctx));
                }
            }
        }) {
            Ok(instance::Claim::First(guard)) => Some(guard),
            Ok(instance::Claim::AlreadyRunning) => {
                eprintln!("add on me is already running.");
                return Ok(());
            }
            Err(e) => {
                // Better to run than to refuse over a lock file.
                eprintln!("could not check for another running add on me: {e:#}");
                None
            }
        };
        (settings_path, guard)
    };

    let (app, startup_message) = if let Some(ref dir) = _preview_dir {
        (App::open_preview(dir.path()), None)
    } else {
        let bundled_path = settings::bundled_config_path();
        App::open_with_bundled_deferred(settings_path, bundled_path.as_deref())
    };

    // Default to Slint's OpenGL renderer (which falls back to CPU automatically if unavailable)
    // unless Software is explicitly chosen in settings or `SLINT_BACKEND` overrides it.
    let drawing = Drawing {
        gpu: app.settings.renderer == settings::Renderer::OpenGl,
        forced: std::env::var_os("SLINT_BACKEND").is_some(),
    };
    if !drawing.forced && !drawing.gpu {
        if let Err(e) = slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("software".into())
            .select()
        {
            eprintln!("could not choose the software renderer, using the default: {e}");
        }
    }
    let mut startup_message = startup_message;
    let api = match Api::with_certificate(app.settings.trusted_certificate.as_deref()) {
        Ok(api) => api,
        Err(e) => {
            let ca_err = format!("{e:#}");
            startup_message = Some(match startup_message {
                Some(prev) => format!("{prev} {ca_err}"),
                None => ca_err,
            });
            Api::new()?
        }
    };
    let accent = u32::from_str_radix(app.settings.accent.trim_start_matches('#'), 16).unwrap_or(0x60cdff);
    let tray = if preview {
        tray::Tray::noop()
    } else {
        tray::start(accent, {
            let ctx_slot = ctx_slot.clone();
            move |event| {
                let Some(ctx) = ctx_slot.lock_or_recover().clone() else {
                    return;
                };
                let _ = slint::invoke_from_event_loop(move || match event {
                    tray::TrayEvent::Open => open_window(&ctx),
                    tray::TrayEvent::CheckNow => {
                        run(&ctx, "Checking for updates…".into(), |c| async move {
                            app::background_update_check(&c.shared, &c.api).await
                        });
                    }
                    tray::TrayEvent::Quit => {
                        let _ = slint::quit_event_loop();
                    }
                });
            }
        })
    };
    let ctx = Ctx::new(
        Arc::new(RwLock::new(app)),
        api,
        runtime.handle().clone(),
        None,
        tray,
        drawing,
        preview,
    );
    *ctx_slot.lock_or_recover() = Some(ctx.clone());

    if let Some(msg) = &startup_message {
        eprintln!("{msg}");
    }
    ctx.shared.write_or_recover().apply_default_landing_source();
    if !start_in_tray {
        open_window(&ctx);
        if preview {
            if let Some(ui) = ctx.ui.lock_or_recover().as_ref().and_then(|w| w.upgrade()) {
                ui.window().with_winit_window(|w| w.set_title("add on me (Preview)"));
            }
        }
        if let Some(msg) = startup_message {
            ctx.with_ui(move |ui| set_status(&ui, &msg, true));
        }
    }

    if !preview {
        let scan_ctx = ctx.clone();
        ctx.runtime.clone().spawn(async move {
            app::rescan_detected_async(&scan_ctx.shared).await;
            scan_ctx.shared.write_or_recover().apply_default_landing_source();
            refresh_view_and_icons(&scan_ctx);
        });

        let has_bundled = ctx.shared.read_or_recover().pending_bundled.is_some();
        if !has_bundled {
            kick_off_startup_checks(&ctx);
        }
    }

    let timer = slint::Timer::default();
    if !preview {
        timer.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(20), {
            let ctx = ctx.clone();
            move || {
                let (due, app_due, refreshed_label) = {
                    let app = ctx.shared.read_or_recover();
                    let ready = !app.busy && app.pending_bundled.is_none();
                    (
                        ready && app.background_update_due(&ctx.api),
                        app.pending_bundled.is_none() && app.app_update_check_due_with(&ctx.api),
                        app.last_refreshed_label(),
                    )
                };
                ctx.with_ui(move |ui| ui.set_last_refreshed_label(refreshed_label.into()));
                if std::env::var_os("ADDON_MANAGER_DEBUG").is_some() {
                    eprintln!("update timer: due = {due}, app_due = {app_due}");
                }
                if due {
                    run(&ctx, "Checking for updates…".into(), |c| async move {
                        app::background_update_check(&c.shared, &c.api).await
                    });
                }
                if app_due {
                    spawn_background_app_update_check(&ctx);
                }
            }
        });
    }

    slint::run_event_loop_until_quit()?;

    flush_window_size(&ctx);
    let relaunch_in_tray = ctx.ui.lock_or_recover().is_none() && start_in_tray;
    let restart = ctx.restart_exe.lock_or_recover().take();
    WINDOW.with(|w| {
        if let Some(ui) = w.borrow_mut().take() {
            let _ = ui.hide();
        }
    });
    *ctx_slot.lock_or_recover() = None;
    drop(timer);
    drop(ctx);
    drop(instance_guard);
    drop(runtime);

    if let Some((exe, expected_sha)) = restart {
        if let Err(e) = self_update::verify_on_disk_sha256(&exe, &expected_sha) {
            eprintln!("refusing to restart updated executable: {e:#}");
            return Ok(());
        }
        let mut cmd = std::process::Command::new(&exe);
        if relaunch_in_tray {
            cmd.arg("--tray");
        }
        if let Err(e) = cmd.spawn() {
            eprintln!("could not restart {}: {e}", exe.display());
        }
    }
    Ok(())
}

/// Creates the window (or brings the existing one to the front).
fn open_window(ctx: &Ctx) {
    if let Some(existing) = WINDOW.with(|w| w.borrow().as_ref().map(|ui| ui.as_weak())) {
        if let Some(ui) = existing.upgrade() {
            *ctx.ui.lock_or_recover() = Some(ui.as_weak());
            ctx.window_gen.send_modify(|g| *g = g.wrapping_add(1));
            let _ = ui.show();
            ui.window().with_winit_window(|w| {
                w.set_minimized(false);
                w.focus_window();
            });
            return;
        }
    }
    let ui = match AppWindow::new() {
        Ok(ui) => ui,
        Err(e) => {
            eprintln!("could not open the window: {e}");
            return;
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

    // Custom frameless title bar controls (drag, edge-resize, minimize, maximize/restore, close).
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

    // Native OS file drag-and-drop, window-size persistence & live responsive Grid recalculation.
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
            let sync_responsive_layout = |logical_w: f32| {
                if logical_w > 0.0 {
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
                        refresh_view(&ctx);
                    }
                }
            };
            match event {
                WindowEvent::Resized(size) => {
                    let scale = ui.window().scale_factor().max(0.5);
                    let logical_w = size.width as f32 / scale;
                    let logical_h = size.height as f32 / scale;
                    sync_responsive_layout(logical_w);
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
                    sync_responsive_layout(logical_w);
                }
                WindowEvent::HoveredFile(_) => {
                    let in_publish_submit = ui.get_show_publish()
                        && !ui.get_show_settings()
                        && ui.global::<PublishState>().get_publish_tab() == 0;
                    let on_addons_page = !ui.get_show_settings() && !ui.get_show_publish();
                    if !ui.get_busy()
                        && !ui.get_show_bundled_prompt()
                        && !ui.get_show_autostart_prompt()
                        && !ui.get_show_profile_import()
                        && !ui.get_show_update_preview()
                        && !ui.get_show_readme()
                        && !ui.get_show_shortcuts()
                        && !ui.global::<PublishState>().get_inspect_modal_open()
                        && !ui.global::<SettingsState>().get_color_picker_open()
                        && (ui.get_show_local() || in_publish_submit || on_addons_page)
                    {
                        ui.set_dragging_file(true);
                    }
                }
                WindowEvent::HoveredFileCancelled => {
                    ui.set_dragging_file(false);
                }
                WindowEvent::DroppedFile(path) => {
                    ui.set_dragging_file(false);
                    if ui.get_busy()
                        || ui.get_show_settings()
                        || ui.get_show_bundled_prompt()
                        || ui.get_show_autostart_prompt()
                        || ui.get_show_profile_import()
                        || ui.get_show_update_preview()
                        || ui.get_show_readme()
                        || ui.get_show_shortcuts()
                        || ui.global::<PublishState>().get_inspect_modal_open()
                        || ui.global::<SettingsState>().get_color_picker_open()
                    {
                        return EventResult::Propagate;
                    }
                    if os_dialogs::is_unc_path(path) {
                        set_status(
                            &ui,
                            "Network/UNC paths cannot be dropped here; copy the addon locally first.",
                            true,
                        );
                        return EventResult::Propagate;
                    }
                    let dropped = path.clone();
                    if ui.get_show_publish() && !ui.get_show_local() {
                        let ps = ui.global::<PublishState>();
                        if !ps.get_server_publish_enabled() || !ps.get_server_signed_in() {
                            set_status(
                                &ui,
                                "Sign in to a publishing-enabled server before dropping an addon to publish.",
                                true,
                            );
                            return EventResult::Propagate;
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
                        return EventResult::Propagate;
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
                _ => {}
            }
            EventResult::Propagate
        }
    });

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
        if let Some(ui) = sync_weak.upgrade() {
            sync_grid_columns(&sync_ctx, &ui, None);
        }
    });
    WINDOW.with(|w| *w.borrow_mut() = Some(ui));
}

fn sync_grid_columns(ctx: &Ctx, ui: &AppWindow, sidebar_override: Option<bool>) {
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

fn spawn_os_dialog(
    ctx: &Ctx,
    pick: impl FnOnce() -> Option<String> + Send + 'static,
    on_picked: impl FnOnce(Ctx, String) + Send + 'static,
) {
    if ctx
        .file_dialog_open
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let picked = pick();
        ctx.file_dialog_open.store(false, Ordering::SeqCst);
        if let Some(path) = picked {
            on_picked(ctx, path);
        }
    });
}

fn spawn_file_dialog(ctx: &Ctx, spec: FileDialogSpec<'static>, on_picked: impl FnOnce(Ctx, String) + Send + 'static) {
    spawn_os_dialog(ctx, move || choose_file(spec), on_picked);
}

fn spawn_folder_dialog(ctx: &Ctx, title: &'static str, on_picked: impl FnOnce(Ctx, String) + Send + 'static) {
    spawn_os_dialog(ctx, move || choose_folder(title), on_picked);
}

/// Drops the window and trims UI/browsing caches; the update timer and tray icon carry on.
fn close_to_tray(ctx: &Ctx) {
    flush_window_size(ctx);
    *ctx.ui.lock_or_recover() = None;
    let close_gen = {
        let mut next = 0u64;
        ctx.window_gen.send_modify(|g| {
            *g = g.wrapping_add(1);
            next = *g;
        });
        next
    };
    *ctx.changelog_cache.lock_or_recover() = None;
    {
        let mut pending = ctx.pending_updates.lock_or_recover();
        pending.clear();
        pending.shrink_to_fit();
    }
    *ctx.pending_profile_import.lock_or_recover() = None;
    ctx.shared.write_or_recover().trim_for_idle();
    ctx.api.trim_cache_for_idle();
    let window_gen = ctx.window_gen.clone();
    // Dropped from the event loop rather than inside one of its own callbacks.
    let _ = slint::invoke_from_event_loop(move || {
        // If `open_window` ran before this deferred close executed, keep the re-opened window intact.
        if *window_gen.borrow() != close_gen {
            return;
        }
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

async fn refresh_and_sync_files(c: &Ctx) -> Result<String> {
    let mut msg = app::refresh(&c.shared, &c.api).await?;
    let (synced, sync_errs) = app::sync_all_changed_files(&c.shared, &c.api).await;
    if !synced.is_empty() {
        msg = format!("{msg} {}", synced.join(" "));
    }
    if !sync_errs.is_empty() {
        anyhow::bail!("{msg} Sync problems: {}", sync_errs.join("; "));
    }
    Ok(msg)
}

fn kick_off_startup_checks(ctx: &Ctx) {
    let (due, anything_to_list, app_update_due) = {
        let app = ctx.shared.read_or_recover();
        let local = app.settings.addons.iter().any(|m| m.source.local_path().is_some());
        (
            app.auto_update_due(),
            !app.settings.sources.is_empty() || local,
            app.app_update_check_due_with(&ctx.api),
        )
    };
    if due {
        run(ctx, "Checking for updates…".into(), |c| async move {
            app::background_update_check(&c.shared, &c.api).await
        });
    } else if anything_to_list {
        run(ctx, "Fetching the addon list…".into(), |c| async move {
            refresh_and_sync_files(&c).await
        });
    }
    if app_update_due {
        spawn_background_app_update_check(ctx);
    }
}

fn update_selected(ctx: &Ctx, only_ids: Option<HashSet<String>>) -> bool {
    let label = match &only_ids {
        Some(ids) if ids.len() == 1 => "Updating 1 selected addon…".into(),
        Some(ids) => format!("Updating {} selected addons…", ids.len()),
        None => "Checking for updates…".into(),
    };
    run(ctx, label, move |c| async move {
        app::update_selected(&c.shared, &c.api, only_ids.as_ref()).await
    })
}

fn flush_window_size(ctx: &Ctx) {
    let Some((w, h)) = *ctx.window_size.lock_or_recover() else {
        return;
    };
    let _ = ctx.shared.write_or_recover().set_window_size(w, h);
}

fn notify_once(ctx: &Ctx, dedup_key: &str, title: &str, body: &str) {
    if !ctx.shared.read_or_recover().settings.tray_notifications {
        return;
    }
    if !ctx.notified_updates.lock_or_recover().insert(dedup_key.to_string()) {
        return;
    }
    ctx.tray.notify(title, body);
}

fn spawn_background_app_update_check(ctx: &Ctx) {
    if ctx
        .checking_app_update
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        let _ = app::check_app_update(&ctx.shared, &ctx.api).await;
        let found = ctx
            .shared
            .read_or_recover()
            .available_app_update
            .as_ref()
            .map(|u| (u.version.clone(), u.release));
        ctx.checking_app_update.store(false, Ordering::SeqCst);
        refresh_view(&ctx);
        if let Some((version, release)) = found {
            notify_once(
                &ctx,
                &format!("app:{version}:{release}"),
                "add on me update available",
                &format!("Version {version} is ready to install."),
            );
        }
    });
}

/// Runs one serialized background task, updating busy/status state on start and finish.
/// Returns `true` if the task was started, or `false` if another operation is already in progress.
fn run<F, Fut>(ctx: &Ctx, busy_message: String, op: F) -> bool
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    run_inner(ctx, None, busy_message, op)
}

/// Runs one serialized background task tied to a specific addon card (`source_url|id` or `id`).
fn run_for_addon<F, Fut>(ctx: &Ctx, addon_key: String, busy_message: String, op: F) -> bool
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    run_inner(ctx, Some(addon_key), busy_message, op)
}

fn run_inner<F, Fut>(ctx: &Ctx, addon_key: Option<String>, busy_message: String, op: F) -> bool
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    {
        let mut app = ctx.shared.write_or_recover();
        if app.busy {
            drop(app);
            ctx.with_ui(|ui| {
                let msg = "Another operation is in progress — please wait for it to finish.";
                set_status(&ui, msg, true);
                show_toast(&ui, msg, true);
            });
            return false;
        }
        app.busy = true;
    }
    let busy_addon_key = addon_key.unwrap_or_default();
    ctx.with_ui(move |ui| {
        ui.set_busy(true);
        ui.set_busy_addon_key(busy_addon_key.into());
        ui.set_download_progress(-1.0);
        set_status(&ui, &busy_message, false);
    });
    let mut op_ctx = ctx.clone();
    op_ctx.api = ctx.api.with_progress({
        let progress_ctx = ctx.clone();
        let last_dispatch = Arc::new(Mutex::new(None::<std::time::Instant>));
        Arc::new(move |what, done, total| {
            let is_terminal = total.is_some_and(|t| t > 0 && done >= t);
            {
                let mut last = last_dispatch.lock_or_recover();
                let now = std::time::Instant::now();
                if !is_terminal
                    && done > 0
                    && last.is_some_and(|t| now.duration_since(t) < std::time::Duration::from_millis(75))
                {
                    return;
                }
                *last = Some(now);
            }
            let (msg, frac) = match total {
                Some(t) if t > 0 => {
                    let clamped = done.min(t);
                    let pct = ((clamped as u128) * 100 / (t as u128)) as u64;
                    (
                        format!(
                            "Downloading {what} — {} / {} ({pct}%)…",
                            app::human_size(done),
                            app::human_size(t)
                        ),
                        (clamped as f32) / (t as f32),
                    )
                }
                _ => (format!("Downloading {what} — {}…", app::human_size(done)), -1.0),
            };
            progress_ctx.with_ui(move |ui| {
                ui.set_download_progress(frac);
                set_status(&ui, &msg, false);
            });
        })
    });
    let fut = op(op_ctx);
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        // Run it as its own task, so that even a crash inside it ends with
        // the buttons working again and a message, not a stuck window.
        let result = match tokio::spawn(fut).await {
            Ok(result) => result,
            Err(e) => Err(anyhow::anyhow!(
                "That stopped unexpectedly ({e}). Nothing further was changed; try again."
            )),
        };
        ctx.shared.write_or_recover().busy = false;
        ctx.with_ui(|ui| {
            ui.set_download_progress(-1.0);
            ui.set_busy_addon_key("".into());
        });
        refresh_view_and_icons(&ctx);
        // When running minimized in the tray, notify on completed auto-updates
        // or newly detected pending addon updates (deduplicated per session).
        if ctx.ui.lock_or_recover().is_none() {
            if let Ok(msg) = &result {
                if msg.starts_with("Updated ") {
                    notify_once(&ctx, &format!("addon-updated:{msg}"), "add on me — Addons updated", msg);
                } else {
                    let pending = ctx.shared.read_or_recover().pending_update_keys();
                    if !pending.is_empty() {
                        let count = pending.len();
                        let key = format!("addon-pending:{}", pending.join(","));
                        let body = format!(
                            "{count} addon update{} ready to install in add on me.",
                            if count == 1 { " is" } else { "s are" }
                        );
                        notify_once(&ctx, &key, "Addon updates available", &body);
                    }
                }
            }
        }
        show_result(&ctx, result);
    });
    true
}

/// Runs up to `max_concurrent` media fetch jobs against a `JoinSet`, aborting and cancelling
/// in-flight (and optionally unspawned) slots cleanly whenever `gen_rx` changes or the window closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_bounded_media_fetches<I, Out, Fut>(
    ctx: &Ctx,
    gen_rx: &mut tokio::sync::watch::Receiver<u64>,
    my_gen: u64,
    max_concurrent: usize,
    pending: I,
    cancel_remaining_on_abort: bool,
    mut spawn_one: impl FnMut(markdown::ImageSource) -> Option<Fut>,
    mut on_done: impl FnMut(markdown::ImageSource, Out),
) -> bool
where
    I: IntoIterator<Item = markdown::ImageSource>,
    Out: Send + 'static,
    Fut: Future<Output = Out> + Send + 'static,
{
    let mut pending = pending.into_iter();
    let mut in_flight: HashSet<markdown::ImageSource> = HashSet::new();
    let mut tasks: tokio::task::JoinSet<(markdown::ImageSource, Out)> = tokio::task::JoinSet::new();

    let abort_and_cancel =
        |tasks: &mut tokio::task::JoinSet<_>, in_flight: &mut HashSet<markdown::ImageSource>, pending: I::IntoIter| {
            tasks.abort_all();
            let mut cancelled: Vec<markdown::ImageSource> = in_flight.drain().collect();
            if cancel_remaining_on_abort {
                cancelled.extend(pending);
            }
            if !cancelled.is_empty() {
                app::cancel_image_fetches(&ctx.shared, &cancelled);
            }
        };

    loop {
        if *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
            abort_and_cancel(&mut tasks, &mut in_flight, pending);
            return false;
        }
        while tasks.len() < max_concurrent {
            let Some(src) = pending.next() else {
                break;
            };
            let Some(fut) = spawn_one(src.clone()) else {
                continue;
            };
            if *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
                in_flight.insert(src);
                abort_and_cancel(&mut tasks, &mut in_flight, pending);
                return false;
            }
            in_flight.insert(src.clone());
            tasks.spawn(async move { (src, fut.await) });
        }
        if tasks.is_empty() {
            return true;
        }
        let next_res = tokio::select! {
            _ = gen_rx.changed() => {
                abort_and_cancel(&mut tasks, &mut in_flight, pending);
                return false;
            }
            res = tasks.join_next() => res,
        };
        let Some(res) = next_res else {
            return true;
        };
        if let Ok((src, out)) = res {
            in_flight.remove(&src);
            on_done(src, out);
        }
    }
}

fn spawn_icon_fetches_for(ctx: &Ctx, targets: Vec<markdown::ImageSource>) {
    if targets.is_empty() || ctx.ui.lock_or_recover().is_none() {
        return;
    }
    let mut gen_rx = ctx.window_gen.subscribe();
    let my_gen = *gen_rx.borrow();
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        const MAX_CONCURRENT_ICONS: usize = 8;
        let mut batch = Vec::new();
        let mut last_flush = std::time::Instant::now();
        let completed = run_bounded_media_fetches(
            &ctx,
            &mut gen_rx,
            my_gen,
            MAX_CONCURRENT_ICONS,
            targets,
            false,
            |src| {
                // Reserve one MediaCache slot lazily right before spawning so >256-icon catalogs
                // never fill the cache with `Loading` entries or starve expanded-card README images.
                let src = app::begin_image_fetches(&ctx.shared, vec![src]).into_iter().next()?;
                let (shared, api, ui_slot) = (ctx.shared.clone(), ctx.api.clone(), ctx.ui.clone());
                Some(async move {
                    if ui_slot.lock_or_recover().is_none() {
                        app::cancel_image_fetches(&shared, std::slice::from_ref(&src));
                        return None;
                    }
                    app::finish_icon_fetch(&shared, &api, src).await
                })
            },
            |src, img| {
                if let Some(img) = img {
                    batch.push((src, img));
                }
                if !batch.is_empty()
                    && (batch.len() >= 12 || last_flush.elapsed() >= std::time::Duration::from_millis(40))
                {
                    let to_patch = std::mem::take(&mut batch);
                    last_flush = std::time::Instant::now();
                    ctx.with_ui(move |ui| view_model::patch_icons(&ui, to_patch));
                }
            },
        )
        .await;
        if completed && !batch.is_empty() && *gen_rx.borrow() == my_gen && ctx.ui.lock_or_recover().is_some() {
            ctx.with_ui(move |ui| view_model::patch_icons(&ui, batch));
        }
    });
}

fn refresh_view_and_icons(ctx: &Ctx) {
    if let Some(targets) = refresh_view_returning_icons(ctx) {
        spawn_icon_fetches_for(ctx, targets);
    }
}

/// Pushes app state to the UI (leaves `install_dir` untouched so unsaved edits persist).
fn refresh_view(ctx: &Ctx) {
    let _ = refresh_view_returning_icons(ctx);
}

/// Coalesces rapid background media/icon completions into a single UI snapshot & repaint (~40ms window).
fn refresh_view_coalesced(ctx: &Ctx) {
    if ctx.ui.lock_or_recover().is_none() {
        return;
    }
    if ctx
        .refresh_pending
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        ctx.refresh_pending.store(false, Ordering::Release);
        refresh_view(&ctx);
    });
}

fn take_view_snapshot(ctx: &Ctx) -> (app::Snapshot, u64, usize, HashSet<String>) {
    let (mut snapshot, seq) = {
        let app = ctx.shared.read_or_recover();
        let seq = ctx.snapshot_seq.fetch_add(1, Ordering::SeqCst) + 1;
        (app.snapshot(), seq)
    };
    if ctx.auto_collapsed_sidebar.load(Ordering::Relaxed) {
        snapshot.sidebar_open = false;
    }
    let cols = ctx.grid_columns.load(Ordering::Relaxed).clamp(1, 4);
    let signing_in = ctx.signing_in.lock_or_recover().clone();
    (snapshot, seq, cols, signing_in)
}

fn apply_snapshot_to_ui(
    ui: &AppWindow,
    shared: &Shared,
    snapshot: app::Snapshot,
    cols: usize,
    signing_in: &HashSet<String>,
) {
    let was_expanded = !ui.get_expanded_key().is_empty();
    apply(ui, snapshot, cols, signing_in);
    if was_expanded && ui.get_expanded_key().is_empty() {
        shared.write_or_recover().set_expanded_key(String::new());
    }
}

/// Synchronously applies the latest snapshot directly on the UI thread (avoids 1-frame stale flashes).
fn refresh_view_sync(ctx: &Ctx, ui: &AppWindow) {
    let (snapshot, _, cols, signing_in) = take_view_snapshot(ctx);
    apply_snapshot_to_ui(ui, &ctx.shared, snapshot, cols, &signing_in);
}

fn refresh_view_returning_icons(ctx: &Ctx) -> Option<Vec<markdown::ImageSource>> {
    if ctx.ui.lock_or_recover().is_none() {
        return None;
    }
    let (mut snapshot, seq, cols, signing_in) = take_view_snapshot(ctx);
    let targets = std::mem::take(&mut snapshot.icon_targets);
    let shared = ctx.shared.clone();
    let snapshot_seq = ctx.snapshot_seq.clone();
    ctx.with_ui(move |ui| {
        if snapshot_seq.load(Ordering::SeqCst) == seq {
            apply_snapshot_to_ui(&ui, &shared, snapshot, cols, &signing_in);
        }
    });
    Some(targets)
}

fn show_result(ctx: &Ctx, result: Result<String>) {
    let (text, is_error) = match result {
        Ok(msg) => (msg, false),
        Err(e) => (format!("{e:#}"), true),
    };
    ctx.with_ui(move |ui| {
        set_status(&ui, &text, is_error);
        if !text.trim().is_empty() {
            show_toast(&ui, &text, is_error);
        }
    });
}
