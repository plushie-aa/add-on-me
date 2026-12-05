#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Addon Manager: downloads addon .zip files from addon servers and unpacks
//! them into an addon folder, keeping track of what it installed in a KDL
//! settings file (see settings.rs).
//!
//! The window can be closed to the system tray: the window is then dropped
//! entirely (no rendering, no widgets in memory) while the automatic update
//! checks keep running on the timer below. The tray icon (tray.rs) brings it
//! back. Start with `--tray` to begin that way.

mod addons_txt;
mod api;
mod app;
mod autostart;
mod credentials;
mod detected;
mod installer;
mod instance;
#[cfg(test)]
mod integration_tests;
mod markdown;
mod self_update;
mod settings;
mod tray;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    future::Future,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
};

use anyhow::Result;
use slint::{winit_030::WinitWindowAccessor, ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api::Api,
    app::{App, Shared, Snapshot},
};

slint::include_modules!();

/// What every callback needs.
#[derive(Clone)]
struct Ctx {
    shared: Shared,
    api: Api,
    runtime: tokio::runtime::Handle,
    /// The open window, if there is one (None while closed to the tray).
    ui: Arc<Mutex<Option<slint::Weak<AppWindow>>>>,
    tray: Arc<tray::Tray>,
    drawing: Drawing,
    /// Set by self-update right before quitting the event loop so `main` can
    /// release the single-instance lock, re-verify the on-disk SHA-256, and
    /// spawn the updated binary.
    restart_exe: Arc<Mutex<Option<(PathBuf, String)>>>,
    /// Prevents overlapping background self-update checks.
    checking_app_update: Arc<AtomicBool>,
    /// Prevents spawning overlapping native file dialogs on double-click.
    file_dialog_open: Arc<AtomicBool>,
    /// Generation counter per source URL so starting a new Discord login (or
    /// signing out / cancelling) immediately supersedes any earlier polling task.
    discord_logins: Arc<Mutex<HashMap<String, u64>>>,
    /// Source URLs currently waiting for the user to finish Discord OAuth in the browser.
    signing_in: Arc<Mutex<HashSet<String>>>,
    /// Pending updates shown in the Update Preview dialog alongside each item's checkbox state.
    pending_updates: Arc<Mutex<Vec<(app::PendingUpdate, bool)>>>,
    /// Parsed profile preview awaiting user confirmation in the Profile Import dialog.
    pending_profile_import: Arc<Mutex<Option<app::ProfileImportPreview>>>,
    /// Current responsive grid column count (1..=4), updated from window width.
    grid_columns: Arc<AtomicUsize>,
    /// Latest logical window `(width, height)` captured from resize events (flushed to settings).
    window_size: Arc<Mutex<Option<(u32, u32)>>>,
    /// Dedup keys for desktop notifications already shown in this session.
    notified_updates: Arc<Mutex<HashSet<String>>>,
}

/// How this run draws its window (decided once, at start-up).
#[derive(Clone, Copy)]
struct Drawing {
    /// With the graphics card, as far as the settings go.
    gpu: bool,
    /// SLINT_BACKEND is set, so the setting was not used.
    forced: bool,
}

thread_local! {
    /// The window itself lives on the main thread only.
    static WINDOW: RefCell<Option<AppWindow>> = const { RefCell::new(None) };
    /// UI-thread cache mapping live `Arc<DecodedImage>` pointers to `slint::Image`
    /// handles so repeated `refresh_view` / search / filter redraws skip RGBA copies.
    static IMAGE_CACHE: RefCell<HashMap<usize, (Weak<markdown::DecodedImage>, slint::Image)>> =
        RefCell::new(HashMap::new());
}

/// Converts a decoded RGBA image to a Slint image, reusing a cached texture on
/// the UI thread while the underlying `Arc<DecodedImage>` remains alive.
fn cached_slint_image(img: &Arc<markdown::DecodedImage>) -> slint::Image {
    let key = Arc::as_ptr(img) as usize;
    IMAGE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some((weak, existing)) = cache.get(&key) {
            if weak.strong_count() > 0 {
                return existing.clone();
            }
        }
        if cache.len() >= 256 {
            cache.retain(|_, (w, _)| w.strong_count() > 0);
        }
        let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&img.rgba, img.width, img.height);
        let slint_img = slint::Image::from_rgba8(buf);
        cache.insert(key, (Arc::downgrade(img), slint_img.clone()));
        slint_img
    })
}

impl Ctx {
    /// Runs `f` on the window in the UI thread, if the window exists.
    fn with_ui(&self, f: impl FnOnce(AppWindow) + Send + 'static) {
        if let Some(weak) = self.ui.lock().unwrap().clone() {
            let _ = weak.upgrade_in_event_loop(f);
        }
    }
}

#[cfg(windows)]
fn harden_windows_dll_search_order() {
    use windows_sys::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    unsafe {
        // Remove the current working directory from the legacy DLL search path.
        let empty: [u16; 1] = [0];
        SetDllDirectoryW(empty.as_ptr());
        // Restrict system DLL resolution to System32 so a planted DLL next to
        // add-on-me.exe (e.g. in Downloads) cannot side-load into this process.
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    harden_windows_dll_search_order();

    // Clean up any `.old` executable left over from a previous Windows self-update.
    self_update::cleanup_old_binaries();

    let start_in_tray = std::env::args().any(|a| a == "--tray");
    let settings_path = settings::default_path();

    // Only one Addon Manager at a time: a second start shows the first one's
    // window instead (or, with --tray, just leaves).
    let ctx_slot: Arc<Mutex<Option<Ctx>>> = Arc::default();
    let instance_guard = match instance::claim(&settings_path, !start_in_tray, {
        let ctx_slot = ctx_slot.clone();
        move || {
            if let Some(ctx) = ctx_slot.lock().unwrap().clone() {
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

    let runtime = tokio::runtime::Runtime::new()?;
    let bundled_path = settings::bundled_config_path();
    let (app, startup_message) = App::open_with_bundled(settings_path, bundled_path.as_deref());

    // How the window is drawn (Settings → Advanced → Drawing), unless the
    // SLINT_BACKEND variable overrides it:
    // - CPU (the default): Slint's software renderer. Without a graphics card
    //   it opens pages and dialogs about twice as fast as OpenGL, and uses
    //   far less memory (measured: about 30 MB instead of 150 MB).
    // - Graphics card: Slint's own default, which is OpenGL and falls back to
    //   the software renderer by itself when OpenGL can't be set up.
    let drawing = Drawing {
        gpu: app.settings.renderer == settings::Renderer::OpenGl,
        forced: std::env::var_os("SLINT_BACKEND").is_some(),
    };
    if !drawing.forced && !drawing.gpu {
        if let Err(e) = slint::BackendSelector::new().backend_name("winit".into()).renderer_name("software".into()).select() {
            eprintln!("could not choose the software renderer, using the default: {e}");
        }
    }
    // An extra certificate authority from the settings, if any; a broken one
    // is reported, and https then uses the system's authorities only.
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
    let ui: Arc<Mutex<Option<slint::Weak<AppWindow>>>> = Arc::default();
    let tray = tray::start(accent, {
        let ctx_slot = ctx_slot.clone();
        move |event| {
            let Some(ctx) = ctx_slot.lock().unwrap().clone() else { return };
            let _ = slint::invoke_from_event_loop(move || match event {
                tray::TrayEvent::Open => open_window(&ctx),
                tray::TrayEvent::CheckNow => update_all(&ctx),
                tray::TrayEvent::Quit => {
                    let _ = slint::quit_event_loop();
                }
                tray::TrayEvent::Available(_) => {}
            });
        }
    });
    let ctx = Ctx {
        shared: Arc::new(Mutex::new(app)),
        api,
        runtime: runtime.handle().clone(),
        ui,
        tray: Arc::new(tray),
        drawing,
        restart_exe: Arc::default(),
        checking_app_update: Arc::new(AtomicBool::new(false)),
        file_dialog_open: Arc::new(AtomicBool::new(false)),
        discord_logins: Arc::default(),
        signing_in: Arc::default(),
        pending_updates: Arc::default(),
        pending_profile_import: Arc::default(),
        grid_columns: Arc::new(AtomicUsize::new(2)),
        window_size: Arc::default(),
        notified_updates: Arc::default(),
    };
    *ctx_slot.lock().unwrap() = Some(ctx.clone());

    if let Some(msg) = &startup_message {
        eprintln!("{msg}");
    }
    if !start_in_tray {
        open_window(&ctx);
        if let Some(msg) = startup_message {
            ctx.with_ui(move |ui| set_status(&ui, &msg, true));
        }
    }

    // At start: with automatic updates on, check everything (which also shows
    // the selected source's list); otherwise just show the list.
    let (due, anything_to_list, app_update_due) = {
        let app = ctx.shared.lock().unwrap();
        let local = app.settings.addons.iter().any(|m| m.source.local_path().is_some());
        (
            app.auto_update_due(),
            !app.settings.sources.is_empty() || local,
            app.app_update_check_due_with(&ctx.api),
        )
    };
    if due {
        update_all(&ctx);
    } else if anything_to_list {
        run(&ctx, "Fetching the addon list…".into(), |c| async move { app::refresh(&c.shared, &c.api).await });
    }
    if app_update_due {
        spawn_background_app_update_check(&ctx);
    }

    // Then check again whenever the interval has passed. (Checked every 20
    // seconds; a check that comes due during another operation waits for it.)
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(20), {
        let ctx = ctx.clone();
        move || {
            let (due, app_due, refreshed_label) = {
                let app = ctx.shared.lock().unwrap();
                (
                    !app.busy && app.background_update_due(&ctx.api),
                    app.app_update_check_due_with(&ctx.api),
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

    // The loop keeps running with no window while the app sits in the tray.
    slint::run_event_loop_until_quit()?;

    // Cleanly tear down window, tray, runtime, and single-instance lock before
    // spawning a newly self-updated executable.
    flush_window_size(&ctx);
    let relaunch_in_tray = ctx.ui.lock().unwrap().is_none() && start_in_tray;
    let restart = ctx.restart_exe.lock().unwrap().take();
    WINDOW.with(|w| {
        if let Some(ui) = w.borrow_mut().take() {
            let _ = ui.hide();
        }
    });
    *ctx_slot.lock().unwrap() = None;
    drop(timer);
    drop(ctx);
    drop(runtime);
    drop(instance_guard);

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
            let _ = ui.show();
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
    *ctx.ui.lock().unwrap() = Some(ui.as_weak());
    let (first, saved_query, saved_size) = {
        let mut app = ctx.shared.lock().unwrap();
        // Activate lazy README Markdown parsing in the GUI (parse only the expanded card).
        app.set_expanded_key(String::new());
        (app.snapshot(), app.query.clone(), app.saved_window_size())
    };
    let signing_in = ctx.signing_in.lock().unwrap().clone();
    ui.window()
        .set_size(slint::LogicalSize::new(saved_size.0 as f32, saved_size.1 as f32));
    ui.set_install_dir(first.install_dir.clone().into());
    ui.set_accent_text(first.accent.clone().into());
    ui.set_self_update_url(first.self_update_url.clone().into());
    ui.set_self_update_key(first.self_update_key.clone().into());
    ui.set_search(saved_query.into());
    ui.set_can_browse(file_chooser().is_some());
    ui.set_running_gpu(ctx.drawing.gpu);
    ui.set_renderer_forced(ctx.drawing.forced);
    // Compute initial grid column count for the restored logical window width and sidebar state.
    let cols = grid_columns_for_width(saved_size.0 as f32, first.sidebar_open);
    ctx.grid_columns.store(cols, Ordering::Relaxed);
    apply(&ui, first, cols, &signing_in);
    spawn_icon_fetches(ctx);

    ui.on_refresh({
        let ctx = ctx.clone();
        move || run(&ctx, "Fetching the addon list…".into(), |c| async move { app::refresh(&c.shared, &c.api).await })
    });

    ui.on_refresh_source({
        let ctx = ctx.clone();
        move |key| {
            let key = key.to_string();
            run(&ctx, "Refreshing source…".into(), move |c| async move {
                app::refresh_source(&c.shared, &c.api, &key).await
            })
        }
    });

    ui.on_toggle_section({
        let ctx = ctx.clone();
        move |key| {
            ctx.shared.lock().unwrap().toggle_section(&key);
            refresh_view(&ctx);
            spawn_icon_fetches(&ctx);
        }
    });

    ui.on_set_sidebar_open({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |open| {
            let result = ctx.shared.lock().unwrap().set_sidebar_open(open);
            if let Some(ui) = weak.upgrade() {
                sync_grid_columns(&ctx, &ui, Some(open));
            }
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_select_source({
        let ctx = ctx.clone();
        move |key| {
            let result = ctx.shared.lock().unwrap().set_selected_source(&key);
            refresh_view(&ctx);
            spawn_icon_fetches(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_select_source_index({
        let ctx = ctx.clone();
        move |idx| {
            let key = WINDOW.with(|w| {
                use slint::Model;
                w.borrow()
                    .as_ref()
                    .and_then(|ui| ui.get_sidebar_sources().row_data(idx.max(0) as usize))
                    .map(|item| item.key.to_string())
            });
            if let Some(key) = key {
                let result = ctx.shared.lock().unwrap().set_selected_source(&key);
                refresh_view(&ctx);
                if let Err(e) = result {
                    show_result(&ctx, Err(e));
                }
            }
        }
    });

    ui.on_add_source({
        let ctx = ctx.clone();
        move || {
            let Some(ui) = WINDOW.with(|w| w.borrow().as_ref().map(|ui| ui.as_weak())).and_then(|w| w.upgrade()) else { return };
            let (name, url, key) = (
                ui.get_new_source_name().to_string(),
                ui.get_new_source_url().to_string(),
                ui.get_new_source_key().to_string(),
            );
            run(&ctx, "Adding the source…".into(), move |c| async move {
                let message = app::add_source(&c.shared, &c.api, &name, &url, &key).await?;
                // Clear the boxes, then show the new source's addons.
                c.with_ui(|ui| {
                    ui.set_new_source_name("".into());
                    ui.set_new_source_url("".into());
                    ui.set_new_source_key("".into());
                });
                let listed = app::refresh(&c.shared, &c.api).await.unwrap_or_else(|e| format!("{e:#}"));
                Ok(format!("{message} {listed}"))
            });
        }
    });

    ui.on_add_classic_catalog({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Adding the ArcheAge Classic catalog…".into(), move |c| async move {
                let message =
                    app::add_classic_source(&c.shared, &c.api, "ArcheAge Classic", api::CLASSIC_CATALOG_URL).await?;
                let listed = app::refresh(&c.shared, &c.api).await.unwrap_or_else(|e| format!("{e:#}"));
                Ok(format!("{message} {listed}"))
            });
        }
    });

    ui.on_remove_source({
        let ctx = ctx.clone();
        move |index| {
            let result = ctx.shared.lock().unwrap().remove_source(index.max(0) as usize);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_move_source({
        let ctx = ctx.clone();
        move |index, delta| {
            let result = ctx
                .shared
                .lock()
                .unwrap()
                .move_source(index.max(0) as usize, delta as isize);
            refresh_view(&ctx);
            if let Ok(msg) = &result {
                if !msg.is_empty() {
                    show_result(&ctx, result);
                }
            } else {
                show_result(&ctx, result);
            }
        }
    });

    ui.on_rename_source({
        let ctx = ctx.clone();
        move |index, name| {
            let result = ctx.shared.lock().unwrap().rename_source(index.max(0) as usize, &name);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_discord_sign_in({
        let ctx = ctx.clone();
        move |source_url| {
            let c = ctx.clone();
            let source_url = source_url.to_string();
            let attempt = {
                let mut map = ctx.discord_logins.lock().unwrap();
                let next = map.get(&source_url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(source_url.clone(), next);
                next
            };
            ctx.signing_in.lock().unwrap().insert(source_url.clone());
            refresh_view(&ctx);
            fn is_current(c: &Ctx, url: &str, gen: u64) -> bool {
                c.discord_logins.lock().unwrap().get(url).copied() == Some(gen)
            }
            fn clear_signing_in(c: &Ctx, url: &str, gen: u64) {
                if is_current(c, url, gen) {
                    c.signing_in.lock().unwrap().remove(url);
                    refresh_view(c);
                }
            }
            ctx.runtime.spawn(async move {
                let (login_id, verifier, auth_url) = match app::begin_discord_login(&c.shared, &c.api, &source_url).await {
                    Ok(v) => v,
                    Err(e) => {
                        clear_signing_in(&c, &source_url, attempt);
                        if is_current(&c, &source_url, attempt) {
                            show_result(&c, Err(e));
                        }
                        return;
                    }
                };
                let open_res = tokio::task::spawn_blocking(move || open_external_url(&auth_url, false))
                    .await
                    .unwrap_or_else(|e| Err(anyhow::anyhow!("opening browser failed: {e}")));
                if let Err(e) = open_res {
                    clear_signing_in(&c, &source_url, attempt);
                    if is_current(&c, &source_url, attempt) {
                        show_result(&c, Err(e));
                    }
                    return;
                }
                if !is_current(&c, &source_url, attempt) {
                    return;
                }
                show_result(
                    &c,
                    Ok("Opened Discord in your browser — complete sign-in there to connect this server.".into()),
                );
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
                let mut transient_errors = 0u32;
                while std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
                    if !is_current(&c, &source_url, attempt) {
                        return;
                    }
                    match app::poll_discord_login_once(&c.shared, &c.api, &source_url, &login_id, &verifier).await {
                        Ok(None) => {
                            transient_errors = 0;
                        }
                        Ok(Some(user)) => {
                            if !is_current(&c, &source_url, attempt) {
                                return;
                            }
                            c.signing_in.lock().unwrap().remove(&source_url);
                            let listed = app::refresh(&c.shared, &c.api)
                                .await
                                .unwrap_or_else(|e| format!("{e:#}"));
                            refresh_view(&c);
                            show_result(&c, Ok(format!("Signed in to Discord as @{}. {listed}", user.username)));
                            return;
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            let is_transient = msg.contains("could not reach") || msg.contains("timed out");
                            if is_transient && transient_errors < 5 {
                                transient_errors += 1;
                                continue;
                            }
                            clear_signing_in(&c, &source_url, attempt);
                            if is_current(&c, &source_url, attempt) {
                                show_result(&c, Err(e));
                            }
                            return;
                        }
                    }
                }
                clear_signing_in(&c, &source_url, attempt);
                if is_current(&c, &source_url, attempt) {
                    show_result(
                        &c,
                        Err(anyhow::anyhow!("Discord sign-in timed out after 5 minutes. Try again.")),
                    );
                }
            });
        }
    });

    ui.on_cancel_discord_sign_in({
        let ctx = ctx.clone();
        move |source_url| {
            let source_url = source_url.to_string();
            {
                let mut map = ctx.discord_logins.lock().unwrap();
                let next = map.get(&source_url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(source_url.clone(), next);
            }
            ctx.signing_in.lock().unwrap().remove(&source_url);
            refresh_view(&ctx);
            show_result(&ctx, Ok("Discord sign-in cancelled.".into()));
        }
    });

    ui.on_discord_sign_out({
        let ctx = ctx.clone();
        move |source_url| {
            let source_url = source_url.to_string();
            // Cancel any in-flight sign-in poll for this source.
            {
                let mut map = ctx.discord_logins.lock().unwrap();
                let next = map.get(&source_url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(source_url.clone(), next);
            }
            ctx.signing_in.lock().unwrap().remove(&source_url);
            let res = ctx.shared.lock().unwrap().sign_out_source(&source_url);
            refresh_view(&ctx);
            match res {
                Ok(msg) => {
                    show_result(&ctx, Ok(msg));
                    run(&ctx, "Refreshing after sign-out…".into(), move |c| async move {
                        app::refresh(&c.shared, &c.api).await
                    });
                }
                Err(e) => show_result(&ctx, Err(e)),
            }
        }
    });

    ui.on_set_install_dir({
        let ctx = ctx.clone();
        move |dir| {
            let (result, saved) = {
                let mut app = ctx.shared.lock().unwrap();
                let r = app.set_install_dir(&dir);
                let s = r.is_ok().then(|| app.install_dir_display());
                (r, s)
            };
            if let Some(saved) = saved {
                // Show the folder as saved (e.g. with ~ expanded).
                ctx.with_ui(move |ui| ui.set_install_dir(saved.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_auto_detect_install_dir({
        let ctx = ctx.clone();
        move |on| {
            let (result, saved) = {
                let mut app = ctx.shared.lock().unwrap();
                let r = app.set_auto_detect_install_dir(on);
                let s = r.is_ok().then(|| app.install_dir_display());
                (r, s)
            };
            if let Some(saved) = saved {
                ctx.with_ui(move |ui| ui.set_install_dir(saved.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_install({
        let ctx = ctx.clone();
        move |source_url, id| {
            let (source_url, id) = (source_url.to_string(), id.to_string());
            run(&ctx, format!("Downloading {id}…"), move |c| async move {
                app::install(&c.shared, &c.api, &source_url, &id).await
            })
        }
    });

    ui.on_install_local({
        let ctx = ctx.clone();
        move |path| {
            let path = path.to_string();
            ctx.with_ui(|ui| ui.set_local_error("".into()));
            run(&ctx, "Installing from the zip…".into(), move |c| async move {
                match app::install_local(&c.shared, &c.api, &path).await {
                    Ok(message) => {
                        c.with_ui(|ui| {
                            ui.set_local_zip("".into());
                            ui.set_show_local(false);
                        });
                        Ok(message)
                    }
                    Err(e) => {
                        // Shown in the dialog, which stays open to try again.
                        let why = format!("{e:#}");
                        c.with_ui(move |ui| ui.set_local_error(why.into()));
                        Err(e)
                    }
                }
            })
        }
    });

    ui.on_install_github({
        let ctx = ctx.clone();
        move |url, branch, folder| {
            let (url, branch, folder) = (url.to_string(), branch.to_string(), folder.to_string());
            ctx.with_ui(|ui| ui.set_local_error("".into()));
            run(&ctx, "Downloading addon from GitHub…".into(), move |c| async move {
                match app::install_github(&c.shared, &c.api, &url, &branch, &folder).await {
                    Ok(message) => {
                        c.with_ui(|ui| {
                            ui.set_github_url("".into());
                            ui.set_github_branch("".into());
                            ui.set_github_folder("".into());
                            ui.set_show_local(false);
                        });
                        Ok(message)
                    }
                    Err(e) => {
                        let why = format!("{e:#}");
                        c.with_ui(move |ui| ui.set_local_error(why.into()));
                        Err(e)
                    }
                }
            })
        }
    });

    ui.on_browse({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, ZIP_DIALOG, |ctx, path| {
                ctx.with_ui(move |ui| {
                    ui.set_local_zip(path.into());
                    ui.set_local_error("".into());
                });
            });
        }
    });

    ui.on_set_enabled({
        let ctx = ctx.clone();
        move |id, enabled| {
            let id = id.to_string();
            let verb = if enabled { "Enabling" } else { "Disabling" };
            run(&ctx, format!("{verb} {id}…"), move |c| async move {
                app::set_enabled(&c.shared, &id, enabled).await
            })
        }
    });

    ui.on_toggle_file_sync({
        let ctx = ctx.clone();
        move |source_url, id, target, enabled| {
            let source_url = source_url.to_string();
            let id = id.to_string();
            let target = target.to_string();
            let verb = if enabled { "Enabling sync for" } else { "Disabling sync for" };
            run(&ctx, format!("{verb} {target}…"), move |c| async move {
                app::set_file_sync(&c.shared, &c.api, &source_url, &id, &target, enabled).await
            })
        }
    });

    ui.on_remove({
        let ctx = ctx.clone();
        move |id| {
            let id = id.to_string();
            run(&ctx, format!("Removing {id}…"), move |c| async move { app::remove(&c.shared, &id).await })
        }
    });

    ui.on_open_url({
        let ctx = ctx.clone();
        move |url| {
            let url = url.to_string();
            let allow_http = ctx.shared.lock().unwrap().settings.allow_http;
            if let Err(e) = open_external_url(&url, allow_http) {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_open_folder({
        let ctx = ctx.clone();
        move |path| {
            let path = path.to_string();
            if let Err(e) = open_local_folder(Path::new(&path)) {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_set_auto_update({
        let ctx = ctx.clone();
        move |on, minutes| {
            let result = ctx.shared.lock().unwrap().set_auto_update(on, minutes.max(1) as u32);
            show_result(&ctx, result);
        }
    });

    ui.on_set_tray_notifications({
        let ctx = ctx.clone();
        move |on| {
            let result = ctx.shared.lock().unwrap().set_tray_notifications(on);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_autostart({
        let ctx = ctx.clone();
        move |on| {
            let result = ctx.shared.lock().unwrap().set_autostart(on);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_respond_autostart_prompt({
        let ctx = ctx.clone();
        move |enable| {
            let result = ctx.shared.lock().unwrap().respond_autostart_prompt(enable);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_export_profile({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, SAVE_PROFILE_DIALOG, |ctx, path| {
                let result = ctx.shared.lock().unwrap().export_profile(Path::new(&path));
                show_result(&ctx, result);
            });
        }
    });

    ui.on_import_profile({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, OPEN_PROFILE_DIALOG, |ctx, path| {
                let c = ctx.clone();
                let profile_path = PathBuf::from(path);
                ctx.runtime.spawn(async move {
                    match app::preview_import_profile(&c.shared, profile_path).await {
                        Ok(preview) => {
                            let display_path = preview.path.display().to_string();
                            let items = preview.items.clone();
                            let unpinned = preview.has_unpinned_sources;
                            *c.pending_profile_import.lock().unwrap() = Some(preview);
                            c.with_ui(move |ui| {
                                ui.set_profile_import_path(display_path.into());
                                ui.set_profile_import_items(ModelRc::from(Rc::new(VecModel::from(
                                    items.into_iter().map(SharedString::from).collect::<Vec<_>>(),
                                ))));
                                ui.set_profile_import_unpinned(unpinned);
                                ui.set_show_profile_import(true);
                            });
                        }
                        Err(e) => show_result(&c, Err(e)),
                    }
                });
            });
        }
    });

    ui.on_confirm_import_profile({
        let ctx = ctx.clone();
        move || {
            let Some(preview) = ctx.pending_profile_import.lock().unwrap().take() else {
                return;
            };
            run(&ctx, "Importing addon profile…".into(), move |c| async move {
                app::import_reviewed_profile(&c.shared, &c.api, preview).await
            });
        }
    });

    ui.on_cancel_import_profile({
        let ctx = ctx.clone();
        move || {
            *ctx.pending_profile_import.lock().unwrap() = None;
        }
    });

    ui.on_set_self_update_enabled({
        let ctx = ctx.clone();
        move |on| {
            let result = ctx.shared.lock().unwrap().set_self_update_enabled(on);
            refresh_view(&ctx);
            show_result(&ctx, result);
            if on && ctx.shared.lock().unwrap().app_update_check_due_with(&ctx.api) {
                spawn_background_app_update_check(&ctx);
            }
        }
    });

    ui.on_save_self_update({
        let ctx = ctx.clone();
        move || {
            let Some(ui) = WINDOW
                .with(|w| w.borrow().as_ref().map(|ui| ui.as_weak()))
                .and_then(|w| w.upgrade())
            else {
                return;
            };
            let (url, key) = (
                ui.get_self_update_url().to_string(),
                ui.get_self_update_key().to_string(),
            );
            run(&ctx, "Saving app update server…".into(), move |c| async move {
                let message = app::configure_self_update(&c.shared, &c.api, &url, &key).await?;
                let (saved_url, saved_key) = {
                    let app = c.shared.lock().unwrap();
                    (
                        app.settings.self_update.url.clone().unwrap_or_default(),
                        app.settings.self_update.key.clone().unwrap_or_default(),
                    )
                };
                let check_now = !saved_url.is_empty();
                c.with_ui(move |ui| {
                    ui.set_self_update_url(saved_url.into());
                    ui.set_self_update_key(saved_key.into());
                });
                if check_now {
                    let checked = app::check_app_update(&c.shared, &c.api)
                        .await
                        .unwrap_or_else(|e| format!("{e:#}"));
                    Ok(format!("{message} {checked}"))
                } else {
                    Ok(message)
                }
            });
        }
    });

    ui.on_check_app_update({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Checking for add on me updates…".into(), |c| async move {
                app::check_app_update(&c.shared, &c.api).await
            });
        }
    });

    ui.on_apply_app_update({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Downloading and verifying add on me update…".into(), |c| async move {
                let exe = std::env::current_exe()
                    .map_err(|e| anyhow::anyhow!("could not locate the running executable: {e}"))?;
                let (replaced, expected_sha, message) = app::apply_app_update(&c.shared, &c.api, exe).await?;
                *c.restart_exe.lock().unwrap() = Some((replaced, expected_sha));
                let _ = slint::quit_event_loop();
                Ok(message)
            });
        }
    });

    ui.on_dismiss_app_update({
        let ctx = ctx.clone();
        move || {
            ctx.shared.lock().unwrap().dismiss_app_update();
            refresh_view(&ctx);
        }
    });

    ui.on_update_all({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Checking for updates…".into(), |c| async move {
                let (pending, warnings) = app::preview_updates(&c.shared, &c.api).await?;
                if pending.is_empty() {
                    if warnings.is_empty() {
                        return Ok("Everything is up to date.".into());
                    }
                    anyhow::bail!("Everything reachable is up to date. Problems: {}", warnings.join("; "));
                }
                let count = pending.len();
                let note = if warnings.is_empty() {
                    String::new()
                } else {
                    format!("Some sources could not be reached: {}", warnings.join("; "))
                };
                let entries: Vec<(app::PendingUpdate, bool)> =
                    pending.into_iter().map(|u| (u, true)).collect();
                *c.pending_updates.lock().unwrap() = entries.clone();
                c.with_ui(move |ui| {
                    sync_update_preview_ui(&ui, &entries);
                    ui.set_update_preview_note(note.into());
                    ui.set_show_update_preview(true);
                });
                Ok(if count == 1 {
                    "1 addon update available.".into()
                } else {
                    format!("{count} addon updates available.")
                })
            });
        }
    });

    ui.on_toggle_update_preview_item({
        let ctx = ctx.clone();
        move |index| {
            let entries = {
                let mut list = ctx.pending_updates.lock().unwrap();
                if let Some((_, sel)) = list.get_mut(index.max(0) as usize) {
                    *sel = !*sel;
                }
                list.clone()
            };
            ctx.with_ui(move |ui| sync_update_preview_ui(&ui, &entries));
        }
    });

    ui.on_select_all_update_preview({
        let ctx = ctx.clone();
        move |selected| {
            let entries = {
                let mut list = ctx.pending_updates.lock().unwrap();
                for (_, sel) in list.iter_mut() {
                    *sel = selected;
                }
                list.clone()
            };
            ctx.with_ui(move |ui| sync_update_preview_ui(&ui, &entries));
        }
    });

    ui.on_confirm_update_all({
        let ctx = ctx.clone();
        move || {
            let selected: HashSet<String> = ctx
                .pending_updates
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, sel)| *sel)
                .map(|(u, _)| u.id.clone())
                .collect();
            if selected.is_empty() {
                return;
            }
            update_selected(&ctx, Some(selected));
        }
    });

    ui.on_apply_bundled_config({
        let ctx = ctx.clone();
        move || {
            let result = ctx.shared.lock().unwrap().accept_bundled_config();
            if result.is_ok() {
                let accent = ctx.shared.lock().unwrap().settings.accent.clone();
                ctx.with_ui(move |ui| ui.set_accent_text(accent.into()));
            }
            refresh_view(&ctx);
            let ok = result.is_ok();
            show_result(&ctx, result);
            if ok {
                run(&ctx, "Fetching the addon list…".into(), |c| async move {
                    app::refresh(&c.shared, &c.api).await
                });
            }
        }
    });

    ui.on_ignore_bundled_config({
        let ctx = ctx.clone();
        move || {
            let result = ctx.shared.lock().unwrap().ignore_bundled_config();
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_accent({
        let ctx = ctx.clone();
        move |text| {
            let result = ctx.shared.lock().unwrap().set_accent(&text);
            if result.is_ok() {
                let accent = ctx.shared.lock().unwrap().settings.accent.clone();
                ctx.with_ui(move |ui| ui.set_accent_text(accent.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_renderer({
        let ctx = ctx.clone();
        move |gpu| {
            let renderer = if gpu { settings::Renderer::OpenGl } else { settings::Renderer::Software };
            let result = ctx.shared.lock().unwrap().set_renderer(renderer);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_development({
        let ctx = ctx.clone();
        move |allow_http, allow_unsigned| {
            let result = ctx.shared.lock().unwrap().set_development(allow_http, allow_unsigned);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_sort({
        let ctx = ctx.clone();
        move |index, descending| {
            let sort = settings::SortBy::ALL[(index.max(0) as usize).min(settings::SortBy::ALL.len() - 1)];
            let result = {
                let mut app = ctx.shared.lock().unwrap();
                let installed_first = app.settings.installed_first;
                app.set_list_order(sort, descending, installed_first)
            };
            refresh_view(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_set_installed_first({
        let ctx = ctx.clone();
        move |installed_first| {
            let result = {
                let mut app = ctx.shared.lock().unwrap();
                let (sort, descending) = (app.settings.sort, app.settings.descending);
                app.set_list_order(sort, descending, installed_first)
            };
            refresh_view(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_set_view_mode({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |grid| {
            if let Some(ui) = weak.upgrade() {
                let cols = window_grid_columns(&ui, None);
                ctx.grid_columns.store(cols, Ordering::Relaxed);
            }
            let mode = if grid { settings::ViewMode::Grid } else { settings::ViewMode::List };
            let result = ctx.shared.lock().unwrap().set_view_mode(mode);
            refresh_view(&ctx);
            if let Err(e) = result {
                show_result(&ctx, Err(e));
            }
        }
    });

    ui.on_set_filter({
        let ctx = ctx.clone();
        move |idx| {
            ctx.shared.lock().unwrap().filter = app::FilterBy::from_index(idx);
            refresh_view(&ctx);
            spawn_icon_fetches(&ctx);
        }
    });

    // 80 ms debounce for search typing; clearing the search box applies immediately.
    let search_timer = Rc::new(slint::Timer::default());
    let pending_query = Rc::new(RefCell::new(String::new()));
    ui.on_search_changed({
        let ctx = ctx.clone();
        let search_timer = search_timer.clone();
        let pending_query = pending_query.clone();
        move |text| {
            let q = text.to_string();
            if q.is_empty() {
                search_timer.stop();
                *pending_query.borrow_mut() = String::new();
                ctx.shared.lock().unwrap().query.clear();
                refresh_view(&ctx);
                spawn_icon_fetches(&ctx);
                return;
            }
            *pending_query.borrow_mut() = q;
            let ctx = ctx.clone();
            let pending_query = pending_query.clone();
            search_timer.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(80),
                move || {
                    ctx.shared.lock().unwrap().query = pending_query.borrow().clone();
                    refresh_view(&ctx);
                    spawn_icon_fetches(&ctx);
                },
            );
        }
    });

    ui.on_expanded_changed({
        let ctx = ctx.clone();
        move |key| {
            ctx.shared.lock().unwrap().set_expanded_key(key.to_string());
            refresh_view(&ctx);
        }
    });

    ui.on_copied_to_clipboard({
        let ctx = ctx.clone();
        move || show_result(&ctx, Ok("Copied to clipboard.".into()))
    });

    ui.on_dismiss_status({
        let ctx = ctx.clone();
        move || ctx.with_ui(|ui| set_status(&ui, "", false))
    });

    ui.on_open_details({
        let ctx = ctx.clone();
        move |source_url, id| {
            let (source_url, id) = (source_url.to_string(), id.to_string());
            let (repo, branch, initial_images) = app::readme_targets_for(&ctx.shared, &source_url, &id);
            let readme_job = (!repo.is_empty())
                .then(|| app::begin_readme_fetch(&ctx.shared, &repo, &branch))
                .flatten();
            let initial_image_jobs = if readme_job.is_none() {
                app::begin_image_fetches(&ctx.shared, initial_images)
            } else {
                Vec::new()
            };
            if readme_job.is_none() && initial_image_jobs.is_empty() {
                return;
            }
            refresh_view(&ctx);
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let image_jobs = if let Some((raw_base, r, b)) = readme_job {
                    app::finish_readme_fetch(&ctx.shared, &ctx.api, &raw_base, &r, &b).await;
                    refresh_view(&ctx);
                    let (_, _, images) = app::readme_targets_for(&ctx.shared, &source_url, &id);
                    let jobs = app::begin_image_fetches(&ctx.shared, images);
                    if !jobs.is_empty() {
                        refresh_view(&ctx);
                    }
                    jobs
                } else {
                    initial_image_jobs
                };
                if image_jobs.is_empty() {
                    return;
                }
                let sem = Arc::new(tokio::sync::Semaphore::new(4));
                let mut tasks = tokio::task::JoinSet::new();
                for src in image_jobs {
                    let permit = sem.clone().acquire_owned().await.ok();
                    let shared = ctx.shared.clone();
                    let api = ctx.api.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        app::finish_image_fetch(&shared, &api, src).await;
                    });
                }
                while tasks.join_next().await.is_some() {
                    refresh_view(&ctx);
                }
            });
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
            match event {
                WindowEvent::Resized(size) => {
                    let scale = ui.window().scale_factor().max(0.5);
                    let logical_w = size.width as f32 / scale;
                    let logical_h = size.height as f32 / scale;
                    if logical_w > 0.0 {
                        let cols = grid_columns_for_width(logical_w, ui.get_sidebar_open());
                        let prev = ctx.grid_columns.swap(cols, Ordering::Relaxed);
                        if prev != cols
                            && ctx.shared.lock().unwrap().settings.view_mode == settings::ViewMode::Grid
                        {
                            refresh_view(&ctx);
                        }
                    }
                    let w = logical_w.round() as u32;
                    let h = logical_h.round() as u32;
                    // Ignore minimized (0x0) or transient tiny sizes on Windows.
                    if w >= settings::MIN_WINDOW_WIDTH && h >= settings::MIN_WINDOW_HEIGHT {
                        *ctx.window_size.lock().unwrap() = Some((w, h));
                        let save_ctx = ctx.clone();
                        resize_save_timer.start(
                            slint::TimerMode::SingleShot,
                            std::time::Duration::from_millis(500),
                            move || flush_window_size(&save_ctx),
                        );
                    }
                }
                WindowEvent::HoveredFile(_) => {
                    if !ui.get_busy()
                        && !ui.get_show_bundled_prompt()
                        && !ui.get_show_autostart_prompt()
                        && ui.get_show_local()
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
                        || ui.get_show_bundled_prompt()
                        || ui.get_show_autostart_prompt()
                    {
                        return EventResult::Propagate;
                    }
                    let dialog_open = ui.get_show_local();
                    match validate_dropped_zip_path(path) {
                        Ok(zip_str) => {
                            ui.set_local_install_mode(0);
                            ui.set_local_zip(zip_str.into());
                            ui.set_local_error("".into());
                            ui.set_show_local(true);
                        }
                        Err(msg) if dialog_open => {
                            ui.set_local_error(msg.into());
                        }
                        Err(_) => {}
                    }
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

/// Responsive grid column count for the given logical window width and sidebar state.
fn grid_columns_for_width(logical_window_width: f32, sidebar_open: bool) -> usize {
    let content = logical_window_width - if sidebar_open { 204.0 } else { 0.0 };
    if content >= 1200.0 {
        4
    } else if content >= 880.0 {
        3
    } else if content >= 560.0 {
        2
    } else {
        1
    }
}

/// Computes the responsive grid column count for the current live window size.
fn window_grid_columns(ui: &AppWindow, sidebar_override: Option<bool>) -> usize {
    let scale = ui.window().scale_factor().max(0.5);
    let phys_w = ui.window().size().width;
    let logical_w = if phys_w > 0 { phys_w as f32 / scale } else { 860.0 };
    let sidebar = sidebar_override.unwrap_or_else(|| ui.get_sidebar_open());
    grid_columns_for_width(logical_w, sidebar)
}

/// Updates `ctx.grid_columns` for the current window size and reflows the Grid if needed.
fn sync_grid_columns(ctx: &Ctx, ui: &AppWindow, sidebar_override: Option<bool>) {
    let cols = window_grid_columns(ui, sidebar_override);
    let prev = ctx.grid_columns.swap(cols, Ordering::Relaxed);
    if prev != cols && ctx.shared.lock().unwrap().settings.view_mode == settings::ViewMode::Grid {
        refresh_view(ctx);
    }
}

/// Opens a validated `https://` URL (or `http://` only when `allow_http` is enabled)
/// in the user's default browser.
fn open_external_url(raw: &str, allow_http: bool) -> Result<()> {
    let url = reqwest::Url::parse(raw.trim()).map_err(|_| anyhow::anyhow!("not a valid URL: {raw:?}"))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        "http" => anyhow::bail!("refusing to open plain http:// link (enable Settings → Development → Allow plain http to allow it)"),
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
        let res = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL) };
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

/// Opens a verified existing local directory (refusing symlinks) in the OS file manager.
fn open_local_folder(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        anyhow::bail!("no folder path is set");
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
    #[cfg(windows)]
    {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = path
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let res = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL) };
        if (res as isize) <= 32 {
            anyhow::bail!("could not open folder {}", path.display());
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(path)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(path)
            .spawn()
            .map_err(|e| anyhow::anyhow!("could not open folder {}: {e}", path.display()))?;
        Ok(())
    }
}

/// The desktop's file chooser capability, if available.
fn file_chooser() -> Option<&'static str> {
    #[cfg(windows)]
    {
        Some("win32")
    }
    #[cfg(not(windows))]
    {
        ["zenity", "kdialog"].into_iter().find(|program| {
            std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
        })
    }
}

#[cfg(windows)]
fn win32_file_dialog(title: &str, filter: &str, def_ext: Option<&str>, default_name: &str, save: bool) -> Option<String> {
    use windows_sys::Win32::{
        System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
        UI::Controls::Dialogs::{
            GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
            OFN_PATHMUSTEXIST, OPENFILENAMEW,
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

#[derive(Clone, Copy)]
struct FileDialogSpec {
    title: &'static str,
    /// Win32 double-NUL-terminated filter string.
    #[cfg(windows)]
    win_filter: &'static str,
    #[cfg(windows)]
    def_ext: Option<&'static str>,
    /// Zenity filter spec (e.g. `"Addon zips | *.zip"`).
    #[cfg(not(windows))]
    zenity_filter: &'static str,
    /// kdialog glob pattern (e.g. `"*.zip"`).
    #[cfg(not(windows))]
    kdialog_glob: &'static str,
    default_name: &'static str,
    save: bool,
}

const ZIP_DIALOG: FileDialogSpec = FileDialogSpec {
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

const OPEN_PROFILE_DIALOG: FileDialogSpec = FileDialogSpec {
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

const SAVE_PROFILE_DIALOG: FileDialogSpec = FileDialogSpec {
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

/// Opens a native file dialog on a background thread (guarded so double-clicks
/// cannot stack multiple dialogs) and passes any chosen path to `on_picked`.
fn spawn_file_dialog(ctx: &Ctx, spec: FileDialogSpec, on_picked: impl FnOnce(Ctx, String) + Send + 'static) {
    if ctx
        .file_dialog_open
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let picked = choose_file(spec);
        ctx.file_dialog_open.store(false, Ordering::SeqCst);
        if let Some(path) = picked {
            on_picked(ctx, path);
        }
    });
}

/// Shows one native open/save file dialog described by `spec`.
fn choose_file(spec: FileDialogSpec) -> Option<String> {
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
                args.push("--file-filter=All files | *".into());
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

/// Drops the window; the update timer and the tray icon carry on.
fn close_to_tray(ctx: &Ctx) {
    flush_window_size(ctx);
    *ctx.ui.lock().unwrap() = None;
    ctx.shared.lock().unwrap().set_expanded_key(String::new());
    // Dropped from the event loop rather than inside one of its own callbacks.
    let _ = slint::invoke_from_event_loop(|| {
        IMAGE_CACHE.with(|c| c.borrow_mut().clear());
        if let Some(ui) = WINDOW.with(|w| w.borrow_mut().take()) {
            let _ = ui.hide();
            drop(ui);
            // Hand the freed memory back to the system (glibc keeps it otherwise).
            #[cfg(target_os = "linux")]
            unsafe {
                libc::malloc_trim(0);
            }
        }
    });
}

fn update_all(ctx: &Ctx) {
    update_selected(ctx, None);
}

fn update_selected(ctx: &Ctx, only_ids: Option<HashSet<String>>) {
    let label = match &only_ids {
        Some(ids) if ids.len() == 1 => "Updating 1 selected addon…".into(),
        Some(ids) => format!("Updating {} selected addons…", ids.len()),
        None => "Checking for updates…".into(),
    };
    run(ctx, label, move |c| async move {
        app::update_selected(&c.shared, &c.api, only_ids.as_ref()).await
    });
}

/// Persists the latest captured logical window size to `settings.kdl`.
fn flush_window_size(ctx: &Ctx) {
    let Some((w, h)) = *ctx.window_size.lock().unwrap() else {
        return;
    };
    let _ = ctx.shared.lock().unwrap().set_window_size(w, h);
}

/// Sends a desktop/tray notification once per `dedup_key` when notifications
/// are enabled in Settings.
fn notify_once(ctx: &Ctx, dedup_key: &str, title: &str, body: &str) {
    if !ctx.shared.lock().unwrap().settings.tray_notifications {
        return;
    }
    if !ctx.notified_updates.lock().unwrap().insert(dedup_key.to_string()) {
        return;
    }
    ctx.tray.notify(title, body);
}

/// Checks for an app self-update in the background without blocking addon
/// operations; updates the window banner and emits a desktop notification when
/// a newer signed release is found.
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
            .lock()
            .unwrap()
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

/// Runs one operation in the background, showing `busy_message` meanwhile
/// and the result when it ends. Only one operation runs at a time.
fn run<F, Fut>(ctx: &Ctx, busy_message: String, op: F)
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    {
        let mut app = ctx.shared.lock().unwrap();
        if app.busy {
            return;
        }
        app.busy = true;
    }
    ctx.with_ui(move |ui| {
        ui.set_busy(true);
        ui.set_download_progress(-1.0);
        set_status(&ui, &busy_message, false);
    });
    let mut op_ctx = ctx.clone();
    op_ctx.api = ctx.api.with_progress({
        let progress_ctx = ctx.clone();
        Arc::new(move |what, done, total| {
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
            Err(e) => Err(anyhow::anyhow!("That stopped unexpectedly ({e}). Nothing further was changed; try again.")),
        };
        ctx.shared.lock().unwrap().busy = false;
        ctx.with_ui(|ui| ui.set_download_progress(-1.0));
        refresh_view(&ctx);
        spawn_icon_fetches(&ctx);
        // When running minimized in the tray, notify on completed auto-updates
        // or newly detected pending addon updates (deduplicated per session).
        if ctx.ui.lock().unwrap().is_none() {
            if let Ok(msg) = &result {
                if msg.starts_with("Updated ") {
                    notify_once(&ctx, &format!("addon-updated:{msg}"), "add on me — Addons updated", msg);
                } else {
                    let mut pending: Vec<String> = {
                        let app = ctx.shared.lock().unwrap();
                        app.items()
                            .into_iter()
                            .filter_map(|item| match item {
                                app::Item::Addon(r) if r.action == "Update" => Some(format!("{}@{}", r.id, r.version)),
                                _ => None,
                            })
                            .collect()
                    };
                    pending.sort();
                    pending.dedup();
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
}

/// Fetches any uncached addon icons referenced by the current list in the
/// background (up to 8 concurrent downloads), refreshing the window in small batches.
fn spawn_icon_fetches(ctx: &Ctx) {
    let targets = app::icon_targets(&ctx.shared);
    let jobs = app::begin_image_fetches(&ctx.shared, targets);
    if jobs.is_empty() {
        return;
    }
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut tasks = tokio::task::JoinSet::new();
        for src in jobs {
            let permit = sem.clone().acquire_owned().await.ok();
            let shared = ctx.shared.clone();
            let api = ctx.api.clone();
            tasks.spawn(async move {
                let _permit = permit;
                app::finish_image_fetch(&shared, &api, src).await;
            });
        }
        let mut done = 0usize;
        while tasks.join_next().await.is_some() {
            done += 1;
            if done.is_multiple_of(8) {
                refresh_view(&ctx);
            }
        }
        refresh_view(&ctx);
    });
}

/// Pushes the current state to the window (all but the addon folder box, which
/// is left alone so unsaved typing isn't lost). Safe to call from any thread.
fn refresh_view(ctx: &Ctx) {
    if ctx.ui.lock().unwrap().is_none() {
        return;
    }
    let snapshot = ctx.shared.lock().unwrap().snapshot();
    let cols = ctx.grid_columns.load(Ordering::Relaxed).clamp(1, 4);
    let signing_in = ctx.signing_in.lock().unwrap().clone();
    ctx.with_ui(move |ui| apply(&ui, snapshot, cols, &signing_in));
}

fn sync_update_preview_ui(ui: &AppWindow, entries: &[(app::PendingUpdate, bool)]) {
    let mut selected_count = 0usize;
    let mut selected_bytes = 0u64;
    let items: Vec<UpdatePreviewItem> = entries
        .iter()
        .map(|(u, selected)| {
            if *selected {
                selected_count += 1;
                selected_bytes = selected_bytes.saturating_add(u.size);
            }
            UpdatePreviewItem {
                id: u.id.clone().into(),
                name: u.name.clone().into(),
                source_name: u.source_name.clone().into(),
                old_version: u.old_version.clone().into(),
                new_version: u.new_version.clone().into(),
                size: if u.size > 0 { app::human_size(u.size).into() } else { "".into() },
                summary: u.summary.clone().into(),
                selected: *selected,
            }
        })
        .collect();
    ui.set_update_preview_items(ModelRc::from(Rc::new(VecModel::from(items))));
    ui.set_update_preview_selected_count(selected_count as i32);
    ui.set_update_preview_total_size(
        if selected_bytes > 0 {
            app::human_size(selected_bytes).into()
        } else {
            "".into()
        },
    );
}

fn show_result(ctx: &Ctx, result: Result<String>) {
    let (text, is_error) = match result {
        Ok(msg) => (msg, false),
        Err(e) => (format!("{e:#}"), true),
    };
    ctx.with_ui(move |ui| set_status(&ui, &text, is_error));
}

fn set_status(ui: &AppWindow, text: &str, is_error: bool) {
    ui.set_status(text.into());
    ui.set_status_is_error(is_error);
}

/// Parses `#rrggbb`.
fn parse_color(hex: &str) -> Option<slint::Color> {
    let v = u32::from_str_radix(hex.strip_prefix('#')?, 16).ok()?;
    Some(slint::Color::from_rgb_u8((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

fn apply(ui: &AppWindow, s: Snapshot, grid_columns: usize, signing_in: &HashSet<String>) {
    if let Some(accent) = parse_color(&s.accent) {
        let theme = ui.global::<Theme>();
        theme.set_accent(accent);
        // Dark text on light accents, white on dark ones.
        let luminance = 0.2126 * accent.red() as f32 + 0.7152 * accent.green() as f32 + 0.0722 * accent.blue() as f32;
        theme.set_on_accent(if luminance > 140.0 {
            slint::Color::from_rgb_u8(0, 0, 0)
        } else {
            slint::Color::from_rgb_u8(255, 255, 255)
        });
    }
    ui.set_allow_http(s.allow_http);
    ui.set_allow_unsigned(s.allow_unsigned);
    ui.set_use_gpu(s.renderer == settings::Renderer::OpenGl);
    let sort_names: Vec<SharedString> = settings::SortBy::ALL.iter().map(|s| s.label().into()).collect();
    ui.set_sort_names(ModelRc::from(Rc::new(VecModel::from(sort_names))));
    ui.set_sort_index(settings::SortBy::ALL.iter().position(|x| *x == s.sort).unwrap_or(0) as i32);
    ui.set_sort_descending(s.descending);
    ui.set_installed_first(s.installed_first);
    ui.set_grid_view(s.view_mode == settings::ViewMode::Grid);
    ui.set_sidebar_open(s.sidebar_open);
    ui.set_selected_source(s.selected_source.into());
    let has_servers = s.sidebar_sources.iter().any(|it| it.kind == "server");
    let has_local = s
        .sidebar_sources
        .iter()
        .any(|it| matches!(it.kind, "github" | "local" | "other"));
    let sidebar_items: Vec<SidebarSourceItem> = s
        .sidebar_sources
        .into_iter()
        .map(|it| SidebarSourceItem {
            key: it.key.into(),
            name: it.name.into(),
            kind: it.kind.into(),
            initial: it.initial.into(),
            count: it.count as i32,
            updates: it.updates as i32,
            status_tone: it.status_tone.into(),
            selected: it.selected,
        })
        .collect();
    ui.set_sidebar_has_servers(has_servers);
    ui.set_sidebar_has_local(has_local);
    ui.set_sidebar_sources(ModelRc::from(Rc::new(VecModel::from(sidebar_items))));
    ui.set_filter_index(s.filter.index());
    ui.set_count_all(s.filter_counts.all as i32);
    ui.set_count_installed(s.filter_counts.installed as i32);
    ui.set_count_updates(s.filter_counts.updates as i32);
    ui.set_count_disabled(s.filter_counts.disabled as i32);
    ui.set_count_warnings(s.filter_counts.warnings as i32);
    ui.set_pending_update_count(s.pending_update_count as i32);
    ui.set_autostart_supported(s.autostart_supported);
    ui.set_autostart_enabled(s.autostart_enabled);
    ui.set_show_autostart_prompt(s.show_autostart_prompt);
    ui.set_last_refreshed_label(s.last_refreshed_label.into());
    ui.set_has_sources(!s.sources.is_empty());
    ui.set_has_classic_catalog(s.sources.iter().any(|src| src.url == api::CLASSIC_CATALOG_URL));
    // Distinct addons shown (an addon can appear under several tags).
    let mut shown: Vec<(String, String)> = s
        .items
        .iter()
        .filter_map(|i| match i {
            app::Item::Addon(r) => Some((r.source_url.clone(), r.id.clone())),
            _ => None,
        })
        .collect();
    shown.sort();
    shown.dedup();
    ui.set_addon_count(shown.len() as i32);
    let items: Vec<ListItem> = build_list_items(s.items, s.view_mode, grid_columns, signing_in);
    if ui.get_show_readme() {
        let open_key = ui.get_readme_dialog_key().to_string();
        let blocks = items.iter().find_map(|it| {
            if it.kind == "addon" && format!("{}|{}", it.addon.source_url, it.addon.id) == open_key {
                Some(it.addon.readme_blocks.clone())
            } else if it.kind == "addon-grid-row" {
                use slint::Model;
                (0..it.grid_cards.row_count()).find_map(|i| {
                    let card = it.grid_cards.row_data(i)?;
                    (format!("{}|{}", card.source_url, card.id) == open_key).then_some(card.readme_blocks)
                })
            } else {
                None
            }
        });
        if let Some(blocks) = blocks {
            ui.set_readme_dialog_blocks(blocks);
        }
    }
    ui.set_items(ModelRc::from(Rc::new(VecModel::from(items))));
    let sources: Vec<SourceItem> = s
        .sources
        .iter()
        .map(|src| {
            let auth = s.source_auth.get(&src.url);
            let auth_status = auth
                .and_then(|a| a.status.as_deref())
                .unwrap_or_else(|| {
                    if auth.is_some_and(|a| a.user.is_some()) {
                        "ok"
                    } else {
                        ""
                    }
                });
            SourceItem {
                name: src.name.clone().into(),
                url: src.url.clone().into(),
                key: src.key.clone().unwrap_or_default().into(),
                kind: src.kind.key().into(),
                insecure: !src.url.to_ascii_lowercase().starts_with("https://"),
                auth_enabled: auth.is_some_and(|a| a.enabled),
                auth_user: auth
                    .and_then(|a| a.user.as_ref())
                    .map(|u| u.username.clone())
                    .unwrap_or_default()
                    .into(),
                auth_status: auth_status.into(),
                signing_in: signing_in.contains(&src.url),
            }
        })
        .collect();
    ui.set_sources(ModelRc::from(Rc::new(VecModel::from(sources))));
    ui.set_settings_path(s.settings_path.into());
    ui.set_busy(s.busy);
    ui.set_auto_detect_install_dir(s.auto_detect_install_dir);
    ui.set_auto_update(s.auto_update);
    ui.set_update_interval(s.update_interval_minutes as i32);
    ui.set_tray_notifications(s.tray_notifications);
    ui.set_app_version(s.app_version.into());
    ui.set_self_update_enabled(s.self_update_enabled);
    ui.set_app_update_pinned_key(s.self_update_key.into());
    ui.set_app_update_key_locked(s.app_update_key_locked);
    ui.set_app_update_status(s.app_update_status.into());
    ui.set_app_update_version(s.app_update_version.into());
    ui.set_app_update_notes(s.app_update_notes.into());
    ui.set_app_update_banner(s.app_update_banner);
    if let Some(prompt) = s.bundled_prompt {
        ui.set_bundled_prompt_path(prompt.path.into());
        ui.set_bundled_prompt_items(ModelRc::from(Rc::new(VecModel::from(
            prompt.items.into_iter().map(SharedString::from).collect::<Vec<_>>(),
        ))));
        ui.set_show_bundled_prompt(true);
    } else {
        ui.set_show_bundled_prompt(false);
    }
}

fn empty_list_item() -> ListItem {
    ListItem {
        kind: "".into(),
        title: "".into(),
        detail: "".into(),
        error: false,
        collapsed: false,
        key: "".into(),
        section: "".into(),
        address: "".into(),
        insecure: false,
        auth_enabled: false,
        auth_required: false,
        auth_user: "".into(),
        auth_status: "".into(),
        signing_in: false,
        count: 0,
        installed: 0,
        initial: "".into(),
        section_has_body: false,
        section_first: false,
        section_last: false,
        grid_cols: 0,
        addon: AddonRow::default(),
        grid_cards: ModelRc::default(),
    }
}

/// Converts [`app::Item`]s into Slint [`ListItem`]s, grouping consecutive addons
/// into `grid_columns`-wide rows when `view_mode == ViewMode::Grid`, and inserting
/// a friendly `discord-signin` empty-state card under private Discord-gated servers
/// before sign-in.
fn build_list_items(
    items: Vec<app::Item>,
    view_mode: settings::ViewMode,
    grid_columns: usize,
    signing_in: &HashSet<String>,
) -> Vec<ListItem> {
    let cols = grid_columns.clamp(1, 4);
    let mut out = Vec::with_capacity(items.len());
    let mut iter = items.into_iter().peekable();
    while let Some(item) = iter.next() {
        match item {
            app::Item::Addon(first) if view_mode == settings::ViewMode::Grid => {
                let mut cards = Vec::with_capacity(cols);
                cards.push(addon_row(first));
                while cards.len() < cols && matches!(iter.peek(), Some(app::Item::Addon(_))) {
                    if let Some(app::Item::Addon(next)) = iter.next() {
                        cards.push(addon_row(next));
                    }
                }
                out.push(ListItem {
                    kind: "addon-grid-row".into(),
                    grid_cols: cols as i32,
                    grid_cards: ModelRc::from(Rc::new(VecModel::from(cards))),
                    ..empty_list_item()
                });
            }
            app::Item::Source(h) => {
                let needs_signin_card = !h.collapsed
                    && h.auth_enabled
                    && h.auth_required
                    && h.auth_user.is_empty()
                    && h.count == 0;
                let heading_item = source_heading_item(h, signing_in);
                if needs_signin_card {
                    let card = ListItem {
                        kind: "discord-signin".into(),
                        title: heading_item.title.clone(),
                        key: heading_item.key.clone(),
                        signing_in: heading_item.signing_in,
                        ..empty_list_item()
                    };
                    out.push(heading_item);
                    out.push(card);
                } else {
                    out.push(heading_item);
                }
            }
            other => out.push(list_item(other, signing_in)),
        }
    }
    // Mark section panel boundaries so each source heading and its rows render
    // as one continuous grouped panel in the virtualized ListView.
    let len = out.len();
    for i in 0..len {
        let is_source = out[i].kind == "source";
        let next_is_child = i + 1 < len && out[i + 1].kind != "source";
        if is_source {
            out[i].section_has_body = next_is_child;
        } else {
            out[i].section_first = i > 0 && (out[i - 1].kind == "source" || out[i - 1].kind == "tag");
            out[i].section_last = !next_is_child;
        }
    }
    out
}

fn compact_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// Builds a 1–2 character fallback icon monogram from an addon's name:
/// - First two alphabetic letters (uppercased), e.g. `"Local Marks"` → `"LO"`.
/// - If fewer than two letters exist, falls back to the first 1–2 alphanumeric
///   characters (e.g. `"X"` → `"X"`, `"A1"` → `"A1"`, `"42"` → `"42"`).
/// - If no alphanumeric characters exist (e.g. `""` or `"---"`), returns `"?"`.
fn addon_monogram(name: &str) -> String {
    let letters: Vec<char> = name.chars().filter(|c| c.is_alphabetic()).take(2).collect();
    let chosen: Vec<char> = if letters.len() >= 2 {
        letters
    } else {
        let alnum: Vec<char> = name.chars().filter(|c| c.is_alphanumeric()).take(2).collect();
        if !alnum.is_empty() {
            alnum
        } else {
            return "?".into();
        }
    };
    chosen.into_iter().flat_map(char::to_uppercase).take(2).collect()
}

fn format_compact_metrics(like_percentage: Option<u8>, downloads: u64) -> String {
    match (like_percentage, downloads > 0) {
        (Some(pct), true) => format!("★ {pct}% · {}", compact_count(downloads)),
        (Some(pct), false) => format!("★ {pct}%"),
        (None, true) => compact_count(downloads),
        (None, false) => String::new(),
    }
}

/// Converts one [`app::Row`] into a Slint [`AddonRow`].
fn addon_row(r: app::Row) -> AddonRow {
    let (icon, has_icon) = match &r.icon {
        Some(img) => (cached_slint_image(img), true),
        None => (slint::Image::default(), false),
    };
    let dependents_warning = if r.dependents.is_empty() {
        String::new()
    } else {
        format!("Required by {}. Delete anyway?", r.dependents.join(", "))
    };
    let metrics = format_compact_metrics(r.like_percentage, r.downloads);
    let initial = addon_monogram(&r.name);
    AddonRow {
        source_url: r.source_url.into(),
        id: r.id.into(),
        name: r.name.into(),
        alias: r.alias.into(),
        author: r.author.into(),
        description: r.description.into(),
        long_description: r.details.long_description.into(),
        readme_blocks: ModelRc::from(Rc::new(VecModel::from(
            r.details
                .readme_blocks
                .into_iter()
                .map(|b| {
                    let (image, has_image, image_width, image_height) = match &b.image {
                        Some(img) => (
                            cached_slint_image(img),
                            true,
                            img.width as i32,
                            img.height as i32,
                        ),
                        None => (slint::Image::default(), false, 0, 0),
                    };
                    MarkdownBlock {
                        kind: b.kind.into(),
                        text: b.text.into(),
                        prefix: b.prefix.into(),
                        indent: b.indent,
                        image,
                        has_image,
                        image_loading: b.image_loading,
                        image_width,
                        image_height,
                    }
                })
                .collect::<Vec<_>>(),
        ))),
        readme_loading: r.details.readme_loading,
        readme_source: r.details.readme_source.into(),
        readme_repo: r.details.readme_repo.into(),
        readme_branch: r.details.readme_branch.into(),
        facts: ModelRc::from(Rc::new(VecModel::from(
            r.details
                .facts
                .into_iter()
                .map(|f| Fact {
                    label: f.label.into(),
                    value: f.value.into(),
                    link: f.link.unwrap_or_default().into(),
                })
                .collect::<Vec<_>>(),
        ))),
        files: ModelRc::from(Rc::new(VecModel::from(
            r.details
                .files
                .into_iter()
                .map(|f| FileEntry {
                    path: f.path.into(),
                    syncable: f.syncable,
                    sync_enabled: f.sync_enabled,
                    live: f.live,
                })
                .collect::<Vec<_>>(),
        ))),
        tags: ModelRc::from(Rc::new(VecModel::from(
            r.tags.into_iter().map(SharedString::from).collect::<Vec<_>>(),
        ))),
        warning: r.warning.into(),
        library: r.library,
        initial: initial.into(),
        icon,
        has_icon,
        version: r.version.into(),
        status: r.status.into(),
        tone: match r.tone {
            app::Tone::Ok => "ok",
            app::Tone::Attention => "attention",
            app::Tone::Error => "error",
            app::Tone::Muted => "muted",
        }
        .into(),
        unsigned: r.unsigned,
        restricted: r.restricted,
        disabled: r.disabled,
        dependents_warning: dependents_warning.into(),
        metrics: metrics.into(),
        note: r.note.into(),
        action: r.action.into(),
        installed: r.installed,
        folder_path: r.folder_path.into(),
    }
}

fn source_heading_item(h: app::SourceHeading, signing_in: &HashSet<String>) -> ListItem {
    let is_signing_in = signing_in.contains(&h.key);
    ListItem {
        kind: "source".into(),
        section: match h.key.as_str() {
            app::LOCAL_SECTION | app::DETECTED_SECTION => "local",
            app::OTHER_SECTION => "other",
            _ => "server",
        }
        .into(),
        initial: h
            .name
            .chars()
            .find(|c| c.is_alphanumeric())
            .unwrap_or('?')
            .to_uppercase()
            .collect::<String>()
            .into(),
        title: h.name.into(),
        detail: h.note.into(),
        address: h.address.into(),
        insecure: h.insecure,
        auth_enabled: h.auth_enabled,
        auth_required: h.auth_required,
        auth_user: h.auth_user.into(),
        auth_status: h.auth_status.into(),
        signing_in: is_signing_in,
        error: h.error,
        collapsed: h.collapsed,
        count: h.count as i32,
        installed: h.installed as i32,
        key: h.key.into(),
        ..empty_list_item()
    }
}

/// One entry of the window's list model.
fn list_item(item: app::Item, signing_in: &HashSet<String>) -> ListItem {
    let empty = empty_list_item();
    match item {
        app::Item::Source(h) => source_heading_item(h, signing_in),
        app::Item::Tag { name, count } => ListItem {
            kind: "tag".into(),
            title: if name.is_empty() { "untagged".into() } else { name.into() },
            detail: count.to_string().into(),
            ..empty
        },
        app::Item::Addon(r) => ListItem {
            kind: "addon".into(),
            addon: addon_row(r),
            ..empty
        },
    }
}

/// Validates a file path dropped onto the window for "Install from file".
fn validate_dropped_zip_path(path: &Path) -> Result<String, String> {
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

#[cfg(test)]
mod drop_tests {
    use super::*;

    #[test]
    fn validates_dropped_zip_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("MyAddon.ZIP");
        std::fs::write(&zip, b"zip").unwrap();
        assert_eq!(validate_dropped_zip_path(&zip).unwrap(), zip.to_string_lossy());

        let txt = tmp.path().join("readme.txt");
        std::fs::write(&txt, b"hi").unwrap();
        assert!(validate_dropped_zip_path(&txt).unwrap_err().contains(".zip"));

        assert!(validate_dropped_zip_path(tmp.path()).unwrap_err().contains("not a folder"));
    }

    #[test]
    fn formats_compact_metrics() {
        assert_eq!(format_compact_metrics(Some(96), 1_200), "★ 96% · 1.2k");
        assert_eq!(format_compact_metrics(Some(100), 3_400_000), "★ 100% · 3.4M");
        assert_eq!(format_compact_metrics(Some(88), 0), "★ 88%");
        assert_eq!(format_compact_metrics(None, 420), "420");
        assert_eq!(format_compact_metrics(None, 0), "");
    }

    #[test]
    fn computes_responsive_grid_columns() {
        // Default 860px window fits 2 columns even with the 204px sidebar open (656px content).
        assert_eq!(grid_columns_for_width(860.0, true), 2);
        assert_eq!(grid_columns_for_width(860.0, false), 2);
        // Narrow min-width window drops to 1 column with sidebar, 2 columns when sidebar is hidden.
        assert_eq!(grid_columns_for_width(640.0, true), 1);
        assert_eq!(grid_columns_for_width(640.0, false), 2);
        // Wider windows scale up cleanly to 3 and 4 columns.
        assert_eq!(grid_columns_for_width(1100.0, true), 3);
        assert_eq!(grid_columns_for_width(900.0, false), 3);
        assert_eq!(grid_columns_for_width(1420.0, true), 4);
        assert_eq!(grid_columns_for_width(1220.0, false), 4);
    }

    #[test]
    fn builds_two_letter_monogram_with_short_name_fallbacks() {
        assert_eq!(addon_monogram("Accountant"), "AC");
        assert_eq!(addon_monogram("Local Marks"), "LO");
        assert_eq!(addon_monogram("<TnT> Raid Tools"), "TN");
        assert_eq!(addon_monogram("X-Up"), "XU");
        assert_eq!(addon_monogram("3D Map"), "DM");
        // Special cases when fewer than 2 letters exist:
        assert_eq!(addon_monogram("X"), "X");
        assert_eq!(addon_monogram("a!"), "A");
        assert_eq!(addon_monogram("A1"), "A1");
        assert_eq!(addon_monogram("42"), "42");
        assert_eq!(addon_monogram("7"), "7");
        assert_eq!(addon_monogram(""), "?");
        assert_eq!(addon_monogram("---"), "?");
        assert_eq!(addon_monogram("ß"), "SS");
    }
}
