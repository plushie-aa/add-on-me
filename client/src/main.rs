#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop GUI entrypoint (`add-on-me`), event loop, and system-tray lifecycle (`--tray`).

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
mod os_dialogs;
mod self_update;
mod settings;
mod tray;
mod view_model;

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    future::Future,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use anyhow::Result;
use slint::{winit_030::WinitWindowAccessor, ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api::Api,
    app::{App, Shared},
    os_dialogs::{
        choose_file, choose_folder, file_chooser, open_external_url, open_local_folder,
        validate_dropped_publish_path, validate_dropped_zip_path, FileDialogSpec, ICON_DIALOG,
        OPEN_PROFILE_DIALOG, SAVE_PROFILE_DIALOG, SYNC_FILE_DIALOG, ZIP_DIALOG,
    },
    view_model::{
        apply, apply_changelog, apply_publish, grid_columns_for_width, set_status, sync_update_preview_ui,
        window_grid_columns, PublishViewData,
    },
};

slint::include_modules!();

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
}

#[derive(Clone, Copy)]
struct Drawing {
    gpu: bool,
    forced: bool,
}

thread_local! {
    static WINDOW: RefCell<Option<AppWindow>> = const { RefCell::new(None) };
}

impl Ctx {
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
        // Guard against DLL sideloading from cwd or the executable's directory (e.g. Downloads).
        let empty: [u16; 1] = [0];
        SetDllDirectoryW(empty.as_ptr());
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    harden_windows_dll_search_order();

    self_update::cleanup_old_binaries();

    let start_in_tray = std::env::args().any(|a| a == "--tray");
    let settings_path = settings::default_path();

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
    let (app, startup_message) = App::open_with_bundled_deferred(settings_path, bundled_path.as_deref());

    // Default to Slint's CPU renderer unless OpenGL is chosen or `SLINT_BACKEND` overrides it.
    let drawing = Drawing {
        gpu: app.settings.renderer == settings::Renderer::OpenGl,
        forced: std::env::var_os("SLINT_BACKEND").is_some(),
    };
    if !drawing.forced && !drawing.gpu {
        if let Err(e) = slint::BackendSelector::new().backend_name("winit".into()).renderer_name("software".into()).select() {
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
    let ui: Arc<Mutex<Option<slint::Weak<AppWindow>>>> = Arc::default();
    let tray = tray::start(accent, {
        let ctx_slot = ctx_slot.clone();
        move |event| {
            let Some(ctx) = ctx_slot.lock().unwrap().clone() else { return };
            let _ = slint::invoke_from_event_loop(move || match event {
                tray::TrayEvent::Open => open_window(&ctx),
                tray::TrayEvent::CheckNow => run(&ctx, "Checking for updates…".into(), |c| async move {
                    app::background_update_check(&c.shared, &c.api).await
                }),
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
        publish_server: Arc::default(),
        publish_inspect_seq: Arc::new(AtomicU64::new(0)),
        changelog_cache: Arc::default(),
        loading_changelog: Arc::new(AtomicBool::new(false)),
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

    {
        let scan_ctx = ctx.clone();
        ctx.runtime.clone().spawn(async move {
            app::rescan_detected_async(&scan_ctx.shared).await;
            refresh_view_and_icons(&scan_ctx);
        });
    }

    let has_bundled = ctx.shared.lock().unwrap().pending_bundled.is_some();
    if !has_bundled {
        kick_off_startup_checks(&ctx);
    }

    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(20), {
        let ctx = ctx.clone();
        move || {
            let (due, app_due, refreshed_label) = {
                let app = ctx.shared.lock().unwrap();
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

    slint::run_event_loop_until_quit()?;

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
    view_model::init_static_models(&ui);
    let initial_icons = first.icon_targets.clone();
    apply(&ui, first, cols, &signing_in);
    spawn_icon_fetches_for(ctx, initial_icons);

    ui.on_refresh({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Fetching the addon list…".into(), |c| async move {
                refresh_and_sync_files(&c).await
            })
        }
    });

    ui.on_refresh_source({
        let ctx = ctx.clone();
        move |key| {
            let key = key.to_string();
            run(&ctx, "Refreshing source…".into(), move |c| async move {
                let mut msg = app::refresh_source(&c.shared, &c.api, &key).await?;
                let (synced, sync_errs) = app::sync_all_changed_files(&c.shared, &c.api).await;
                if !synced.is_empty() {
                    msg = format!("{msg} {}", synced.join(" "));
                }
                if !sync_errs.is_empty() {
                    anyhow::bail!("{msg} Sync problems: {}", sync_errs.join("; "));
                }
                Ok(msg)
            })
        }
    });

    ui.on_toggle_section({
        let ctx = ctx.clone();
        move |key| {
            ctx.shared.lock().unwrap().toggle_section(&key);
            refresh_view_and_icons(&ctx);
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
            ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
            refresh_view_and_icons(&ctx);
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
                ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
                refresh_view_and_icons(&ctx);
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
            sync_publish_view(&ctx);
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

    ui.on_set_source_auto_update({
        let ctx = ctx.clone();
        move |index, enabled| {
            let result = ctx
                .shared
                .lock()
                .unwrap()
                .set_source_auto_update(index.max(0) as usize, enabled);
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
                            let _ = app::publish::fetch_publish_status(&c.shared, &c.api, &source_url).await;
                            refresh_view(&c);
                            sync_publish_view(&c);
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
            sync_publish_view(&ctx);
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
                let (pending_all, mut warnings) = app::preview_updates(&c.shared, &c.api).await?;
                // Synced files always update silently without prompting.
                let (synced_msgs, sync_errs) = app::sync_all_changed_files(&c.shared, &c.api).await;
                warnings.extend(sync_errs);
                let pending: Vec<app::PendingUpdate> =
                    pending_all.into_iter().filter(|u| !u.sync_only).collect();
                if pending.is_empty() {
                    let base = if synced_msgs.is_empty() {
                        "Everything is up to date.".to_string()
                    } else {
                        synced_msgs.join(" ")
                    };
                    if warnings.is_empty() {
                        return Ok(base);
                    }
                    anyhow::bail!("{base} Problems: {}", warnings.join("; "));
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
                let suffix = if synced_msgs.is_empty() {
                    String::new()
                } else {
                    format!(" {}", synced_msgs.join(" "))
                };
                Ok(if count == 1 {
                    format!("1 addon update available.{suffix}")
                } else {
                    format!("{count} addon updates available.{suffix}")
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
                kick_off_startup_checks(&ctx);
            }
        }
    });

    ui.on_ignore_bundled_config({
        let ctx = ctx.clone();
        move || {
            let result = ctx.shared.lock().unwrap().ignore_bundled_config();
            refresh_view(&ctx);
            let ok = result.is_ok();
            show_result(&ctx, result);
            if ok {
                kick_off_startup_checks(&ctx);
            }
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
            ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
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
            ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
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
                ui.set_expanded_key("".into());
                ui.invoke_reset_list_scroll();
            }
            let mode = if grid { settings::ViewMode::Grid } else { settings::ViewMode::List };
            let result = {
                let mut app = ctx.shared.lock().unwrap();
                app.set_expanded_key(String::new());
                app.set_view_mode(mode)
            };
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
            ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
            refresh_view_and_icons(&ctx);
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
                ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
                refresh_view_and_icons(&ctx);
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
                    ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
                    refresh_view_and_icons(&ctx);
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

    ui.on_load_changelog({
        let ctx = ctx.clone();
        move |force| {
            let repo = {
                let app = ctx.shared.lock().unwrap();
                app.settings
                    .self_update
                    .url
                    .as_deref()
                    .and_then(api::parse_github_release_repo)
                    .unwrap_or_else(|| api::DEFAULT_CHANGELOG_REPO.to_string())
            };
            let repo_url = format!("{}/{repo}", api::GITHUB_WEB_URL);
            if !force {
                if let Some((cached_repo, cached_releases)) = ctx.changelog_cache.lock().unwrap().clone() {
                    if cached_repo == repo {
                        ctx.with_ui(move |ui| {
                            apply_changelog(&ui, &repo_url, &cached_releases, self_update::CURRENT_VERSION);
                        });
                        return;
                    }
                }
            }
            if ctx
                .loading_changelog
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            let repo_url_ui = repo_url.clone();
            ctx.with_ui(move |ui| {
                ui.set_changelog_repo_url(repo_url_ui.into());
                ui.set_changelog_loading(true);
                ui.set_changelog_error("".into());
            });
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let res = ctx.api.github_releases(api::GITHUB_API_URL, &repo).await;
                ctx.loading_changelog.store(false, Ordering::SeqCst);
                match res {
                    Ok(releases) => {
                        *ctx.changelog_cache.lock().unwrap() = Some((repo, releases.clone()));
                        ctx.with_ui(move |ui| {
                            apply_changelog(&ui, &repo_url, &releases, self_update::CURRENT_VERSION);
                        });
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        ctx.with_ui(move |ui| {
                            ui.set_changelog_loading(false);
                            ui.set_changelog_error(msg.into());
                        });
                    }
                }
            });
        }
    });

    // ---- Per-server Addon Publishing Studio & Moderator Review Queue
    ui.on_open_publish({
        let ctx = ctx.clone();
        move || {
            let url = resolve_publish_server(&ctx);
            sync_publish_view(&ctx);
            if !url.is_empty() {
                spawn_publish_status_refresh(&ctx, url);
            }
        }
    });

    ui.on_publish_select_server({
        let ctx = ctx.clone();
        move |url| {
            let url = url.to_string();
            *ctx.publish_server.lock().unwrap() = url.clone();
            ctx.with_ui(|ui| {
                ui.set_publish_collab_addon_id("".into());
                ui.set_publish_collab_discord_id("".into());
                ui.set_publish_collab_name("".into());
                ui.set_publish_sync_addon_id("".into());
                ui.set_publish_sync_file_path("".into());
                ui.set_publish_sync_target_path("".into());
                ui.set_publish_sync_live(false);
                ui.set_publish_review_note("".into());
                if ui.get_publish_draft_is_update() {
                    ui.set_publish_draft_is_update(false);
                    clear_publish_draft(&ui);
                }
            });
            sync_publish_view(&ctx);
            if !url.is_empty() {
                spawn_publish_status_refresh(&ctx, url);
            }
        }
    });

    ui.on_publish_refresh({
        let ctx = ctx.clone();
        move || {
            let url = resolve_publish_server(&ctx);
            if !url.is_empty() {
                spawn_publish_status_refresh(&ctx, url);
            }
        }
    });

    ui.on_publish_link_key({
        let ctx = ctx.clone();
        move |replace| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let label = if replace {
                "Rotating and linking author signing key…".into()
            } else {
                "Generating and linking author signing key…".into()
            };
            run(&ctx, label, move |c| async move {
                let msg = app::publish::link_author_key(&c.shared, &c.api, &url, replace).await?;
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.on_publish_browse_zip({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, ZIP_DIALOG, |ctx, picked| {
                inspect_publish_source_async(&ctx, picked, true, true);
            });
        }
    });

    ui.on_publish_browse_folder({
        let ctx = ctx.clone();
        move || {
            spawn_folder_dialog(&ctx, "Choose an addon folder", |ctx, picked| {
                inspect_publish_source_async(&ctx, picked, true, true);
            });
        }
    });

    ui.on_publish_source_changed({
        let ctx = ctx.clone();
        move |raw, explicit| {
            inspect_publish_source_async(&ctx, raw.to_string(), false, explicit);
        }
    });

    ui.on_publish_browse_icon({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, ICON_DIALOG, |ctx, picked| {
                let preview_bytes = app::publish::read_icon_preview_bytes(&picked, "");
                ctx.with_ui(move |ui| {
                    ui.set_publish_draft_icon(picked.into());
                    set_publish_icon_preview(&ui, preview_bytes.as_deref());
                });
            });
        }
    });

    ui.on_publish_icon_changed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |raw| {
            let raw_str = raw.to_string();
            let cleaned = app::publish::clean_user_path(&raw_str);
            if cleaned.is_empty() {
                ctx.with_ui(|ui| set_publish_icon_preview(&ui, None));
                return;
            }
            let zip_path = weak
                .upgrade()
                .map(|ui| ui.get_publish_draft_zip().to_string())
                .unwrap_or_default();
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let preview_bytes = app::publish::read_icon_preview_bytes(&cleaned, &zip_path);
                ctx.with_ui(move |ui| {
                    if app::publish::clean_user_path(ui.get_publish_draft_icon().as_str()) == cleaned
                        && ui.get_publish_draft_zip().as_str() == zip_path
                    {
                        set_publish_icon_preview(&ui, preview_bytes.as_deref());
                    }
                });
            });
        }
    });

    ui.on_publish_toggle_tag({
        let weak = ui.as_weak();
        move |tag| {
            let Some(ui) = weak.upgrade() else { return };
            toggle_publish_tag(&ui, tag.as_str());
        }
    });

    ui.on_publish_tags_changed({
        let weak = ui.as_weak();
        move |csv| {
            let Some(ui) = weak.upgrade() else { return };
            sync_publish_tag_flags(&ui, csv.as_str());
        }
    });

    ui.on_publish_reset_draft({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            clear_publish_draft(&ui);
        }
    });

    ui.on_publish_submit({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                set_status(&ui, "Choose a publishing-enabled server first.", true);
                return;
            }
            let split_csv = |s: SharedString| -> Vec<String> {
                s.split(',')
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect()
            };
            let draft = app::publish::PublishDraft {
                id: ui.get_publish_draft_id().to_string(),
                name: ui.get_publish_draft_name().to_string(),
                version: ui.get_publish_draft_version().to_string(),
                path: ui.get_publish_draft_path().to_string(),
                description: ui.get_publish_draft_description().to_string(),
                author: ui.get_publish_draft_author().to_string(),
                repo: ui.get_publish_draft_repo().to_string(),
                branch: ui.get_publish_draft_branch().to_string(),
                tags: split_csv(ui.get_publish_draft_tags()),
                keywords: split_csv(ui.get_publish_draft_keywords()),
                dependencies: split_csv(ui.get_publish_draft_dependencies()),
                library: ui.get_publish_draft_library(),
                kofi: ui.get_publish_draft_kofi().to_string(),
                notes: ui.get_publish_draft_notes().to_string(),
                zip_path: ui.get_publish_draft_zip().to_string(),
                icon_path: ui.get_publish_draft_icon().to_string(),
            };
            let is_update = ui.get_publish_draft_is_update();
            let label = if is_update {
                "Signing and pushing addon update…".into()
            } else {
                "Signing and submitting addon for review…".into()
            };
            run(&ctx, label, move |c| async move {
                let resp = app::publish::submit_addon(&c.shared, &c.api, &url, draft).await?;
                c.with_ui(|ui| {
                    ui.set_publish_draft_is_update(false);
                    clear_publish_draft(&ui);
                });
                sync_publish_view(&c);
                Ok(resp.message)
            });
        }
    });

    ui.on_publish_request_collaborator({
        let ctx = ctx.clone();
        move |addon_id, collab_id, collab_name| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, collab_id, collab_name) =
                (addon_id.to_string(), collab_id.to_string(), collab_name.to_string());
            run(&ctx, "Requesting collaborator…".into(), move |c| async move {
                let msg = app::publish::request_collaborator(
                    &c.shared,
                    &c.api,
                    &url,
                    &addon_id,
                    &collab_id,
                    &collab_name,
                )
                .await?;
                c.with_ui(|ui| {
                    ui.set_publish_collab_discord_id("".into());
                    ui.set_publish_collab_name("".into());
                    ui.set_publish_collab_addon_id("".into());
                });
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.on_publish_remove_collaborator({
        let ctx = ctx.clone();
        move |addon_id, collab_id| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, collab_id) = (addon_id.to_string(), collab_id.to_string());
            run(&ctx, "Removing collaborator…".into(), move |c| async move {
                let msg =
                    app::publish::remove_collaborator(&c.shared, &c.api, &url, &addon_id, &collab_id).await?;
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.on_publish_browse_sync_file({
        let ctx = ctx.clone();
        move |addon_folder| {
            let folder = addon_folder.to_string();
            spawn_file_dialog(&ctx, SYNC_FILE_DIALOG, move |ctx, picked| {
                let suggested = Path::new(&picked)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|fname| format!("{folder}/{fname}"))
                    .unwrap_or_default();
                ctx.with_ui(move |ui| {
                    ui.set_publish_sync_file_path(picked.into());
                    if ui.get_publish_sync_target_path().trim().is_empty() && !suggested.is_empty() {
                        ui.set_publish_sync_target_path(suggested.into());
                    }
                });
            });
        }
    });

    ui.on_publish_upsert_sync_file({
        let ctx = ctx.clone();
        move |addon_id, addon_folder, local_file, target, live| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, addon_folder, local_file, target) = (
                addon_id.to_string(),
                addon_folder.to_string(),
                local_file.to_string(),
                target.to_string(),
            );
            run(&ctx, "Uploading server-synced file…".into(), move |c| async move {
                let msg = app::publish::upsert_sync_file(
                    &c.shared,
                    &c.api,
                    &url,
                    &addon_id,
                    &addon_folder,
                    &local_file,
                    &target,
                    live,
                )
                .await?;
                c.with_ui(|ui| {
                    ui.set_publish_sync_file_path("".into());
                    ui.set_publish_sync_target_path("".into());
                    ui.set_publish_sync_live(false);
                    ui.set_publish_sync_addon_id("".into());
                });
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.on_publish_remove_sync_file({
        let ctx = ctx.clone();
        move |addon_id, target| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, target) = (addon_id.to_string(), target.to_string());
            run(&ctx, format!("Removing synced file {target}…"), move |c| async move {
                let msg = app::publish::remove_sync_file(&c.shared, &c.api, &url, &addon_id, &target).await?;
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.on_publish_review_submission({
        let ctx = ctx.clone();
        move |sub_id, approve, note| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (sub_id, note) = (sub_id.to_string(), note.to_string());
            let label = if approve {
                "Approving and publishing submission…".into()
            } else {
                "Rejecting submission…".into()
            };
            run(&ctx, label, move |c| async move {
                let msg = app::publish::review_submission(&c.shared, &c.api, &url, &sub_id, approve, &note)
                    .await?;
                c.with_ui(|ui| ui.set_publish_review_note("".into()));
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.on_publish_review_collaborator({
        let ctx = ctx.clone();
        move |req_id, approve, note| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (req_id, note) = (req_id.to_string(), note.to_string());
            let label = if approve {
                "Approving collaborator request…".into()
            } else {
                "Rejecting collaborator request…".into()
            };
            run(&ctx, label, move |c| async move {
                let msg = app::publish::review_collaborator(&c.shared, &c.api, &url, &req_id, approve, &note)
                    .await?;
                c.with_ui(|ui| ui.set_publish_review_note("".into()));
                sync_publish_view(&c);
                Ok(msg)
            });
        }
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
                            ui.set_expanded_row_y(-1.0);
                            ui.set_expanded_base_viewport_h(0.0);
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
                        || ui.get_show_profile_import()
                        || ui.get_show_update_preview()
                        || ui.get_show_readme()
                    {
                        return EventResult::Propagate;
                    }
                    if ui.get_show_publish() && !ui.get_show_settings() && !ui.get_show_local() {
                        if !ui.get_publish_server_enabled() || !ui.get_publish_server_signed_in() {
                            set_status(
                                &ui,
                                "Sign in to a publishing-enabled server before dropping an addon to publish.",
                                true,
                            );
                            return EventResult::Propagate;
                        }
                        match validate_dropped_publish_path(path) {
                            Ok(picked) => {
                                ui.set_publish_tab(0);
                                inspect_publish_source_async(&ctx, picked, true, true);
                            }
                            Err(msg) => set_status(&ui, &msg, true),
                        }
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

fn sync_grid_columns(ctx: &Ctx, ui: &AppWindow, sidebar_override: Option<bool>) {
    let cols = window_grid_columns(ui, sidebar_override);
    let prev = ctx.grid_columns.swap(cols, Ordering::Relaxed);
    if prev != cols && ctx.shared.lock().unwrap().settings.view_mode == settings::ViewMode::Grid {
        ui.set_expanded_row_y(-1.0);
        ui.set_expanded_base_viewport_h(0.0);
        refresh_view(ctx);
    }
}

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

fn spawn_folder_dialog(
    ctx: &Ctx,
    title: &'static str,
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
        let picked = choose_folder(title);
        ctx.file_dialog_open.store(false, Ordering::SeqCst);
        if let Some(path) = picked {
            on_picked(ctx, path);
        }
    });
}

const PUBLISH_PRESET_TAGS: [&str; 15] = [
    "automation",
    "chat",
    "combat",
    "economy",
    "fishing",
    "inventory",
    "library",
    "map",
    "other",
    "pve",
    "pvp",
    "qol",
    "raid",
    "social",
    "ui",
];

fn sync_publish_tag_flags(ui: &AppWindow, tags_csv: &str) {
    let active: HashSet<String> = tags_csv
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let flags: Vec<bool> = PUBLISH_PRESET_TAGS
        .iter()
        .map(|tag| active.contains(*tag))
        .collect();
    ui.set_publish_draft_tag_active(ModelRc::new(VecModel::from(flags)));
}

fn toggle_publish_tag(ui: &AppWindow, tag: &str) {
    let needle = tag.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return;
    }
    let mut tags: Vec<String> = ui
        .get_publish_draft_tags()
        .split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if tags.iter().any(|t| t.eq_ignore_ascii_case(&needle)) {
        tags.retain(|t| !t.eq_ignore_ascii_case(&needle));
    } else {
        tags.push(needle);
    }
    let joined = tags.join(", ");
    ui.set_publish_draft_tags(joined.clone().into());
    sync_publish_tag_flags(ui, &joined);
}

fn clear_publish_draft(ui: &AppWindow) {
    ui.set_publish_draft_id("".into());
    ui.set_publish_draft_name("".into());
    ui.set_publish_draft_version("".into());
    ui.set_publish_draft_path("".into());
    ui.set_publish_draft_author("".into());
    ui.set_publish_draft_description("".into());
    ui.set_publish_draft_repo("".into());
    ui.set_publish_draft_branch("".into());
    ui.set_publish_draft_tags("".into());
    sync_publish_tag_flags(ui, "");
    ui.set_publish_draft_keywords("".into());
    ui.set_publish_draft_library(false);
    ui.set_publish_draft_dependencies("".into());
    ui.set_publish_draft_kofi("".into());
    ui.set_publish_draft_notes("".into());
    ui.set_publish_draft_zip("".into());
    ui.set_publish_draft_icon("".into());
    set_publish_icon_preview(ui, None);
    ui.set_publish_draft_warnings("".into());
}

fn set_publish_icon_preview(ui: &AppWindow, bytes: Option<&[u8]>) {
    if let Some(img) = bytes.and_then(markdown::decode_icon).map(|img| {
        let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(
            &img.rgba, img.width, img.height,
        );
        slint::Image::from_rgba8(buf)
    }) {
        ui.set_publish_draft_icon_preview(img);
        ui.set_publish_draft_has_icon_preview(true);
    } else {
        ui.set_publish_draft_icon_preview(slint::Image::default());
        ui.set_publish_draft_has_icon_preview(false);
    }
}

fn apply_publish_draft_meta(ui: &AppWindow, m: app::publish::DraftZipMeta) {
    let is_update = ui.get_publish_draft_is_update();
    if !is_update {
        ui.set_publish_draft_id(m.suggested_id.into());
        ui.set_publish_draft_path(m.path.into());
        ui.set_publish_draft_name(m.name.into());
        ui.set_publish_draft_version(m.version.into());
        ui.set_publish_draft_author(m.author.into());
        ui.set_publish_draft_description(m.description.into());
        let joined_tags = m.tags.join(", ");
        ui.set_publish_draft_tags(joined_tags.clone().into());
        sync_publish_tag_flags(ui, &joined_tags);
        ui.set_publish_draft_keywords(m.keywords.join(", ").into());
        ui.set_publish_draft_dependencies(m.dependencies.join(", ").into());
        ui.set_publish_draft_library(m.library);
        ui.set_publish_draft_kofi(m.kofi.into());
        ui.set_publish_draft_repo(m.repo.into());
        ui.set_publish_draft_branch(m.branch.into());
        ui.set_publish_draft_icon(m.icon_path.into());
        set_publish_icon_preview(ui, m.icon_bytes.as_deref());
    } else {
        if ui.get_publish_draft_id().trim().is_empty() {
            ui.set_publish_draft_id(m.suggested_id.into());
        }
        if ui.get_publish_draft_path().trim().is_empty() {
            ui.set_publish_draft_path(m.path.into());
        }
        if ui.get_publish_draft_name().trim().is_empty() {
            ui.set_publish_draft_name(m.name.into());
        }
        if !m.version.is_empty() {
            ui.set_publish_draft_version(m.version.into());
        }
        if ui.get_publish_draft_author().trim().is_empty() && !m.author.is_empty() {
            ui.set_publish_draft_author(m.author.into());
        }
        if ui.get_publish_draft_description().trim().is_empty() && !m.description.is_empty() {
            ui.set_publish_draft_description(m.description.into());
        }
        if ui.get_publish_draft_tags().trim().is_empty() && !m.tags.is_empty() {
            let joined = m.tags.join(", ");
            ui.set_publish_draft_tags(joined.clone().into());
            sync_publish_tag_flags(ui, &joined);
        }
        if ui.get_publish_draft_keywords().trim().is_empty() && !m.keywords.is_empty() {
            ui.set_publish_draft_keywords(m.keywords.join(", ").into());
        }
        if ui.get_publish_draft_dependencies().trim().is_empty() && !m.dependencies.is_empty() {
            ui.set_publish_draft_dependencies(m.dependencies.join(", ").into());
        }
        if !ui.get_publish_draft_library() && m.library {
            ui.set_publish_draft_library(true);
        }
        if ui.get_publish_draft_kofi().trim().is_empty() && !m.kofi.is_empty() {
            ui.set_publish_draft_kofi(m.kofi.into());
        }
        if ui.get_publish_draft_repo().trim().is_empty() && !m.repo.is_empty() {
            ui.set_publish_draft_repo(m.repo.into());
        }
        if ui.get_publish_draft_branch().trim().is_empty() && !m.branch.is_empty() {
            ui.set_publish_draft_branch(m.branch.into());
        }
        if ui.get_publish_draft_icon().trim().is_empty() {
            if !m.icon_path.is_empty() {
                ui.set_publish_draft_icon(m.icon_path.into());
                set_publish_icon_preview(ui, m.icon_bytes.as_deref());
            }
        } else if ui.get_publish_draft_icon().trim().starts_with("zip:") {
            if !m.icon_path.is_empty() {
                ui.set_publish_draft_icon(m.icon_path.into());
                set_publish_icon_preview(ui, m.icon_bytes.as_deref());
            } else {
                ui.set_publish_draft_icon("".into());
                set_publish_icon_preview(ui, None);
            }
        }
    }
    ui.set_publish_draft_warnings(m.warnings.join(" • ").into());

    let kind = if m.is_folder {
        "Addon folder validated (will be zipped automatically)"
    } else {
        "Addon zip validated"
    };
    let status = if m.metadata_sources.is_empty() {
        format!("{kind}.")
    } else {
        format!("{kind} and metadata filled from {}.", m.metadata_sources.join(", "))
    };
    set_status(ui, &status, false);
}

fn inspect_publish_source_async(ctx: &Ctx, raw_path: String, set_field: bool, report_missing: bool) {
    let seq = ctx.publish_inspect_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let cleaned = app::publish::clean_user_path(&raw_path);
    if cleaned.is_empty() {
        ctx.with_ui(move |ui| {
            if set_field {
                ui.set_publish_draft_zip("".into());
            }
            ui.set_publish_draft_warnings("".into());
            if ui.get_publish_draft_icon().trim().starts_with("zip:") {
                ui.set_publish_draft_icon("".into());
                set_publish_icon_preview(&ui, None);
            }
        });
        return;
    }
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let path = PathBuf::from(&cleaned);
        if !report_missing {
            let valid = std::fs::symlink_metadata(&path).ok().is_some_and(|meta| {
                meta.is_dir()
                    || (meta.is_file()
                        && path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("zip")))
            });
            if !valid {
                let seq_ref = ctx.publish_inspect_seq.clone();
                ctx.with_ui(move |ui| {
                    if seq_ref.load(Ordering::SeqCst) == seq {
                        ui.set_publish_draft_warnings("".into());
                    }
                });
                return;
            }
        }
        let inspected = app::publish::inspect_draft_source(&path);
        let seq_ref = ctx.publish_inspect_seq.clone();
        ctx.with_ui(move |ui| {
            if seq_ref.load(Ordering::SeqCst) != seq {
                return;
            }
            if set_field {
                ui.set_publish_draft_zip(cleaned.into());
            }
            match inspected {
                Ok(m) => apply_publish_draft_meta(&ui, m),
                Err(e) => {
                    ui.set_publish_draft_warnings("".into());
                    set_status(&ui, &format!("{e:#}"), true);
                }
            }
        });
    });
}

/// Drops the window; the update timer and the tray icon carry on.
fn close_to_tray(ctx: &Ctx) {
    flush_window_size(ctx);
    *ctx.ui.lock().unwrap() = None;
    ctx.shared.lock().unwrap().set_expanded_key(String::new());
    // Dropped from the event loop rather than inside one of its own callbacks.
    let _ = slint::invoke_from_event_loop(|| {
        view_model::clear_image_cache();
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
        let app = ctx.shared.lock().unwrap();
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

fn flush_window_size(ctx: &Ctx) {
    let Some((w, h)) = *ctx.window_size.lock().unwrap() else {
        return;
    };
    let _ = ctx.shared.lock().unwrap().set_window_size(w, h);
}

fn notify_once(ctx: &Ctx, dedup_key: &str, title: &str, body: &str) {
    if !ctx.shared.lock().unwrap().settings.tray_notifications {
        return;
    }
    if !ctx.notified_updates.lock().unwrap().insert(dedup_key.to_string()) {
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

/// Runs one serialized background task, updating busy/status state on start and finish.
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
        refresh_view_and_icons(&ctx);
        // When running minimized in the tray, notify on completed auto-updates
        // or newly detected pending addon updates (deduplicated per session).
        if ctx.ui.lock().unwrap().is_none() {
            if let Ok(msg) = &result {
                if msg.starts_with("Updated ") {
                    notify_once(&ctx, &format!("addon-updated:{msg}"), "add on me — Addons updated", msg);
                } else {
                    let pending = ctx.shared.lock().unwrap().pending_update_keys();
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

fn spawn_icon_fetches_for(ctx: &Ctx, targets: Vec<markdown::ImageSource>) {
    if targets.is_empty() || ctx.ui.lock().unwrap().is_none() {
        return;
    }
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
                app::finish_icon_fetch(&shared, &api, src).await;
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

fn refresh_view_and_icons(ctx: &Ctx) {
    if let Some(targets) = refresh_view_returning_icons(ctx) {
        spawn_icon_fetches_for(ctx, targets);
    }
}

/// Pushes app state to the UI (leaves `install_dir` untouched so unsaved edits persist).
fn refresh_view(ctx: &Ctx) {
    let _ = refresh_view_returning_icons(ctx);
}

fn refresh_view_returning_icons(ctx: &Ctx) -> Option<Vec<markdown::ImageSource>> {
    if ctx.ui.lock().unwrap().is_none() {
        return None;
    }
    let mut snapshot = ctx.shared.lock().unwrap().snapshot();
    let targets = std::mem::take(&mut snapshot.icon_targets);
    let cols = ctx.grid_columns.load(Ordering::Relaxed).clamp(1, 4);
    let signing_in = ctx.signing_in.lock().unwrap().clone();
    let shared = ctx.shared.clone();
    ctx.with_ui(move |ui| {
        let was_expanded = !ui.get_expanded_key().is_empty();
        apply(&ui, snapshot, cols, &signing_in);
        if was_expanded && ui.get_expanded_key().is_empty() {
            shared.lock().unwrap().set_expanded_key(String::new());
        }
    });
    Some(targets)
}

fn show_result(ctx: &Ctx, result: Result<String>) {
    let (text, is_error) = match result {
        Ok(msg) => (msg, false),
        Err(e) => (format!("{e:#}"), true),
    };
    ctx.with_ui(move |ui| set_status(&ui, &text, is_error));
}

fn resolve_publish_server(ctx: &Ctx) -> String {
    let current = ctx.publish_server.lock().unwrap().clone();
    let app = ctx.shared.lock().unwrap();
    if !current.is_empty()
        && app
            .settings
            .sources
            .iter()
            .any(|s| s.kind == settings::SourceKind::Signed && s.url == current)
    {
        return current;
    }
    let chosen = app
        .settings
        .sources
        .iter()
        .find(|s| {
            s.kind == settings::SourceKind::Signed
                && app.source_auth.get(&s.url).is_some_and(|a| a.publish_enabled)
        })
        .or_else(|| {
            app.settings
                .sources
                .iter()
                .find(|s| s.kind == settings::SourceKind::Signed)
        })
        .map(|s| s.url.clone())
        .unwrap_or_default();
    drop(app);
    *ctx.publish_server.lock().unwrap() = chosen.clone();
    chosen
}

fn sync_publish_view(ctx: &Ctx) {
    if ctx.ui.lock().unwrap().is_none() {
        return;
    }
    let url = resolve_publish_server(ctx);
    let data = {
        let app = ctx.shared.lock().unwrap();
        let src = app.source_by_url(&url);
        let auth = app.source_auth.get(&url);
        let status = app.publish_status.get(&url).cloned();
        let auth_user = auth
            .and_then(|a| a.user.as_ref())
            .map(|u| u.username.clone())
            .unwrap_or_default();
        let signed_in = !auth_user.is_empty()
            && (app.credentials.get(&url).is_some() || app::publish::is_dev_auth_session(&app, &url));
        let local_key = app
            .credentials
            .get_author_key(&url)
            .map(|sk| addon_shared::format_public_key(&sk.verifying_key()))
            .unwrap_or_default();
        let registered_key = status
            .as_ref()
            .and_then(|s| s.registered_key.clone())
            .unwrap_or_default();
        let server_publish_enabled = status
            .as_ref()
            .map_or_else(|| auth.is_some_and(|a| a.publish_enabled), |s| s.enabled);
        let server_review_updates = status.as_ref().is_some_and(|s| s.review_updates);
        let is_reviewer = status.as_ref().is_some_and(|s| s.is_reviewer);
        PublishViewData {
            server_url: url,
            server_name: src.map(|s| s.name.clone()).unwrap_or_default(),
            server_publish_enabled,
            server_review_updates,
            signed_in,
            auth_user,
            is_reviewer,
            local_key,
            registered_key,
            status,
        }
    };
    ctx.with_ui(move |ui| apply_publish(&ui, data));
}

fn spawn_publish_status_refresh(ctx: &Ctx, url: String) {
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        let signed_in = {
            let app = ctx.shared.lock().unwrap();
            app.credentials.get(&url).is_some() || app::publish::is_dev_auth_session(&app, &url)
        };
        if !signed_in {
            sync_publish_view(&ctx);
            return;
        }
        let res = app::publish::fetch_publish_status(&ctx.shared, &ctx.api, &url).await;
        sync_publish_view(&ctx);
        if let Err(e) = res {
            if resolve_publish_server(&ctx) == url {
                show_result(&ctx, Err(e));
            }
        }
    });
}
