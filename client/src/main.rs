#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Desktop GUI entrypoint (`add-on-me`), event loop, and system-tray lifecycle (`--tray`).

mod ctx;
mod diagnostics;
mod os_dialogs;
mod publish_callbacks;
mod tray;
mod ui_callbacks;
#[cfg(test)]
mod ui_tests;
mod view_model;
mod window;

pub use addon_core::{
    addons_txt, api, app, autostart, credentials, detected, installer, instance, markdown, self_update, settings,
    MutexExt, RwLockExt,
};
pub use addon_ui::*;

pub(crate) use ctx::*;
pub(crate) use window::*;

use std::{
    cell::RefCell,
    collections::HashSet,
    future::Future,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
};

use anyhow::Result;
use slint::{winit_030::WinitWindowAccessor, ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api::Api,
    app::App,
    os_dialogs::{
        open_external_url, open_local_folder, open_local_log_file, ICON_DIALOG, OPEN_PROFILE_DIALOG,
        SAVE_PROFILE_DIALOG, SYNC_FILE_DIALOG, ZIP_DIALOG,
    },
    publish_callbacks::sync_publish_view,
    view_model::{
        apply_changelog, apply_publish, set_status, sync_custom_theme_inputs, sync_update_preview_ui,
        window_grid_columns, PublishViewData,
    },
};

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
    let pending_wakeup = Arc::new(AtomicBool::new(false));
    let (settings_path, instance_guard) = if let Some(ref dir) = _preview_dir {
        (dir.path().join("settings.kdl"), None)
    } else {
        let settings_path = settings::default_path();
        let guard = match instance::claim_on_runtime(&settings_path, !start_in_tray, Some(runtime.handle()), {
            let ctx_slot = ctx_slot.clone();
            let pending_wakeup = pending_wakeup.clone();
            move || {
                let maybe_ctx = {
                    let slot = ctx_slot.lock_or_recover();
                    match slot.clone() {
                        Some(ctx) => Some(ctx),
                        None => {
                            pending_wakeup.store(true, Ordering::SeqCst);
                            None
                        }
                    }
                };
                if let Some(ctx) = maybe_ctx {
                    let _ = slint::invoke_from_event_loop(move || {
                        let _ = open_window(&ctx);
                    });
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
    diagnostics::init(&settings_path);

    let (mut app, mut startup_message) = if let Some(ref dir) = _preview_dir {
        (App::open_preview(dir.path()), None)
    } else {
        let bundled_path = settings::bundled_config_path();
        App::open_with_bundled_deferred(settings_path.clone(), bundled_path.as_deref())
    };

    // Default to Slint's OpenGL renderer (which falls back to CPU automatically if unavailable)
    // unless Software is explicitly chosen in settings, `SLINT_BACKEND` overrides it, or the
    // previous OpenGL launch crashed before completing window initialization.
    let forced = std::env::var_os("SLINT_BACKEND").is_some();
    let wants_gpu = app.settings.renderer == settings::Renderer::OpenGl;
    let gl_crash_fallback = !preview && diagnostics::consume_gl_canary(&settings_path, wants_gpu, forced);
    if gl_crash_fallback {
        if let Err(e) = app.set_renderer(settings::Renderer::Software) {
            diagnostics::log_line("WARN", &format!("could not persist CPU renderer fallback: {e:#}"));
        }
        let notice = "OpenGL crashed on the previous launch, so CPU drawing is active now (you can switch back in Settings → Advanced).".to_string();
        startup_message = Some(match startup_message {
            Some(prev) => format!("{prev} {notice}"),
            None => notice,
        });
    }
    let drawing = Drawing {
        gpu: wants_gpu && !gl_crash_fallback,
        forced,
    };
    if !drawing.forced && !drawing.gpu {
        if let Err(e) = slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("software".into())
            .select()
        {
            diagnostics::log_line(
                "WARN",
                &format!("could not choose the software renderer, using the default: {e}"),
            );
        }
    }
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
    let accent = u32::from_str_radix(app.settings.accent.trim_start_matches('#'), 16).unwrap_or(0xff7eb6);
    let tray = if preview {
        tray::Tray::noop()
    } else {
        start_tray(accent, ctx_slot.clone(), pending_wakeup.clone())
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
    let woken_early = {
        let mut slot = ctx_slot.lock_or_recover();
        *slot = Some(ctx.clone());
        pending_wakeup.swap(false, Ordering::SeqCst)
    };

    if let Some(msg) = &startup_message {
        diagnostics::log_line("WARN", msg);
    }
    ctx.shared.write_or_recover().apply_default_landing_source();
    if !start_in_tray || woken_early {
        if !open_window(&ctx) && !ctx.tray.available() {
            *ctx_slot.lock_or_recover() = None;
            drop(ctx);
            drop(instance_guard);
            drop(runtime);
            anyhow::bail!("Failed to create app window.");
        }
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
        start_background_update_timer(&timer, &ctx);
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
        relaunch_updated_exe(&exe, &expected_sha, relaunch_in_tray);
    }
    Ok(())
}

fn start_tray(accent: u32, ctx_slot: Arc<Mutex<Option<Ctx>>>, pending_wakeup: Arc<AtomicBool>) -> tray::Tray {
    tray::start(accent, move |event| {
        let maybe_ctx = {
            let slot = ctx_slot.lock_or_recover();
            match slot.clone() {
                Some(ctx) => Some(ctx),
                None => {
                    if matches!(event, tray::TrayEvent::Open) {
                        pending_wakeup.store(true, Ordering::SeqCst);
                    }
                    None
                }
            }
        };
        let Some(ctx) = maybe_ctx else {
            return;
        };
        let _ = slint::invoke_from_event_loop(move || match event {
            tray::TrayEvent::Open => {
                let _ = open_window(&ctx);
            }
            tray::TrayEvent::CheckNow => {
                run(&ctx, "Checking for updates…".into(), |c| async move {
                    app::background_update_check(&c.shared, &c.api).await
                });
            }
            tray::TrayEvent::Quit => {
                let _ = slint::quit_event_loop();
            }
        });
    })
}

fn start_background_update_timer(timer: &slint::Timer, ctx: &Ctx) {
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

fn relaunch_updated_exe(exe: &Path, expected_sha: &str, relaunch_in_tray: bool) {
    if let Err(e) = self_update::verify_on_disk_sha256(exe, expected_sha) {
        diagnostics::log_line("ERROR", &format!("refusing to restart updated executable: {e:#}"));
        return;
    }
    let mut cmd = std::process::Command::new(exe);
    if relaunch_in_tray {
        cmd.arg("--tray");
    }
    if let Err(e) = cmd.spawn() {
        diagnostics::log_line("ERROR", &format!("could not restart {}: {e}", exe.display()));
    }
}
