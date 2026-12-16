//! Addon install/remove/sync, install-dir, autostart, profiles, self-update, and update preview callbacks.

use crate::*;

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    let ss = ui.global::<SettingsState>();
    let weak = ui.as_weak();

    ss.on_set_install_dir({
        let c = ctx.clone();
        move |dir| on_set_install_dir(&c, &dir)
    });
    ss.on_browse_install_dir({
        let c = ctx.clone();
        move || on_browse_install_dir(&c)
    });
    ss.on_set_auto_detect_install_dir({
        let c = ctx.clone();
        move |on| on_set_auto_detect_install_dir(&c, on)
    });

    ui.on_install({
        let c = ctx.clone();
        move |src, id| on_install(&c, &src, &id)
    });
    ui.on_install_local({
        let c = ctx.clone();
        move |path| on_install_local(&c, &path)
    });
    ui.on_install_github({
        let c = ctx.clone();
        move |u, b, f| on_install_github(&c, &u, &b, &f)
    });
    ui.on_browse({
        let c = ctx.clone();
        move || on_browse(&c)
    });
    ui.on_set_enabled({
        let c = ctx.clone();
        move |id, en| on_set_enabled(&c, &id, en)
    });
    ui.on_bulk_set_enabled({
        let c = ctx.clone();
        move |en| on_bulk_set_enabled(&c, en)
    });
    ui.on_toggle_file_sync({
        let c = ctx.clone();
        move |s, i, t, en| on_toggle_file_sync(&c, &s, &i, &t, en)
    });
    ui.on_remove({
        let c = ctx.clone();
        move |id| on_remove(&c, &id)
    });
    ui.on_open_url({
        let c = ctx.clone();
        move |url| on_open_url(&c, &url)
    });
    ui.on_open_folder({
        let c = ctx.clone();
        move |path| on_open_folder(&c, &path)
    });

    ss.on_set_auto_update({
        let c = ctx.clone();
        move |on, min| on_set_auto_update(&c, on, min)
    });
    ss.on_set_tray_notifications({
        let c = ctx.clone();
        move |on| on_set_tray_notifications(&c, on)
    });
    ss.on_set_autostart({
        let c = ctx.clone();
        move |on| on_set_autostart(&c, on)
    });
    ui.on_respond_autostart_prompt({
        let c = ctx.clone();
        move |en| on_respond_autostart_prompt(&c, en)
    });

    ss.on_export_profile({
        let c = ctx.clone();
        move || on_export_profile(&c)
    });
    ss.on_import_profile({
        let c = ctx.clone();
        move || on_import_profile(&c)
    });
    ui.on_confirm_import_profile({
        let c = ctx.clone();
        move || on_confirm_import_profile(&c)
    });
    ui.on_cancel_import_profile({
        let c = ctx.clone();
        let w = weak.clone();
        move || on_cancel_import_profile(&c, &w)
    });

    ss.on_set_self_update_enabled({
        let c = ctx.clone();
        move |on| on_set_self_update_enabled(&c, on)
    });
    ss.on_save_self_update({
        let c = ctx.clone();
        move || on_save_self_update(&c)
    });
    ss.on_check_app_update({
        let c = ctx.clone();
        move || on_check_app_update(&c)
    });
    ss.on_apply_app_update({
        let c = ctx.clone();
        move || on_apply_app_update(&c)
    });
    ss.on_dismiss_app_update({
        let c = ctx.clone();
        move || on_dismiss_app_update(&c)
    });

    ui.on_update_all({
        let c = ctx.clone();
        move || on_update_all(&c)
    });
    ui.on_toggle_update_preview_item({
        let c = ctx.clone();
        move |i| on_toggle_update_preview_item(&c, i)
    });
    ui.on_select_all_update_preview({
        let c = ctx.clone();
        move |sel| on_select_all_update_preview(&c, sel)
    });
    ui.on_confirm_update_all({
        let c = ctx.clone();
        move || on_confirm_update_all(&c)
    });

    ui.on_apply_bundled_config({
        let c = ctx.clone();
        let w = weak;
        move |st| on_apply_bundled_config(&c, &w, st)
    });
    ui.on_ignore_bundled_config({
        let c = ctx.clone();
        move || respond_bundled_config(&c, false, None)
    });
    ui.on_install_all_from_source({
        let c = ctx.clone();
        move |url| on_install_all_from_source(&c, &url)
    });
    ui.on_dismiss_bundled_install_banner({
        let c = ctx.clone();
        move || on_dismiss_bundled_install_banner(&c)
    });
    ss.on_open_diagnostic_log({
        let c = ctx.clone();
        move || on_open_diagnostic_log(&c)
    });
}

fn apply_install_dir_change(
    ctx: &Ctx,
    fallback_shown: Option<String>,
    mutate: impl FnOnce(&mut App) -> Result<String>,
) {
    let (result, saved) = {
        let mut app = ctx.shared.write_or_recover();
        let r = mutate(&mut app);
        let s = r.is_ok().then(|| app.install_dir_display());
        (r, s)
    };
    if let Some(shown) = saved.or(fallback_shown) {
        ctx.with_ui(move |ui| ui.global::<SettingsState>().set_install_dir(shown.into()));
    }
    refresh_view(ctx);
    show_result(ctx, result);
}

fn run_local_dialog_install<Fut>(
    ctx: &Ctx,
    busy_label: &str,
    op: impl FnOnce(Ctx) -> Fut + Send + 'static,
    clear_on_ok: impl FnOnce(&AppWindow) + Send + 'static,
) where
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    ctx.with_ui(|ui| ui.set_local_error("".into()));
    run(ctx, busy_label.into(), move |c| async move {
        match op(c.clone()).await {
            Ok(message) => {
                c.with_ui(move |ui| {
                    clear_on_ok(&ui);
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
    });
}

fn respond_bundled_config(ctx: &Ctx, accept: bool, start_at_login: Option<bool>) {
    let ok = ctx.apply_and_refresh(|app| {
        if accept {
            app.accept_bundled_config_with_autostart(start_at_login)
        } else {
            app.ignore_bundled_config()
        }
    });
    if ok {
        if accept {
            let accent = ctx.shared.read_or_recover().settings.accent.clone();
            ctx.with_ui(move |ui| ui.global::<SettingsState>().set_accent_text(accent.into()));
        }
        kick_off_startup_checks(ctx);
    }
}

fn on_set_install_dir(ctx: &Ctx, dir: &str) {
    apply_install_dir_change(ctx, None, |app| app.set_install_dir(dir));
}

fn on_browse_install_dir(ctx: &Ctx) {
    spawn_folder_dialog(ctx, "Choose your ArcheAge addons folder", |ctx, picked| {
        let fallback = picked.clone();
        apply_install_dir_change(&ctx, Some(fallback), |app| app.set_install_dir(&picked));
    });
}

fn on_set_auto_detect_install_dir(ctx: &Ctx, on: bool) {
    if ctx.preview && on {
        ctx.apply_and_refresh(|_| {
            Err(anyhow::anyhow!(
                "Auto-detecting the real addon folder is disabled in --preview mode."
            ))
        });
        return;
    }
    apply_install_dir_change(ctx, None, |app| app.set_auto_detect_install_dir(on));
}

fn on_install(ctx: &Ctx, source_url: &str, id: &str) {
    let (source_url, id) = (source_url.to_string(), id.to_string());
    let card_key = format!("{source_url}|{id}");
    run_for_addon(ctx, card_key, format!("Downloading {id}…"), move |c| async move {
        app::install(&c.shared, &c.api, &source_url, &id).await
    });
}

fn on_install_local(ctx: &Ctx, path: &str) {
    let path = path.to_string();
    run_local_dialog_install(
        ctx,
        "Installing from the zip…",
        move |c| async move { app::install_local(&c.shared, &c.api, &path).await },
        |ui| ui.set_local_zip("".into()),
    );
}

fn on_install_github(ctx: &Ctx, url: &str, branch: &str, folder: &str) {
    let (url, branch, folder) = (url.to_string(), branch.to_string(), folder.to_string());
    run_local_dialog_install(
        ctx,
        "Downloading addon from GitHub…",
        move |c| async move { app::install_github(&c.shared, &c.api, &url, &branch, &folder).await },
        |ui| {
            ui.set_github_url("".into());
            ui.set_github_branch("".into());
            ui.set_github_folder("".into());
        },
    );
}

fn on_browse(ctx: &Ctx) {
    spawn_file_dialog(ctx, ZIP_DIALOG, |ctx, path| {
        ctx.with_ui(move |ui| {
            ui.set_local_zip(path.into());
            ui.set_local_error("".into());
        });
    });
}

fn on_set_enabled(ctx: &Ctx, id: &str, enabled: bool) {
    let id = id.to_string();
    let verb = if enabled { "Enabling" } else { "Disabling" };
    run_for_addon(ctx, id.clone(), format!("{verb} {id}…"), move |c| async move {
        app::set_enabled(&c.shared, &id, enabled).await
    });
}

fn on_bulk_set_enabled(ctx: &Ctx, enabled: bool) {
    let verb = if enabled {
        "Enabling all installed addons…".into()
    } else {
        "Disabling all installed addons…".into()
    };
    run(ctx, verb, move |c| async move {
        app::set_all_enabled(&c.shared, enabled).await
    });
}

fn on_toggle_file_sync(ctx: &Ctx, source_url: &str, id: &str, target: &str, enabled: bool) {
    let source_url = source_url.to_string();
    let id = id.to_string();
    let target = target.to_string();
    let verb = if enabled {
        "Enabling sync for"
    } else {
        "Disabling sync for"
    };
    run(ctx, format!("{verb} {target}…"), move |c| async move {
        app::set_file_sync(&c.shared, &c.api, &source_url, &id, &target, enabled).await
    });
}

fn on_remove(ctx: &Ctx, id: &str) {
    let id = id.to_string();
    run_for_addon(ctx, id.clone(), format!("Removing {id}…"), move |c| async move {
        app::remove(&c.shared, &id).await
    });
}

fn on_open_url(ctx: &Ctx, url: &str) {
    let allow_http = ctx.shared.read_or_recover().settings.allow_http;
    if let Err(e) = open_external_url(url, allow_http) {
        show_result(ctx, Err(e));
    }
}

fn on_open_folder(ctx: &Ctx, path: &str) {
    if let Err(e) = open_local_folder(Path::new(path)) {
        show_result(ctx, Err(e));
    }
}

fn on_set_auto_update(ctx: &Ctx, on: bool, minutes: i32) {
    ctx.apply_and_refresh(|app| app.set_auto_update(on, minutes.max(1) as u32));
}

fn on_set_tray_notifications(ctx: &Ctx, on: bool) {
    ctx.apply_and_refresh(|app| app.set_tray_notifications(on));
}

fn on_set_autostart(ctx: &Ctx, on: bool) {
    ctx.apply_and_refresh(|app| {
        if ctx.preview {
            anyhow::bail!("Changing OS autostart is disabled in --preview mode.");
        }
        app.set_autostart(on)
    });
}

fn on_respond_autostart_prompt(ctx: &Ctx, enable: bool) {
    ctx.apply_and_refresh(|app| {
        if ctx.preview && enable {
            let _ = app.respond_autostart_prompt(false);
            anyhow::bail!("Changing OS autostart is disabled in --preview mode.");
        }
        app.respond_autostart_prompt(enable)
    });
}

fn on_export_profile(ctx: &Ctx) {
    spawn_file_dialog(ctx, SAVE_PROFILE_DIALOG, |ctx, path| {
        // Build profile snapshot under read lock, then drop lock before disk I/O.
        let profile = {
            let app = ctx.shared.read_or_recover();
            settings::AddonProfile::from_settings(&app.settings)
        };
        let dest = Path::new(&path);
        let result = profile.save(dest).map(|()| {
            let s_n = profile.sources.len();
            let a_n = profile.addons.len();
            format!(
                "Exported {s_n} source{} and {a_n} addon{} to {}.",
                if s_n == 1 { "" } else { "s" },
                if a_n == 1 { "" } else { "s" },
                dest.display()
            )
        });
        show_result(&ctx, result);
    });
}

fn on_import_profile(ctx: &Ctx) {
    spawn_file_dialog(ctx, OPEN_PROFILE_DIALOG, |ctx, path| {
        let c = ctx.clone();
        let profile_path = PathBuf::from(path);
        ctx.runtime.spawn(async move {
            match app::preview_import_profile(&c.shared, profile_path).await {
                Ok(preview) => {
                    let display_path = preview.path.display().to_string();
                    let items = preview.items.clone();
                    let unpinned = preview.has_unpinned_sources;
                    *c.pending_profile_import.lock_or_recover() = Some(preview);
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

fn on_confirm_import_profile(ctx: &Ctx) {
    let Some(preview) = ctx.pending_profile_import.lock_or_recover().take() else {
        return;
    };
    let preview_backup = preview.clone();
    let started = run(ctx, "Importing addon profile…".into(), move |c| async move {
        app::import_reviewed_profile(&c.shared, &c.api, preview).await
    });
    if started {
        ctx.with_ui(|ui| {
            ui.set_show_profile_import(false);
            ui.set_profile_import_items(ModelRc::default());
        });
    } else {
        *ctx.pending_profile_import.lock_or_recover() = Some(preview_backup);
    }
}

fn on_cancel_import_profile(ctx: &Ctx, weak: &slint::Weak<AppWindow>) {
    *ctx.pending_profile_import.lock_or_recover() = None;
    if let Some(ui) = weak.upgrade() {
        ui.set_profile_import_items(ModelRc::default());
    }
}

fn on_set_self_update_enabled(ctx: &Ctx, on: bool) {
    ctx.apply_and_refresh(|app| app.set_self_update_enabled(on));
    if on && ctx.shared.read_or_recover().app_update_check_due_with(&ctx.api) {
        spawn_background_app_update_check(ctx);
    }
}

fn on_save_self_update(ctx: &Ctx) {
    let Some(ui) = WINDOW
        .with(|w| w.borrow().as_ref().map(|ui| ui.as_weak()))
        .and_then(|w| w.upgrade())
    else {
        return;
    };
    let (url, key) = (
        ui.global::<SettingsState>().get_self_update_url().to_string(),
        ui.global::<SettingsState>().get_self_update_key().to_string(),
    );
    run(ctx, "Saving app update server…".into(), move |c| async move {
        let message = app::configure_self_update(&c.shared, &c.api, &url, &key).await?;
        let (saved_url, saved_key) = {
            let app = c.shared.read_or_recover();
            (
                app.settings.self_update.url.clone().unwrap_or_default(),
                app.settings.self_update.key.clone().unwrap_or_default(),
            )
        };
        let check_now = !saved_url.is_empty();
        c.with_ui(move |ui| {
            ui.global::<SettingsState>().set_self_update_url(saved_url.into());
            ui.global::<SettingsState>().set_self_update_key(saved_key.into());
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

fn on_check_app_update(ctx: &Ctx) {
    run(ctx, "Checking for add on me updates…".into(), |c| async move {
        app::check_app_update(&c.shared, &c.api).await
    });
}

fn on_apply_app_update(ctx: &Ctx) {
    if ctx.preview {
        show_result(
            ctx,
            Err(anyhow::anyhow!(
                "Installing app self-updates is disabled in --preview mode."
            )),
        );
        return;
    }
    run(
        ctx,
        "Downloading and verifying add on me update…".into(),
        |c| async move {
            let exe =
                std::env::current_exe().map_err(|e| anyhow::anyhow!("could not locate the running executable: {e}"))?;
            let (replaced, expected_sha, message) = app::apply_app_update(&c.shared, &c.api, exe).await?;
            *c.restart_exe.lock_or_recover() = Some((replaced, expected_sha));
            let _ = slint::quit_event_loop();
            Ok(message)
        },
    );
}

fn on_dismiss_app_update(ctx: &Ctx) {
    ctx.shared.write_or_recover().dismiss_app_update();
    refresh_view(ctx);
}

fn on_update_all(ctx: &Ctx) {
    run(ctx, "Checking for updates…".into(), |c| async move {
        let (pending_all, mut warnings) = app::preview_updates(&c.shared, &c.api).await?;
        // Synced files always update silently without prompting.
        let (synced_msgs, sync_errs) = app::sync_all_changed_files(&c.shared, &c.api).await;
        warnings.extend(sync_errs);
        let pending: Vec<app::PendingUpdate> = pending_all.into_iter().filter(|u| !u.sync_only).collect();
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
        let entries: Vec<(app::PendingUpdate, bool)> = pending.into_iter().map(|u| (u, true)).collect();
        *c.pending_updates.lock_or_recover() = entries.clone();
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

fn on_toggle_update_preview_item(ctx: &Ctx, index: i32) {
    let idx = index.max(0) as usize;
    let (new_sel, entries) = {
        let mut list = ctx.pending_updates.lock_or_recover();
        let mut sel_now = false;
        if let Some((_, sel)) = list.get_mut(idx) {
            *sel = !*sel;
            sel_now = *sel;
        }
        (sel_now, list.clone())
    };
    ctx.with_ui(move |ui| view_model::toggle_update_preview_row(&ui, idx, new_sel, &entries));
}

fn on_select_all_update_preview(ctx: &Ctx, selected: bool) {
    let entries = {
        let mut list = ctx.pending_updates.lock_or_recover();
        for (_, sel) in list.iter_mut() {
            *sel = selected;
        }
        list.clone()
    };
    ctx.with_ui(move |ui| view_model::select_all_update_preview_rows(&ui, selected, &entries));
}

fn on_confirm_update_all(ctx: &Ctx) {
    let selected: HashSet<String> = ctx
        .pending_updates
        .lock_or_recover()
        .iter()
        .filter(|(_, sel)| *sel)
        .map(|(u, _)| u.id.clone())
        .collect();
    if selected.is_empty() {
        return;
    }
    if update_selected(ctx, Some(selected)) {
        ctx.with_ui(|ui| ui.set_show_update_preview(false));
    }
}

fn on_apply_bundled_config(ctx: &Ctx, weak: &slint::Weak<AppWindow>, start_at_login: bool) {
    let show_autostart = weak.upgrade().is_some_and(|u| u.get_bundled_prompt_show_autostart());
    let choice = show_autostart.then_some(if ctx.preview { false } else { start_at_login });
    respond_bundled_config(ctx, true, choice);
}

fn on_install_all_from_source(ctx: &Ctx, source_url: &str) {
    let url = source_url.to_string();
    run(ctx, "Installing addons…".into(), move |c| async move {
        app::install_all_from_source(&c.shared, &c.api, &url).await
    });
}

fn on_dismiss_bundled_install_banner(ctx: &Ctx) {
    ctx.shared.write_or_recover().dismiss_bundled_install_banner();
    refresh_view(ctx);
}

fn on_open_diagnostic_log(ctx: &Ctx) {
    let log_path = {
        let app = ctx.shared.read_or_recover();
        crate::diagnostics::log_path_for(&app.settings_path)
    };
    let res = if std::fs::symlink_metadata(&log_path).is_ok() {
        open_local_log_file(&log_path).map(|()| format!("Opened {}.", log_path.display()))
    } else if let Some(parent) = log_path.parent() {
        open_local_folder(parent).map(|()| format!("Opened {}.", parent.display()))
    } else {
        Err(anyhow::anyhow!(
            "The diagnostic log {} does not exist yet.",
            log_path.display()
        ))
    };
    show_result(ctx, res);
}
