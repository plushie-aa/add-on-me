//! Addon install/remove/sync, install-dir, autostart, profiles, self-update, and update preview callbacks.

use crate::*;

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

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    let ss = ui.global::<SettingsState>();
    ss.on_set_install_dir({
        let ctx = ctx.clone();
        move |dir| apply_install_dir_change(&ctx, None, |app| app.set_install_dir(&dir))
    });

    ss.on_browse_install_dir({
        let ctx = ctx.clone();
        move || {
            spawn_folder_dialog(&ctx, "Choose your ArcheAge addons folder", |ctx, picked| {
                let fallback = picked.clone();
                apply_install_dir_change(&ctx, Some(fallback), |app| app.set_install_dir(&picked));
            });
        }
    });

    ss.on_set_auto_detect_install_dir({
        let ctx = ctx.clone();
        move |on| {
            if ctx.preview && on {
                ctx.apply_and_refresh(|_| {
                    Err(anyhow::anyhow!(
                        "Auto-detecting the real addon folder is disabled in --preview mode."
                    ))
                });
                return;
            }
            apply_install_dir_change(&ctx, None, |app| app.set_auto_detect_install_dir(on));
        }
    });

    ui.on_install({
        let ctx = ctx.clone();
        move |source_url, id| {
            let (source_url, id) = (source_url.to_string(), id.to_string());
            let card_key = format!("{source_url}|{id}");
            run_for_addon(&ctx, card_key, format!("Downloading {id}…"), move |c| async move {
                app::install(&c.shared, &c.api, &source_url, &id).await
            });
        }
    });

    ui.on_install_local({
        let ctx = ctx.clone();
        move |path| {
            let path = path.to_string();
            run_local_dialog_install(
                &ctx,
                "Installing from the zip…",
                move |c| async move { app::install_local(&c.shared, &c.api, &path).await },
                |ui| ui.set_local_zip("".into()),
            );
        }
    });

    ui.on_install_github({
        let ctx = ctx.clone();
        move |url, branch, folder| {
            let (url, branch, folder) = (url.to_string(), branch.to_string(), folder.to_string());
            run_local_dialog_install(
                &ctx,
                "Downloading addon from GitHub…",
                move |c| async move { app::install_github(&c.shared, &c.api, &url, &branch, &folder).await },
                |ui| {
                    ui.set_github_url("".into());
                    ui.set_github_branch("".into());
                    ui.set_github_folder("".into());
                },
            );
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
            run_for_addon(&ctx, id.clone(), format!("{verb} {id}…"), move |c| async move {
                app::set_enabled(&c.shared, &id, enabled).await
            });
        }
    });

    ui.on_bulk_set_enabled({
        let ctx = ctx.clone();
        move |enabled| {
            let verb = if enabled {
                "Enabling all installed addons…".into()
            } else {
                "Disabling all installed addons…".into()
            };
            run(&ctx, verb, move |c| async move {
                app::set_all_enabled(&c.shared, enabled).await
            });
        }
    });

    ui.on_toggle_file_sync({
        let ctx = ctx.clone();
        move |source_url, id, target, enabled| {
            let source_url = source_url.to_string();
            let id = id.to_string();
            let target = target.to_string();
            let verb = if enabled {
                "Enabling sync for"
            } else {
                "Disabling sync for"
            };
            run(&ctx, format!("{verb} {target}…"), move |c| async move {
                app::set_file_sync(&c.shared, &c.api, &source_url, &id, &target, enabled).await
            });
        }
    });

    ui.on_remove({
        let ctx = ctx.clone();
        move |id| {
            let id = id.to_string();
            run_for_addon(&ctx, id.clone(), format!("Removing {id}…"), move |c| async move {
                app::remove(&c.shared, &id).await
            });
        }
    });

    ui.on_open_url({
        let ctx = ctx.clone();
        move |url| {
            let url = url.to_string();
            let allow_http = ctx.shared.read_or_recover().settings.allow_http;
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

    ss.on_set_auto_update({
        let ctx = ctx.clone();
        move |on, minutes| {
            ctx.apply_and_refresh(|app| app.set_auto_update(on, minutes.max(1) as u32));
        }
    });

    ss.on_set_tray_notifications({
        let ctx = ctx.clone();
        move |on| {
            ctx.apply_and_refresh(|app| app.set_tray_notifications(on));
        }
    });

    ss.on_set_autostart({
        let ctx = ctx.clone();
        move |on| {
            ctx.apply_and_refresh(|app| {
                if ctx.preview {
                    anyhow::bail!("Changing OS autostart is disabled in --preview mode.");
                }
                app.set_autostart(on)
            });
        }
    });

    ui.on_respond_autostart_prompt({
        let ctx = ctx.clone();
        move |enable| {
            ctx.apply_and_refresh(|app| {
                if ctx.preview && enable {
                    let _ = app.respond_autostart_prompt(false);
                    anyhow::bail!("Changing OS autostart is disabled in --preview mode.");
                }
                app.respond_autostart_prompt(enable)
            });
        }
    });

    ss.on_export_profile({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, SAVE_PROFILE_DIALOG, |ctx, path| {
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
    });

    ss.on_import_profile({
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
    });

    ui.on_confirm_import_profile({
        let ctx = ctx.clone();
        move || {
            let Some(preview) = ctx.pending_profile_import.lock_or_recover().take() else {
                return;
            };
            let preview_backup = preview.clone();
            let started = run(&ctx, "Importing addon profile…".into(), move |c| async move {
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
    });

    ui.on_cancel_import_profile({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            *ctx.pending_profile_import.lock_or_recover() = None;
            if let Some(ui) = weak.upgrade() {
                ui.set_profile_import_items(ModelRc::default());
            }
        }
    });

    ss.on_set_self_update_enabled({
        let ctx = ctx.clone();
        move |on| {
            ctx.apply_and_refresh(|app| app.set_self_update_enabled(on));
            if on && ctx.shared.read_or_recover().app_update_check_due_with(&ctx.api) {
                spawn_background_app_update_check(&ctx);
            }
        }
    });

    ss.on_save_self_update({
        let ctx = ctx.clone();
        move || {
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
            run(&ctx, "Saving app update server…".into(), move |c| async move {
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
    });

    ss.on_check_app_update({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Checking for add on me updates…".into(), |c| async move {
                app::check_app_update(&c.shared, &c.api).await
            });
        }
    });

    ss.on_apply_app_update({
        let ctx = ctx.clone();
        move || {
            if ctx.preview {
                show_result(
                    &ctx,
                    Err(anyhow::anyhow!(
                        "Installing app self-updates is disabled in --preview mode."
                    )),
                );
                return;
            }
            run(
                &ctx,
                "Downloading and verifying add on me update…".into(),
                |c| async move {
                    let exe = std::env::current_exe()
                        .map_err(|e| anyhow::anyhow!("could not locate the running executable: {e}"))?;
                    let (replaced, expected_sha, message) = app::apply_app_update(&c.shared, &c.api, exe).await?;
                    *c.restart_exe.lock_or_recover() = Some((replaced, expected_sha));
                    let _ = slint::quit_event_loop();
                    Ok(message)
                },
            );
        }
    });

    ss.on_dismiss_app_update({
        let ctx = ctx.clone();
        move || {
            ctx.shared.write_or_recover().dismiss_app_update();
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
    });

    ui.on_toggle_update_preview_item({
        let ctx = ctx.clone();
        move |index| {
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
    });

    ui.on_select_all_update_preview({
        let ctx = ctx.clone();
        move |selected| {
            let entries = {
                let mut list = ctx.pending_updates.lock_or_recover();
                for (_, sel) in list.iter_mut() {
                    *sel = selected;
                }
                list.clone()
            };
            ctx.with_ui(move |ui| view_model::select_all_update_preview_rows(&ui, selected, &entries));
        }
    });

    ui.on_confirm_update_all({
        let ctx = ctx.clone();
        move || {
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
            if update_selected(&ctx, Some(selected)) {
                ctx.with_ui(|ui| ui.set_show_update_preview(false));
            }
        }
    });

    ui.on_apply_bundled_config({
        let ctx = ctx.clone();
        let ui_weak = ui.as_weak();
        move |start_at_login| {
            let show_autostart = ui_weak.upgrade().is_some_and(|u| u.get_bundled_prompt_show_autostart());
            let choice = show_autostart.then_some(if ctx.preview { false } else { start_at_login });
            respond_bundled_config(&ctx, true, choice);
        }
    });

    ui.on_ignore_bundled_config({
        let ctx = ctx.clone();
        move || respond_bundled_config(&ctx, false, None)
    });

    ui.on_install_all_from_source({
        let ctx = ctx.clone();
        move |source_url| {
            let url = source_url.to_string();
            run(&ctx, "Installing addons…".into(), move |c| async move {
                app::install_all_from_source(&c.shared, &c.api, &url).await
            });
        }
    });

    ui.on_dismiss_bundled_install_banner({
        let ctx = ctx.clone();
        move || {
            ctx.shared.write_or_recover().dismiss_bundled_install_banner();
            refresh_view(&ctx);
        }
    });
}
