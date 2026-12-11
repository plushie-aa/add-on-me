//! General Slint UI callbacks (catalog, sources, settings, updates, details).

use crate::*;

static PROBE_SOURCE_GEN: AtomicU64 = AtomicU64::new(0);
static COPIED_TAG_GEN: AtomicU64 = AtomicU64::new(0);

/// Toggles `#tag` in or out of a whitespace-separated search query (case-insensitive).
pub(crate) fn toggle_search_tag_query(current: &str, tag: &str) -> String {
    let clean = tag.trim().trim_start_matches('#');
    if clean.is_empty() {
        return current.to_string();
    }
    let mut tokens: Vec<String> = current.split_whitespace().map(str::to_string).collect();
    let before = tokens.len();
    tokens.retain(|tok| !tok.strip_prefix('#').is_some_and(|t| t.eq_ignore_ascii_case(clean)));
    if tokens.len() == before {
        tokens.push(format!("#{clean}"));
    }
    tokens.join(" ")
}

pub(crate) fn wire_ui_callbacks(ui: &AppWindow, ctx: &Ctx) {
    ui.on_refresh({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Fetching the addon list…".into(), |c| async move {
                refresh_and_sync_files(&c).await
            });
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
            });
        }
    });

    ui.on_toggle_section({
        let ctx = ctx.clone();
        move |key| {
            ctx.shared.write_or_recover().toggle_section(&key);
            refresh_view_and_icons(&ctx);
        }
    });

    ui.on_set_sidebar_open({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |open| {
            ctx.auto_collapsed_sidebar.store(false, Ordering::Relaxed);
            let result = ctx.shared.write_or_recover().set_sidebar_open(open);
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
            let result = ctx.shared.write_or_recover().set_selected_source(&key);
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
                let result = ctx.shared.write_or_recover().set_selected_source(&key);
                ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
                refresh_view_and_icons(&ctx);
                if let Err(e) = result {
                    show_result(&ctx, Err(e));
                }
            }
        }
    });

    ui.global::<SettingsState>().on_add_source({
        let ctx = ctx.clone();
        move || {
            let Some(ui) = WINDOW
                .with(|w| w.borrow().as_ref().map(|ui| ui.as_weak()))
                .and_then(|w| w.upgrade())
            else {
                return;
            };
            let (name, url, key) = (
                ui.global::<SettingsState>().get_new_source_name().to_string(),
                ui.global::<SettingsState>().get_new_source_url().to_string(),
                ui.global::<SettingsState>().get_new_source_key().to_string(),
            );
            run(&ctx, "Adding the source…".into(), move |c| async move {
                let message = app::add_source(&c.shared, &c.api, &name, &url, &key).await?;
                // Clear the boxes, then show the new source's addons.
                c.with_ui(|ui| {
                    let ss = ui.global::<SettingsState>();
                    ss.set_new_source_name("".into());
                    ss.set_new_source_url("".into());
                    ss.set_new_source_key("".into());
                    ss.set_probe_result_summary("".into());
                    ss.set_probe_result_key("".into());
                    ss.set_probe_result_error(false);
                });
                let listed = app::refresh(&c.shared, &c.api)
                    .await
                    .unwrap_or_else(|e| format!("{e:#}"));
                Ok(format!("{message} {listed}"))
            });
        }
    });

    ui.global::<SettingsState>().on_test_new_source({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let ss = ui.global::<SettingsState>();
            let url = ss.get_new_source_url().to_string();
            if url.trim().is_empty() {
                ss.set_probe_result_error(true);
                ss.set_probe_result_summary("Enter a server URL first.".into());
                ss.set_probe_result_key("".into());
                return;
            }
            let gen = PROBE_SOURCE_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            ss.set_probing_source(true);
            ss.set_probe_result_summary("".into());
            ss.set_probe_result_key("".into());
            ss.set_probe_result_error(false);
            let c = ctx.clone();
            ctx.runtime.spawn(async move {
                let res = app::probe_source(&c.shared, &c.api, &url).await;
                c.with_ui(move |ui| {
                    if PROBE_SOURCE_GEN.load(Ordering::SeqCst) != gen {
                        return;
                    }
                    let ss = ui.global::<SettingsState>();
                    ss.set_probing_source(false);
                    match res {
                        Ok(probe) => {
                            let mut parts = vec![match probe.kind {
                                settings::SourceKind::Classic => {
                                    "Reachable · Classic Addon Manager catalog".to_string()
                                }
                                settings::SourceKind::Signed => "Reachable · Signed addon server".to_string(),
                            }];
                            if probe.auth_enabled {
                                parts.push(if probe.auth_required {
                                    "Discord auth required".into()
                                } else {
                                    "Discord auth".into()
                                });
                            }
                            if probe.publish_enabled {
                                parts.push("Publishing".into());
                            }
                            if probe.key.is_some() {
                                parts.push("Publisher key offered".into());
                            }
                            ss.set_probe_result_summary(parts.join(" · ").into());
                            ss.set_probe_result_key(probe.key.unwrap_or_default().into());
                            ss.set_probe_result_error(false);
                        }
                        Err(e) => {
                            ss.set_probe_result_summary(format!("{e:#}").into());
                            ss.set_probe_result_key("".into());
                            ss.set_probe_result_error(true);
                        }
                    }
                });
            });
        }
    });

    ui.global::<SettingsState>().on_probe_existing_source_key({
        let ctx = ctx.clone();
        move |url| {
            let url = url.to_string();
            let gen = PROBE_SOURCE_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let url_ui = url.clone();
            ctx.with_ui(move |ui| {
                let ss = ui.global::<SettingsState>();
                ss.set_key_update_url(url_ui.into());
                ss.set_probing_source(true);
            });
            let c = ctx.clone();
            ctx.runtime.spawn(async move {
                let res = app::probe_source(&c.shared, &c.api, &url).await;
                c.with_ui(move |ui| {
                    if PROBE_SOURCE_GEN.load(Ordering::SeqCst) != gen {
                        return;
                    }
                    let ss = ui.global::<SettingsState>();
                    ss.set_probing_source(false);
                    match res {
                        Ok(probe) => {
                            if let Some(key) = probe.key {
                                ss.set_key_update_draft(key.into());
                                let msg = "Fetched publisher key from server — verify it, then click Save key.";
                                set_status(&ui, msg, false);
                                show_toast(&ui, msg, false);
                            } else {
                                let msg = "Server did not advertise a publisher key at /api/public-key.";
                                set_status(&ui, msg, true);
                                show_toast(&ui, msg, true);
                            }
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            set_status(&ui, &msg, true);
                            show_toast(&ui, &msg, true);
                        }
                    }
                });
            });
        }
    });

    ui.global::<SettingsState>().on_update_source_key({
        let ctx = ctx.clone();
        move |url, new_key| {
            let url_str = url.to_string();
            let result = ctx.shared.write_or_recover().update_source_key(&url_str, &new_key);
            let ok = result.is_ok();
            if ok {
                ctx.with_ui(|ui| {
                    let ss = ui.global::<SettingsState>();
                    ss.set_key_update_url("".into());
                    ss.set_key_update_draft("".into());
                    ss.set_highlighted_source_url("".into());
                });
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
            if ok {
                let key = url_str;
                run(
                    &ctx,
                    "Re-verifying source with updated key…".into(),
                    move |c| async move { app::refresh_source(&c.shared, &c.api, &key).await },
                );
            }
        }
    });

    ui.global::<SettingsState>().on_add_classic_catalog({
        let ctx = ctx.clone();
        move || {
            run(
                &ctx,
                "Adding the ArcheAge Classic catalog…".into(),
                move |c| async move {
                    let message =
                        app::add_classic_source(&c.shared, &c.api, "ArcheAge Classic", api::CLASSIC_CATALOG_URL)
                            .await?;
                    let listed = app::refresh(&c.shared, &c.api)
                        .await
                        .unwrap_or_else(|e| format!("{e:#}"));
                    Ok(format!("{message} {listed}"))
                },
            );
        }
    });

    ui.global::<SettingsState>().on_remove_source({
        let ctx = ctx.clone();
        move |index| {
            let idx = index.max(0) as usize;
            let removed_url = ctx
                .shared
                .read_or_recover()
                .settings
                .sources
                .get(idx)
                .map(|s| s.url.clone());
            if let Some(url) = removed_url {
                let mut map = ctx.discord_logins.lock_or_recover();
                let next = map.get(&url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(url.clone(), next);
                drop(map);
                ctx.signing_in.lock_or_recover().remove(&url);
            }
            let result = ctx.shared.write_or_recover().remove_source(idx);
            refresh_view(&ctx);
            sync_publish_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_move_source({
        let ctx = ctx.clone();
        move |index, delta| {
            let result = ctx
                .shared
                .write_or_recover()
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

    ui.global::<SettingsState>().on_rename_source({
        let ctx = ctx.clone();
        move |index, name| {
            let result = ctx
                .shared
                .write_or_recover()
                .rename_source(index.max(0) as usize, &name);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_source_auto_update({
        let ctx = ctx.clone();
        move |index, enabled| {
            let result = ctx
                .shared
                .write_or_recover()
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
                let mut map = ctx.discord_logins.lock_or_recover();
                let next = map.get(&source_url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(source_url.clone(), next);
                next
            };
            ctx.signing_in.lock_or_recover().insert(source_url.clone());
            refresh_view(&ctx);
            fn is_current(c: &Ctx, url: &str, gen: u64) -> bool {
                c.discord_logins.lock_or_recover().get(url).copied() == Some(gen)
            }
            fn clear_signing_in(c: &Ctx, url: &str, gen: u64) {
                if is_current(c, url, gen) {
                    c.signing_in.lock_or_recover().remove(url);
                    refresh_view(c);
                }
            }
            ctx.runtime.spawn(async move {
                // If this is a loopback `--dev-auth` dev server, connect via `/api/auth/info`
                // directly instead of starting a Discord OAuth browser flow.
                let dev_probe = {
                    let app = c.shared.read_or_recover();
                    (
                        app.settings.allow_http
                            && addon_core::Url::parse(&source_url).ok().is_some_and(|u| {
                                u.scheme() == "http" && u.host_str().is_some_and(addon_shared::is_loopback_host)
                            }),
                        app.source_by_url(&source_url).cloned(),
                    )
                };
                if let (true, Some(src)) = dev_probe {
                    if let Ok(info) = c.api.auth_info(&source_url, None, true).await {
                        if !is_current(&c, &source_url, attempt) {
                            return;
                        }
                        if info.enabled && info.provider.as_deref() == Some("dev") {
                            if let Some(user) = info.user.clone() {
                                let still_exists = {
                                    let mut app = c.shared.write_or_recover();
                                    if app.source_by_url(&source_url).is_some() {
                                        app.apply_auth_info(&src, Some(info));
                                        true
                                    } else {
                                        false
                                    }
                                };
                                if !still_exists {
                                    clear_signing_in(&c, &source_url, attempt);
                                    return;
                                }
                                clear_signing_in(&c, &source_url, attempt);
                                let _ = app::publish::fetch_publish_status(&c.shared, &c.api, &source_url).await;
                                refresh_view_and_icons(&c);
                                sync_publish_view(&c);
                                show_result(&c, Ok(format!("Connected via --dev-auth as @{}.", user.username)));
                                return;
                            }
                        }
                    }
                }

                let (login_id, verifier, auth_url) =
                    match app::begin_discord_login(&c.shared, &c.api, &source_url).await {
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
                    match app::poll_discord_login_raw(&c.shared, &c.api, &source_url, &login_id, &verifier).await {
                        Ok(None) => {
                            transient_errors = 0;
                        }
                        Ok(Some((token, user))) => {
                            if !is_current(&c, &source_url, attempt) {
                                return;
                            }
                            match app::commit_discord_login(&c.shared, &source_url, &token, &user) {
                                Ok(false) => {
                                    clear_signing_in(&c, &source_url, attempt);
                                    return;
                                }
                                Err(e) => {
                                    clear_signing_in(&c, &source_url, attempt);
                                    show_result(&c, Err(e));
                                    return;
                                }
                                Ok(true) => {}
                            }
                            c.signing_in.lock_or_recover().remove(&source_url);
                            let listed = if !c.shared.read_or_recover().busy {
                                app::refresh(&c.shared, &c.api)
                                    .await
                                    .unwrap_or_else(|e| format!("{e:#}"))
                            } else {
                                String::new()
                            };
                            let _ = app::publish::fetch_publish_status(&c.shared, &c.api, &source_url).await;
                            refresh_view_and_icons(&c);
                            sync_publish_view(&c);
                            let msg = if listed.is_empty() {
                                format!("Signed in to Discord as @{}.", user.username)
                            } else {
                                format!("Signed in to Discord as @{}. {listed}", user.username)
                            };
                            show_result(&c, Ok(msg));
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
                let mut map = ctx.discord_logins.lock_or_recover();
                let next = map.get(&source_url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(source_url.clone(), next);
            }
            ctx.signing_in.lock_or_recover().remove(&source_url);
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
                let mut map = ctx.discord_logins.lock_or_recover();
                let next = map.get(&source_url).copied().unwrap_or(0).wrapping_add(1);
                map.insert(source_url.clone(), next);
            }
            ctx.signing_in.lock_or_recover().remove(&source_url);
            let res = ctx.shared.write_or_recover().sign_out_source(&source_url);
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

    ui.global::<SettingsState>().on_set_install_dir({
        let ctx = ctx.clone();
        move |dir| {
            let (result, saved) = {
                let mut app = ctx.shared.write_or_recover();
                let r = app.set_install_dir(&dir);
                let s = r.is_ok().then(|| app.install_dir_display());
                (r, s)
            };
            if let Some(saved) = saved {
                // Show the folder as saved (e.g. with ~ expanded).
                ctx.with_ui(move |ui| ui.global::<SettingsState>().set_install_dir(saved.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_browse_install_dir({
        let ctx = ctx.clone();
        move || {
            spawn_folder_dialog(&ctx, "Choose your ArcheAge addons folder", |ctx, picked| {
                let (result, saved) = {
                    let mut app = ctx.shared.write_or_recover();
                    let r = app.set_install_dir(&picked);
                    let s = r.is_ok().then(|| app.install_dir_display());
                    (r, s)
                };
                let shown = saved.unwrap_or(picked);
                ctx.with_ui(move |ui| ui.global::<SettingsState>().set_install_dir(shown.into()));
                refresh_view(&ctx);
                show_result(&ctx, result);
            });
        }
    });

    ui.global::<SettingsState>().on_set_auto_detect_install_dir({
        let ctx = ctx.clone();
        move |on| {
            let (result, saved) = {
                let mut app = ctx.shared.write_or_recover();
                let r = app.set_auto_detect_install_dir(on);
                let s = r.is_ok().then(|| app.install_dir_display());
                (r, s)
            };
            if let Some(saved) = saved {
                ctx.with_ui(move |ui| ui.global::<SettingsState>().set_install_dir(saved.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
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
            });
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
            });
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

    ui.global::<SettingsState>().on_set_auto_update({
        let ctx = ctx.clone();
        move |on, minutes| {
            let result = ctx.shared.write_or_recover().set_auto_update(on, minutes.max(1) as u32);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_tray_notifications({
        let ctx = ctx.clone();
        move |on| {
            let result = ctx.shared.write_or_recover().set_tray_notifications(on);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_autostart({
        let ctx = ctx.clone();
        move |on| {
            let result = ctx.shared.write_or_recover().set_autostart(on);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_respond_autostart_prompt({
        let ctx = ctx.clone();
        move |enable| {
            let result = ctx.shared.write_or_recover().respond_autostart_prompt(enable);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_export_profile({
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

    ui.global::<SettingsState>().on_import_profile({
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

    ui.global::<SettingsState>().on_set_self_update_enabled({
        let ctx = ctx.clone();
        move |on| {
            let result = ctx.shared.write_or_recover().set_self_update_enabled(on);
            refresh_view(&ctx);
            show_result(&ctx, result);
            if on && ctx.shared.read_or_recover().app_update_check_due_with(&ctx.api) {
                spawn_background_app_update_check(&ctx);
            }
        }
    });

    ui.global::<SettingsState>().on_save_self_update({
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

    ui.global::<SettingsState>().on_check_app_update({
        let ctx = ctx.clone();
        move || {
            run(&ctx, "Checking for add on me updates…".into(), |c| async move {
                app::check_app_update(&c.shared, &c.api).await
            });
        }
    });

    ui.global::<SettingsState>().on_apply_app_update({
        let ctx = ctx.clone();
        move || {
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

    ui.global::<SettingsState>().on_dismiss_app_update({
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
            let entries = {
                let mut list = ctx.pending_updates.lock_or_recover();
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
                let mut list = ctx.pending_updates.lock_or_recover();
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
        move || {
            let result = ctx.shared.write_or_recover().accept_bundled_config();
            if result.is_ok() {
                let accent = ctx.shared.read_or_recover().settings.accent.clone();
                ctx.with_ui(move |ui| ui.global::<SettingsState>().set_accent_text(accent.into()));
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
            let result = ctx.shared.write_or_recover().ignore_bundled_config();
            refresh_view(&ctx);
            let ok = result.is_ok();
            show_result(&ctx, result);
            if ok {
                kick_off_startup_checks(&ctx);
            }
        }
    });

    ui.global::<SettingsState>().on_set_accent({
        let ctx = ctx.clone();
        move |text| {
            let result = ctx.shared.write_or_recover().set_accent(&text);
            if result.is_ok() {
                let accent = ctx.shared.read_or_recover().settings.accent.clone();
                ctx.with_ui(move |ui| ui.global::<SettingsState>().set_accent_text(accent.into()));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_theme({
        let ctx = ctx.clone();
        move |key| {
            let result = ctx.shared.write_or_recover().set_theme(&key);
            if result.is_ok() {
                let (preset, custom) = {
                    let app = ctx.shared.read_or_recover();
                    (app.settings.theme, app.settings.custom_theme.clone())
                };
                ctx.with_ui(move |ui| sync_custom_theme_inputs(&ui, preset, &custom));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_custom_theme_color({
        let ctx = ctx.clone();
        move |slot, hex| {
            let slot_str = slot.to_string();
            let result = ctx.shared.write_or_recover().set_custom_theme_color(&slot_str, &hex);
            if result.is_ok() {
                let (preset, custom) = {
                    let app = ctx.shared.read_or_recover();
                    (app.settings.theme, app.settings.custom_theme.clone())
                };
                ctx.with_ui(move |ui| view_model::sync_custom_theme_input_slot(&ui, preset, &custom, &slot_str));
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_import_theme_code({
        let ctx = ctx.clone();
        move |code| {
            let result = ctx.shared.write_or_recover().import_theme_code(&code);
            if result.is_ok() {
                let (preset, custom, accent) = {
                    let app = ctx.shared.read_or_recover();
                    (
                        app.settings.theme,
                        app.settings.custom_theme.clone(),
                        app.settings.accent.clone(),
                    )
                };
                ctx.with_ui(move |ui| {
                    let ss = ui.global::<SettingsState>();
                    ss.set_accent_text(accent.into());
                    ss.set_theme_import_draft("".into());
                    sync_custom_theme_inputs(&ui, preset, &custom);
                });
            }
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    let picker_hsv = Rc::new(RefCell::new((200.0_f32, 0.6_f32, 1.0_f32)));
    ui.global::<SettingsState>().on_open_color_picker({
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |slot| {
            let Some(ui) = weak.upgrade() else { return };
            let colors = ui.global::<Colors>();
            let (title, current) = match slot.as_str() {
                "window" => ("Window background", colors.get_window()),
                "bar" => ("Header & sidebar", colors.get_bar()),
                "card" => ("Cards & panels", colors.get_card()),
                "text" => ("Primary text", colors.get_text()),
                "accent" => ("Accent colour", ui.global::<Theme>().get_accent()),
                _ => return,
            };
            let (h, s, v) = view_model::rgb_to_hsv(current.red(), current.green(), current.blue());
            *picker_hsv.borrow_mut() = (h, s, v);
            let ss = ui.global::<SettingsState>();
            ss.set_color_picker_slot(slot);
            ss.set_color_picker_title(title.into());
            ss.set_color_picker_original(current);
            ss.set_color_picker_error("".into());
            ss.set_color_picker_wheel(view_model::color_wheel_image());
            view_model::apply_color_picker_hsv(&ui, h, s, v, true);
            ss.set_color_picker_open(true);
        }
    });

    let preview_picker_theme = |ui: &AppWindow, ctx: &Ctx| {
        let ss = ui.global::<SettingsState>();
        let slot = ss.get_color_picker_slot().to_string();
        let hex = ss.get_color_picker_hex().to_string();
        let Some(norm) = settings::normalize_color(&hex) else {
            return;
        };
        let (mut preset, mut custom, mut accent) = {
            let app = ctx.shared.read_or_recover();
            (
                app.settings.theme,
                app.settings.custom_theme.clone(),
                app.settings.accent.clone(),
            )
        };
        if slot == "accent" {
            accent = norm;
        } else {
            if preset != settings::ThemePreset::Custom {
                let (bw, bb, bc, bt) = preset.base_hexes();
                custom = settings::CustomThemeColors {
                    window: Some(bw.into()),
                    bar: Some(bb.into()),
                    card: Some(bc.into()),
                    text: Some(bt.into()),
                };
                preset = settings::ThemePreset::Custom;
            }
            match slot.as_str() {
                "window" => custom.window = Some(norm),
                "bar" => custom.bar = Some(norm),
                "card" => custom.card = Some(norm),
                "text" => custom.text = Some(norm),
                _ => return,
            }
        }
        view_model::apply_theme(ui, preset, &custom, &accent);
    };

    ui.global::<SettingsState>().on_picker_set_wheel({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |nx, ny| {
            let Some(ui) = weak.upgrade() else { return };
            let h = ny.atan2(nx).to_degrees().rem_euclid(360.0);
            let s = (nx * nx + ny * ny).sqrt().clamp(0.0, 1.0);
            let v = {
                let mut state = picker_hsv.borrow_mut();
                state.0 = h;
                state.1 = s;
                state.2
            };
            view_model::apply_color_picker_hsv(&ui, h, s, v, true);
            ui.global::<SettingsState>().set_color_picker_error("".into());
            preview_picker_theme(&ui, &ctx);
        }
    });

    ui.global::<SettingsState>().on_picker_set_value({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |val| {
            let Some(ui) = weak.upgrade() else { return };
            let v = val.clamp(0.0, 1.0);
            let (h, s) = {
                let mut state = picker_hsv.borrow_mut();
                state.2 = v;
                (state.0, state.1)
            };
            view_model::apply_color_picker_hsv(&ui, h, s, v, true);
            ui.global::<SettingsState>().set_color_picker_error("".into());
            preview_picker_theme(&ui, &ctx);
        }
    });

    ui.global::<SettingsState>().on_picker_set_hex({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let picker_hsv = picker_hsv.clone();
        move |text| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some(norm) = settings::normalize_color(&text) {
                if let Some(c) = view_model::parse_color(&norm) {
                    let (h, s, v) = view_model::rgb_to_hsv(c.red(), c.green(), c.blue());
                    *picker_hsv.borrow_mut() = (h, s, v);
                    view_model::apply_color_picker_hsv(&ui, h, s, v, false);
                    ui.global::<SettingsState>().set_color_picker_error("".into());
                    preview_picker_theme(&ui, &ctx);
                }
            }
        }
    });

    ui.global::<SettingsState>().on_picker_cancel({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let ss = ui.global::<SettingsState>();
            ss.set_color_picker_error("".into());
            ss.set_color_picker_open(false);
            ss.set_color_picker_wheel(slint::Image::default());
            view_model::clear_color_wheel_cache();
            let (preset, custom, accent) = {
                let app = ctx.shared.read_or_recover();
                (
                    app.settings.theme,
                    app.settings.custom_theme.clone(),
                    app.settings.accent.clone(),
                )
            };
            view_model::apply_theme(&ui, preset, &custom, &accent);
        }
    });

    ui.global::<SettingsState>().on_picker_apply({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let ss = ui.global::<SettingsState>();
            let slot = ss.get_color_picker_slot().to_string();
            let hex = ss.get_color_picker_hex().to_string();
            let result = if slot == "accent" {
                let res = ctx.shared.write_or_recover().set_accent(&hex);
                if res.is_ok() {
                    let accent = ctx.shared.read_or_recover().settings.accent.clone();
                    ss.set_accent_text(accent.into());
                }
                res
            } else {
                let res = ctx.shared.write_or_recover().set_custom_theme_color(&slot, &hex);
                if res.is_ok() {
                    let (preset, custom) = {
                        let app = ctx.shared.read_or_recover();
                        (app.settings.theme, app.settings.custom_theme.clone())
                    };
                    view_model::sync_custom_theme_input_slot(&ui, preset, &custom, &slot);
                }
                res
            };
            match result {
                Ok(msg) => {
                    ss.set_color_picker_error("".into());
                    ss.set_color_picker_open(false);
                    ss.set_color_picker_wheel(slint::Image::default());
                    view_model::clear_color_wheel_cache();
                    refresh_view(&ctx);
                    show_result(&ctx, Ok(msg));
                }
                Err(e) => {
                    ss.set_color_picker_error(format!("{e:#}").into());
                }
            }
        }
    });

    ui.global::<SettingsState>().on_set_renderer({
        let ctx = ctx.clone();
        move |gpu| {
            let renderer = if gpu {
                settings::Renderer::OpenGl
            } else {
                settings::Renderer::Software
            };
            let result = ctx.shared.write_or_recover().set_renderer(renderer);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.global::<SettingsState>().on_set_development({
        let ctx = ctx.clone();
        move |allow_http, allow_unsigned| {
            let result = ctx
                .shared
                .write_or_recover()
                .set_development(allow_http, allow_unsigned);
            refresh_view(&ctx);
            show_result(&ctx, result);
        }
    });

    ui.on_set_sort({
        let ctx = ctx.clone();
        move |index, descending| {
            let sort = settings::SortBy::ALL[(index.max(0) as usize).min(settings::SortBy::ALL.len() - 1)];
            let result = {
                let mut app = ctx.shared.write_or_recover();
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
                let mut app = ctx.shared.write_or_recover();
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

    ui.global::<SettingsState>().on_set_installed_first({
        let ctx = ctx.clone();
        move |installed_first| {
            let result = {
                let mut app = ctx.shared.write_or_recover();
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
            let mode = if grid {
                settings::ViewMode::Grid
            } else {
                settings::ViewMode::List
            };
            let result = {
                let mut app = ctx.shared.write_or_recover();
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
            ctx.shared.write_or_recover().filter = app::FilterBy::from_index(idx);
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
                ctx.shared.write_or_recover().query.clear();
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
                    ctx.shared.write_or_recover().query = pending_query.borrow().clone();
                    ctx.with_ui(|ui| ui.invoke_reset_list_scroll());
                    refresh_view_and_icons(&ctx);
                },
            );
        }
    });

    ui.on_toggle_search_tag({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let search_timer = search_timer.clone();
        let pending_query = pending_query.clone();
        move |tag| {
            let Some(ui) = weak.upgrade() else { return };
            search_timer.stop();
            let current = ui.get_search().to_string();
            let next = toggle_search_tag_query(&current, &tag);
            *pending_query.borrow_mut() = next.clone();
            ui.set_search(next.clone().into());
            ctx.shared.write_or_recover().query = next;
            ui.invoke_reset_list_scroll();
            refresh_view_and_icons(&ctx);
        }
    });

    ui.on_expanded_changed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |key| {
            ctx.shared.write_or_recover().set_expanded_key(key.to_string());
            if let Some(ui) = weak.upgrade() {
                crate::refresh_view_sync(&ctx, &ui);
            } else {
                refresh_view(&ctx);
            }
        }
    });

    let copied_timer = Rc::new(slint::Timer::default());
    ui.on_copied_to_clipboard({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let copied_timer = copied_timer.clone();
        move |tag| {
            let gen = COPIED_TAG_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(ui) = weak.upgrade() {
                ui.global::<SettingsState>().set_copied_tag(tag);
            }
            let weak_clear = weak.clone();
            copied_timer.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(1500),
                move || {
                    if COPIED_TAG_GEN.load(Ordering::SeqCst) == gen {
                        if let Some(ui) = weak_clear.upgrade() {
                            ui.global::<SettingsState>().set_copied_tag("".into());
                        }
                    }
                },
            );
            show_result(&ctx, Ok("Copied to clipboard.".into()));
        }
    });

    ui.on_dismiss_status({
        let ctx = ctx.clone();
        move || ctx.with_ui(|ui| set_status(&ui, "", false))
    });

    ui.global::<SettingsState>().on_load_changelog({
        let ctx = ctx.clone();
        move |force| {
            let repo = {
                let app = ctx.shared.read_or_recover();
                app.settings
                    .self_update
                    .url
                    .as_deref()
                    .and_then(api::parse_github_release_repo)
                    .unwrap_or_else(|| api::DEFAULT_CHANGELOG_REPO.to_string())
            };
            let repo_url = format!("{}/{repo}", api::GITHUB_WEB_URL);
            if !force {
                if let Some((cached_repo, cached_releases)) = ctx.changelog_cache.lock_or_recover().clone() {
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
                ui.global::<SettingsState>().set_changelog_repo_url(repo_url_ui.into());
                ui.global::<SettingsState>().set_changelog_loading(true);
                ui.global::<SettingsState>().set_changelog_error("".into());
            });
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let res = ctx.api.github_releases(api::GITHUB_API_URL, &repo).await;
                ctx.loading_changelog.store(false, Ordering::SeqCst);
                match res {
                    Ok(releases) => {
                        *ctx.changelog_cache.lock_or_recover() = Some((repo, releases.clone()));
                        ctx.with_ui(move |ui| {
                            apply_changelog(&ui, &repo_url, &releases, self_update::CURRENT_VERSION);
                        });
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        ctx.with_ui(move |ui| {
                            ui.global::<SettingsState>().set_changelog_loading(false);
                            ui.global::<SettingsState>().set_changelog_error(msg.into());
                        });
                    }
                }
            });
        }
    });

    ui.on_open_details({
        let ctx = ctx.clone();
        move |source_url, id| {
            let (source_url, id) = (source_url.to_string(), id.to_string());
            let (repo, branch, initial_icon, initial_images) = app::readme_targets_for(&ctx.shared, &source_url, &id);
            let readme_job = (!repo.is_empty())
                .then(|| app::begin_readme_fetch(&ctx.shared, &repo, &branch))
                .flatten();
            let icon_job =
                initial_icon.and_then(|ic| app::begin_image_fetches(&ctx.shared, vec![ic]).into_iter().next());
            let initial_image_jobs = if readme_job.is_none() {
                app::begin_image_fetches(&ctx.shared, initial_images)
            } else {
                Vec::new()
            };
            if readme_job.is_none() && icon_job.is_none() && initial_image_jobs.is_empty() {
                return;
            }
            refresh_view(&ctx);
            let mut gen_rx = ctx.window_gen.subscribe();
            let my_gen = *gen_rx.borrow();
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let image_jobs = if let Some((raw_base, r, b)) = readme_job {
                    let done = tokio::select! {
                        _ = gen_rx.changed() => false,
                        _ = app::finish_readme_fetch(&ctx.shared, &ctx.api, &raw_base, &r, &b) => true,
                    };
                    if !done || *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
                        if let Some(ic) = icon_job {
                            app::cancel_image_fetches(&ctx.shared, &[ic]);
                        }
                        return;
                    }
                    let (_, _, _, images) = app::readme_targets_for(&ctx.shared, &source_url, &id);
                    let jobs = app::begin_image_fetches(&ctx.shared, images);
                    refresh_view_coalesced(&ctx);
                    jobs
                } else {
                    initial_image_jobs
                };
                if icon_job.is_none() && image_jobs.is_empty() {
                    return;
                }
                const MAX_CONCURRENT_MEDIA: usize = 4;
                let mut tasks = tokio::task::JoinSet::new();
                let mut in_flight: std::collections::HashSet<markdown::ImageSource> = std::collections::HashSet::new();
                if let Some(icon_src) = icon_job {
                    in_flight.insert(icon_src.clone());
                    let shared = ctx.shared.clone();
                    let api = ctx.api.clone();
                    tasks.spawn(async move {
                        app::finish_icon_fetch(&shared, &api, icon_src.clone()).await;
                        icon_src
                    });
                }
                let mut pending = image_jobs.into_iter();
                loop {
                    if *gen_rx.borrow() != my_gen || ctx.ui.lock_or_recover().is_none() {
                        tasks.abort_all();
                        let mut cancelled: Vec<markdown::ImageSource> = in_flight.drain().collect();
                        cancelled.extend(pending);
                        app::cancel_image_fetches(&ctx.shared, &cancelled);
                        return;
                    }
                    while tasks.len() < MAX_CONCURRENT_MEDIA {
                        let Some(src) = pending.next() else {
                            break;
                        };
                        in_flight.insert(src.clone());
                        let shared = ctx.shared.clone();
                        let api = ctx.api.clone();
                        tasks.spawn(async move {
                            app::finish_image_fetch(&shared, &api, src.clone()).await;
                            src
                        });
                    }
                    if tasks.is_empty() {
                        break;
                    }
                    let next_res = tokio::select! {
                        _ = gen_rx.changed() => {
                            tasks.abort_all();
                            let mut cancelled: Vec<markdown::ImageSource> = in_flight.drain().collect();
                            cancelled.extend(pending);
                            app::cancel_image_fetches(&ctx.shared, &cancelled);
                            return;
                        }
                        res = tasks.join_next() => res,
                    };
                    let Some(res) = next_res else {
                        break;
                    };
                    if let Ok(done_src) = res {
                        in_flight.remove(&done_src);
                    }
                    refresh_view_coalesced(&ctx);
                }
            });
        }
    });

    ui.on_open_readme_dialog({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |source_url, id| {
            let Some(ui) = weak.upgrade() else { return };
            let target_key = format!("{source_url}|{id}");
            let found = {
                let app = ctx.shared.read_or_recover();
                app.snapshot().items.into_iter().find_map(|it| match it {
                    app::Item::Addon(r) if r.source_url == source_url.as_str() && r.id == id.as_str() => {
                        Some((r.name, r.details.readme_source, r.details.readme_blocks))
                    }
                    _ => None,
                })
            };
            if let Some((name, readme_source, blocks)) = found {
                let subtitle = if readme_source.is_empty() {
                    "README.md".to_string()
                } else {
                    readme_source
                };
                ui.set_readme_dialog_key(target_key.into());
                ui.set_readme_dialog_title(name.into());
                ui.set_readme_dialog_subtitle(subtitle.into());
                ui.set_readme_dialog_blocks(view_model::readme_blocks_model(&blocks, usize::MAX));
                ui.set_show_readme(true);
            }
        }
    });

    ui.on_update_preview_closed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let mut pending = ctx.pending_updates.lock_or_recover();
            pending.clear();
            pending.shrink_to_fit();
            if let Some(ui) = weak.upgrade() {
                ui.set_update_preview_items(ModelRc::default());
            }
        }
    });

    ui.on_settings_closed({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                ui.global::<SettingsState>().set_changelog_items(ModelRc::default());
            }
        }
    });
}
