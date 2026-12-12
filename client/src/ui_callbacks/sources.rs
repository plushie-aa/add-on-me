//! Source management and Discord OAuth sign-in/out callbacks.

use crate::*;

static PROBE_SOURCE_GEN: AtomicU64 = AtomicU64::new(0);

fn set_bundled_discord_error_if_active(ctx: &Ctx, url: &str, msg: String) {
    let url = url.to_string();
    ctx.with_ui(move |ui| {
        if ui.get_show_bundled_discord_prompt() && ui.get_bundled_discord_source_url().as_str() == url {
            ui.set_bundled_discord_error(msg.into());
        }
    });
}

fn cancel_discord_login(ctx: &Ctx, url: &str) {
    {
        let mut map = ctx.discord_logins.lock_or_recover();
        let next = map.get(url).copied().unwrap_or(0).wrapping_add(1);
        map.insert(url.to_string(), next);
    }
    ctx.signing_in.lock_or_recover().remove(url);
}

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    let ss = ui.global::<SettingsState>();
    ss.on_add_source({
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

    ss.on_test_new_source({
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

    ss.on_probe_existing_source_key({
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

    ss.on_update_source_key({
        let ctx = ctx.clone();
        move |url, new_key| {
            let url_str = url.to_string();
            if ctx.apply_and_refresh(|app| app.update_source_key(&url_str, &new_key)) {
                ctx.with_ui(|ui| {
                    let ss = ui.global::<SettingsState>();
                    ss.set_key_update_url("".into());
                    ss.set_key_update_draft("".into());
                    ss.set_highlighted_source_url("".into());
                });
                let key = url_str;
                run(
                    &ctx,
                    "Re-verifying source with updated key…".into(),
                    move |c| async move { app::refresh_source(&c.shared, &c.api, &key).await },
                );
            }
        }
    });

    ss.on_add_classic_catalog({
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

    ss.on_remove_source({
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
                cancel_discord_login(&ctx, &url);
            }
            ctx.apply_and_refresh(|app| app.remove_source(idx));
            sync_publish_view(&ctx);
        }
    });

    ss.on_move_source({
        let ctx = ctx.clone();
        move |index, delta| {
            let result = ctx
                .shared
                .write_or_recover()
                .move_source(index.max(0) as usize, delta as isize);
            refresh_view(&ctx);
            if !result.as_ref().is_ok_and(|msg| msg.is_empty()) {
                show_result(&ctx, result);
            }
        }
    });

    ss.on_rename_source({
        let ctx = ctx.clone();
        move |index, name| {
            ctx.apply_and_refresh(|app| app.rename_source(index.max(0) as usize, &name));
        }
    });

    ss.on_set_source_auto_update({
        let ctx = ctx.clone();
        move |index, enabled| {
            ctx.apply_and_refresh(|app| app.set_source_auto_update(index.max(0) as usize, enabled));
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
            set_bundled_discord_error_if_active(&ctx, &source_url, String::new());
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
                                set_bundled_discord_error_if_active(&c, &source_url, format!("{e:#}"));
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
                        set_bundled_discord_error_if_active(&c, &source_url, format!("{e:#}"));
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
                                    set_bundled_discord_error_if_active(&c, &source_url, format!("{e:#}"));
                                    show_result(&c, Err(e));
                                    return;
                                }
                                Ok(true) => {}
                            }
                            c.signing_in.lock_or_recover().remove(&source_url);
                            let (is_busy, onboarding) = {
                                let app = c.shared.read_or_recover();
                                (app.busy, app.is_bundled_discord_onboarding(&source_url))
                            };
                            let listed = if !is_busy {
                                app::refresh(&c.shared, &c.api)
                                    .await
                                    .unwrap_or_else(|e| format!("{e:#}"))
                            } else if onboarding {
                                app::refresh_source(&c.shared, &c.api, &source_url)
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
                                set_bundled_discord_error_if_active(&c, &source_url, format!("{e:#}"));
                                show_result(&c, Err(e));
                            }
                            return;
                        }
                    }
                }
                clear_signing_in(&c, &source_url, attempt);
                if is_current(&c, &source_url, attempt) {
                    let msg = "Discord sign-in timed out after 5 minutes. Try again.";
                    set_bundled_discord_error_if_active(&c, &source_url, msg.into());
                    show_result(&c, Err(anyhow::anyhow!("{msg}")));
                }
            });
        }
    });

    ui.on_skip_bundled_discord({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let url = weak
                .upgrade()
                .map(|ui| ui.get_bundled_discord_source_url().to_string())
                .unwrap_or_default();
            if !url.is_empty() {
                cancel_discord_login(&ctx, &url);
            }
            ctx.shared.write_or_recover().skip_bundled_discord_prompt();
            refresh_view(&ctx);
        }
    });

    ui.on_cancel_discord_sign_in({
        let ctx = ctx.clone();
        move |source_url| {
            cancel_discord_login(&ctx, &source_url);
            refresh_view(&ctx);
            show_result(&ctx, Ok("Discord sign-in cancelled.".into()));
        }
    });

    ui.on_discord_sign_out({
        let ctx = ctx.clone();
        move |source_url| {
            let source_url = source_url.to_string();
            // Cancel any in-flight sign-in poll for this source.
            cancel_discord_login(&ctx, &source_url);
            let ok = ctx.apply_and_refresh(|app| app.sign_out_source(&source_url));
            sync_publish_view(&ctx);
            if ok {
                run(&ctx, "Refreshing after sign-out…".into(), move |c| async move {
                    app::refresh(&c.shared, &c.api).await
                });
            }
        }
    });
}
