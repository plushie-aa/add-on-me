//! Publish Studio & Moderator Review Queue Slint callbacks and form helpers.

mod draft;
mod manage;
mod review;

pub(crate) use draft::inspect_publish_source_async;
#[cfg(test)]
pub(crate) use review::apply_submission_files_to_ui;

use draft::{clear_publish_draft, PUBLISH_ICON_GEN};
use manage::{PUBLISH_HISTORY_GEN, PUBLISH_SYNC_PICK_GEN};
use review::{clear_inspect_state, PUBLISH_INSPECT_SUB_GEN};

use std::future::Future;

use crate::*;

pub(crate) fn wire_publish_callbacks(ui: &AppWindow, ctx: &Ctx) {
    // ---- Per-server Addon Publishing Studio & Moderator Review Queue
    ui.on_open_publish({
        let ctx = ctx.clone();
        move || {
            let url = resolve_publish_server(&ctx);
            let has_pending = {
                let app = ctx.shared.read_or_recover();
                app.source_auth
                    .get(&url)
                    .is_some_and(|a| a.is_reviewer && a.pending_reviews > 0)
                    || app.publish_status.get(&url).is_some_and(|s| {
                        s.is_reviewer && (!s.pending_reviews.is_empty() || !s.pending_collaborator_reviews.is_empty())
                    })
            };
            if has_pending {
                ctx.with_ui(|ui| {
                    let ps = ui.global::<PublishState>();
                    if ps.get_draft_zip().is_empty() && ps.get_draft_id().is_empty() {
                        ps.set_publish_tab(3);
                    }
                });
            }
            sync_publish_view(&ctx);
            if !url.is_empty() {
                spawn_publish_status_refresh(&ctx, url);
            }
        }
    });

    ui.global::<PublishState>().on_select_server({
        let ctx = ctx.clone();
        move |url| {
            let url = url.to_string();
            *ctx.publish_server.lock_or_recover() = url.clone();
            ctx.publish_inspect_seq.fetch_add(1, Ordering::SeqCst);
            PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst);
            PUBLISH_SYNC_PICK_GEN.fetch_add(1, Ordering::SeqCst);
            PUBLISH_INSPECT_SUB_GEN.fetch_add(1, Ordering::SeqCst);
            PUBLISH_HISTORY_GEN.fetch_add(1, Ordering::SeqCst);
            ctx.with_ui(|ui| {
                ui.global::<PublishState>().set_collab_addon_id("".into());
                ui.global::<PublishState>().set_collab_discord_id("".into());
                ui.global::<PublishState>().set_collab_name("".into());
                ui.global::<PublishState>().set_sync_addon_id("".into());
                ui.global::<PublishState>().set_sync_file_path("".into());
                ui.global::<PublishState>().set_sync_target_path("".into());
                ui.global::<PublishState>().set_sync_live(false);
                ui.global::<PublishState>().set_review_note("".into());
                ui.global::<PublishState>().set_reject_confirm_id("".into());
                clear_inspect_state(&ui);
                ui.global::<PublishState>().set_history_addon_id("".into());
                ui.global::<PublishState>()
                    .set_history_entries(ModelRc::new(VecModel::<PublishHistoryItem>::default()));
                ui.global::<PublishState>().set_history_loading(false);
                ui.global::<PublishState>().set_manage_addon_id("".into());
                ui.global::<PublishState>().set_transfer_user_id("".into());
                ui.global::<PublishState>().set_manage_reason("".into());
                ui.global::<PublishState>().set_unpublish_confirm_id("".into());
                ui.global::<PublishState>().set_policy_addon_id("".into());
                ui.global::<PublishState>().set_policy_require_auth(false);
                ui.global::<PublishState>().set_policy_roles_csv("".into());
                ui.global::<PublishState>().set_policy_warning("".into());
                if ui.global::<PublishState>().get_draft_is_update() {
                    ui.global::<PublishState>().set_draft_is_update(false);
                    clear_publish_draft(&ui);
                }
            });
            sync_publish_view(&ctx);
            if !url.is_empty() {
                spawn_publish_status_refresh(&ctx, url);
            }
        }
    });

    ui.global::<PublishState>().on_refresh_publish({
        let ctx = ctx.clone();
        move || {
            let url = resolve_publish_server(&ctx);
            if !url.is_empty() {
                spawn_publish_status_refresh(&ctx, url);
            }
        }
    });

    ui.global::<PublishState>().on_link_author_key({
        let ctx = ctx.clone();
        move |replace| {
            let label = if replace {
                "Rotating and linking author signing key…"
            } else {
                "Generating and linking author signing key…"
            };
            run_publish_action(&ctx, label, move |c, url| async move {
                app::publish::link_author_key(&c.shared, &c.api, &url, replace).await
            });
        }
    });

    draft::wire(ui, ctx);
    manage::wire(ui, ctx);
    review::wire(ui, ctx);
}

pub(super) fn run_publish_action<F, Fut>(ctx: &Ctx, label: impl Into<String>, f: F)
where
    F: FnOnce(Ctx, String) -> Fut + Send + 'static,
    Fut: Future<Output = Result<String>> + Send + 'static,
{
    let url = resolve_publish_server(ctx);
    if url.is_empty() {
        return;
    }
    run(ctx, label.into(), move |c| async move {
        let msg = f(c.clone(), url).await?;
        sync_publish_view(&c);
        Ok(msg)
    });
}

pub(super) fn resolve_publish_server(ctx: &Ctx) -> String {
    let current = ctx.publish_server.lock_or_recover().clone();
    let app = ctx.shared.read_or_recover();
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
                && app
                    .source_auth
                    .get(&s.url)
                    .is_some_and(|a| a.is_reviewer && a.pending_reviews > 0)
        })
        .or_else(|| {
            app.settings.sources.iter().find(|s| {
                s.kind == settings::SourceKind::Signed && app.source_auth.get(&s.url).is_some_and(|a| a.is_reviewer)
            })
        })
        .or_else(|| {
            app.settings.sources.iter().find(|s| {
                s.kind == settings::SourceKind::Signed && app.source_auth.get(&s.url).is_some_and(|a| a.publish_enabled)
            })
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
    *ctx.publish_server.lock_or_recover() = chosen.clone();
    chosen
}

pub(crate) fn sync_publish_view(ctx: &Ctx) {
    if ctx.ui.lock_or_recover().is_none() {
        return;
    }
    let url = resolve_publish_server(ctx);
    let data = {
        let app = ctx.shared.read_or_recover();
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
        let is_reviewer = status
            .as_ref()
            .map_or_else(|| auth.is_some_and(|a| a.is_reviewer), |s| s.is_reviewer);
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
        let (source_opt, url_allowed, token, allow_http) = {
            let app = ctx.shared.read_or_recover();
            (
                app.source_by_url(&url).cloned(),
                app.check_url_allowed(&url).is_ok(),
                app.credentials.get(&url),
                app.settings.allow_http,
            )
        };
        if url_allowed {
            if let Some(src) = source_opt {
                if let Ok(info) = ctx.api.auth_info(&url, token.as_deref(), allow_http).await {
                    let applied = {
                        let mut app = ctx.shared.write_or_recover();
                        // Guard against signing out or removing the source while auth_info was in flight.
                        let still_valid = app.source_by_url(&url).is_some()
                            && (token.is_none() || app.credentials.get(&url).as_deref() == token.as_deref());
                        if still_valid {
                            app.apply_auth_info(&src, Some(info));
                        }
                        still_valid
                    };
                    if applied {
                        refresh_view(&ctx);
                    } else {
                        sync_publish_view(&ctx);
                        return;
                    }
                }
            }
        }
        let signed_in = {
            let app = ctx.shared.read_or_recover();
            app.source_by_url(&url).is_some()
                && (app.credentials.get(&url).is_some() || app::publish::is_dev_auth_session(&app, &url))
        };
        if !signed_in {
            sync_publish_view(&ctx);
            return;
        }
        let res = app::publish::fetch_publish_status(&ctx.shared, &ctx.api, &url).await;
        refresh_view(&ctx);
        sync_publish_view(&ctx);
        if let Err(e) = res {
            if resolve_publish_server(&ctx) == url {
                show_result(&ctx, Err(e));
            }
        }
    });
}
