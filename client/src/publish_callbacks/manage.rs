//! My Addons management callbacks: collaborators, live sync files, history/rollback, transfer, unpublish, policy.

use std::sync::atomic::AtomicU64;

use slint::Model;

use super::{resolve_publish_server, run_publish_action};
use crate::*;

pub(super) static PUBLISH_SYNC_PICK_GEN: AtomicU64 = AtomicU64::new(0);
pub(super) static PUBLISH_HISTORY_GEN: AtomicU64 = AtomicU64::new(0);

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    let ps = ui.global::<PublishState>();
    let weak = ui.as_weak();

    ps.on_request_collaborator({
        let c = ctx.clone();
        move |a, cid, n| on_request_collaborator(&c, &a, &cid, &n)
    });
    ps.on_remove_collaborator({
        let c = ctx.clone();
        move |a, cid| on_remove_collaborator(&c, &a, &cid)
    });
    ps.on_browse_sync_file({
        let (c, w) = (ctx.clone(), weak.clone());
        move |f| on_browse_sync_file(&c, &w, &f)
    });
    ps.on_upsert_sync_file({
        let c = ctx.clone();
        move |a, f, l, t, live| on_upsert_sync_file(&c, &a, &f, &l, &t, live)
    });
    ps.on_remove_sync_file({
        let c = ctx.clone();
        move |a, t| on_remove_sync_file(&c, &a, &t)
    });
    ps.on_load_addon_history({
        let c = ctx.clone();
        move |a| on_load_addon_history(&c, &a)
    });
    ps.on_rollback_addon({
        let c = ctx.clone();
        move |a, rel, r| on_rollback_addon(&c, &a, rel, &r)
    });
    ps.on_transfer_addon_owner({
        let c = ctx.clone();
        move |a, u| on_transfer_addon_owner(&c, &a, &u)
    });
    ps.on_unpublish_addon({
        let c = ctx.clone();
        move |a, r| on_unpublish_addon(&c, &a, &r)
    });
    ps.on_toggle_policy_role({
        let w = weak.clone();
        move |r| on_toggle_policy_role(&w, &r)
    });
    ps.on_policy_roles_text_changed({
        let w = weak;
        move |csv| on_policy_roles_text_changed(&w, &csv)
    });
    ps.on_save_addon_policy({
        let c = ctx.clone();
        move |a, req, csv, w| on_save_addon_policy(&c, &a, req, &csv, &w)
    });
}

fn on_request_collaborator(ctx: &Ctx, addon_id: &str, collab_id: &str, collab_name: &str) {
    let (addon_id, collab_id, collab_name) = (addon_id.to_string(), collab_id.to_string(), collab_name.to_string());
    run_publish_action(ctx, "Requesting collaborator…", move |c, url| async move {
        let msg =
            app::publish::request_collaborator(&c.shared, &c.api, &url, &addon_id, &collab_id, &collab_name).await?;
        c.with_ui(|ui| {
            let ps = ui.global::<PublishState>();
            ps.set_collab_discord_id("".into());
            ps.set_collab_name("".into());
            ps.set_collab_addon_id("".into());
        });
        Ok(msg)
    });
}

fn on_remove_collaborator(ctx: &Ctx, addon_id: &str, collab_id: &str) {
    let (addon_id, collab_id) = (addon_id.to_string(), collab_id.to_string());
    run_publish_action(ctx, "Removing collaborator…", move |c, url| async move {
        app::publish::remove_collaborator(&c.shared, &c.api, &url, &addon_id, &collab_id).await
    });
}

fn on_browse_sync_file(ctx: &Ctx, weak: &slint::Weak<AppWindow>, addon_folder: &str) {
    let folder = addon_folder.to_string();
    let gen = PUBLISH_SYNC_PICK_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let expected_server = resolve_publish_server(ctx);
    let expected_addon_id = weak
        .upgrade()
        .map(|ui| ui.global::<PublishState>().get_sync_addon_id().to_string())
        .unwrap_or_default();
    spawn_file_dialog(ctx, SYNC_FILE_DIALOG, move |ctx, picked| {
        let suggested = Path::new(&picked)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|fname| format!("{folder}/{fname}"))
            .unwrap_or_default();
        ctx.with_ui(move |ui| {
            let ps = ui.global::<PublishState>();
            if PUBLISH_SYNC_PICK_GEN.load(Ordering::SeqCst) != gen
                || ps.get_selected_server_url() != expected_server.as_str()
                || ps.get_sync_addon_id() != expected_addon_id.as_str()
            {
                return;
            }
            ps.set_sync_file_path(picked.into());
            if ps.get_sync_target_path().trim().is_empty() && !suggested.is_empty() {
                ps.set_sync_target_path(suggested.into());
            }
        });
    });
}

fn on_upsert_sync_file(ctx: &Ctx, addon_id: &str, addon_folder: &str, local_file: &str, target: &str, live: bool) {
    let (addon_id, addon_folder, local_file, target) = (
        addon_id.to_string(),
        addon_folder.to_string(),
        local_file.to_string(),
        target.to_string(),
    );
    run_publish_action(ctx, "Uploading server-synced file…", move |c, url| async move {
        let msg = app::publish::upsert_sync_file(
            &c.shared,
            &c.api,
            &app::publish::SyncFileUpsertInput {
                source_url: &url,
                addon_id: &addon_id,
                addon_folder: &addon_folder,
                local_file_path: &local_file,
                target_input: &target,
                live,
            },
        )
        .await?;
        c.with_ui(|ui| {
            let ps = ui.global::<PublishState>();
            ps.set_sync_file_path("".into());
            ps.set_sync_target_path("".into());
            ps.set_sync_live(false);
            ps.set_sync_addon_id("".into());
        });
        Ok(msg)
    });
}

fn on_remove_sync_file(ctx: &Ctx, addon_id: &str, target: &str) {
    let (addon_id, target) = (addon_id.to_string(), target.to_string());
    run_publish_action(
        ctx,
        format!("Removing synced file {target}…"),
        move |c, url| async move { app::publish::remove_sync_file(&c.shared, &c.api, &url, &addon_id, &target).await },
    );
}

fn on_load_addon_history(ctx: &Ctx, addon_id: &str) {
    let url = resolve_publish_server(ctx);
    let addon_id = addon_id.to_string();
    if url.is_empty() || addon_id.is_empty() {
        return;
    }
    let gen = PUBLISH_HISTORY_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    ctx.with_ui(|ui| {
        let ps = ui.global::<PublishState>();
        ps.set_history_loading(true);
        ps.set_history_entries(ModelRc::new(VecModel::<PublishHistoryItem>::default()));
    });
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn(async move {
        let res = app::publish::fetch_addon_history(&ctx.shared, &ctx.api, &url, &addon_id).await;
        let addon_id_check = addon_id.clone();
        let url_check = url.clone();
        match res {
            Ok(resp) => {
                let items: Vec<PublishHistoryItem> = resp
                    .history
                    .into_iter()
                    .map(|h| PublishHistoryItem {
                        release: h.release.min(i32::MAX as u64) as i32,
                        version: h.version.into(),
                        size: app::human_size(h.zip_size).into(),
                        sha256: h.zip_sha256.into(),
                        archived_at: h.archived_at.into(),
                    })
                    .collect();
                ctx.with_ui(move |ui| {
                    let ps = ui.global::<PublishState>();
                    if PUBLISH_HISTORY_GEN.load(Ordering::SeqCst) == gen
                        && ps.get_selected_server_url() == url_check.as_str()
                        && ps.get_history_addon_id() == addon_id_check.as_str()
                    {
                        ps.set_history_entries(ModelRc::new(VecModel::from(items)));
                        ps.set_history_loading(false);
                    }
                });
            }
            Err(e) => {
                let msg = format!("{e:#}");
                ctx.with_ui(move |ui| {
                    let ps = ui.global::<PublishState>();
                    if PUBLISH_HISTORY_GEN.load(Ordering::SeqCst) == gen
                        && ps.get_selected_server_url() == url_check.as_str()
                        && ps.get_history_addon_id() == addon_id_check.as_str()
                    {
                        ps.set_history_loading(false);
                        set_status(&ui, &msg, true);
                    }
                });
            }
        }
    });
}

fn on_rollback_addon(ctx: &Ctx, addon_id: &str, target_release: i32, reason: &str) {
    let (addon_id, reason) = (addon_id.to_string(), reason.to_string());
    let target = target_release.max(0) as u64;
    run_publish_action(
        ctx,
        format!("Rolling back {addon_id} to r{target}…"),
        move |c, url| async move {
            let msg = app::publish::rollback_addon(&c.shared, &c.api, &url, &addon_id, target, &reason).await?;
            c.with_ui(|ui| {
                let ps = ui.global::<PublishState>();
                ps.set_history_addon_id("".into());
                ps.set_manage_reason("".into());
            });
            Ok(msg)
        },
    );
}

fn on_transfer_addon_owner(ctx: &Ctx, addon_id: &str, new_owner_id: &str) {
    let (addon_id, new_owner_id) = (addon_id.to_string(), new_owner_id.to_string());
    run_publish_action(
        ctx,
        format!("Transferring ownership of {addon_id}…"),
        move |c, url| async move {
            let msg = app::publish::transfer_addon_owner(&c.shared, &c.api, &url, &addon_id, &new_owner_id).await?;
            c.with_ui(|ui| {
                let ps = ui.global::<PublishState>();
                ps.set_manage_addon_id("".into());
                ps.set_transfer_user_id("".into());
            });
            Ok(msg)
        },
    );
}

fn on_unpublish_addon(ctx: &Ctx, addon_id: &str, reason: &str) {
    let (addon_id, reason) = (addon_id.to_string(), reason.to_string());
    run_publish_action(ctx, format!("Unpublishing {addon_id}…"), move |c, url| async move {
        let msg = app::publish::unpublish_addon(&c.shared, &c.api, &url, &addon_id, &reason).await?;
        c.with_ui(|ui| {
            let ps = ui.global::<PublishState>();
            ps.set_manage_addon_id("".into());
            ps.set_manage_reason("".into());
            ps.set_unpublish_confirm_id("".into());
        });
        Ok(msg)
    });
}

fn on_toggle_policy_role(weak: &slint::Weak<AppWindow>, role_id: &str) {
    if let Some(ui) = weak.upgrade() {
        toggle_policy_role(&ui, role_id);
    }
}

fn on_policy_roles_text_changed(weak: &slint::Weak<AppWindow>, csv: &str) {
    if let Some(ui) = weak.upgrade() {
        sync_policy_role_flags(&ui, csv);
    }
}

fn on_save_addon_policy(ctx: &Ctx, addon_id: &str, require_auth: bool, roles_csv: &str, warning: &str) {
    let (addon_id, roles_csv, warning) = (addon_id.to_string(), roles_csv.to_string(), warning.to_string());
    run_publish_action(
        ctx,
        format!("Saving access & policy for {addon_id}…"),
        move |c, url| async move {
            let msg = app::publish::update_addon_policy(
                &c.shared,
                &c.api,
                &url,
                &addon_id,
                require_auth,
                &roles_csv,
                &warning,
            )
            .await?;
            c.with_ui(|ui| {
                ui.global::<PublishState>().set_policy_addon_id("".into());
            });
            Ok(msg)
        },
    );
}

fn sync_policy_role_flags(ui: &AppWindow, roles_csv: &str) {
    let active: HashSet<String> = addon_shared::parse_role_tokens(roles_csv).into_iter().collect();
    let ps = ui.global::<PublishState>();
    let existing = ps.get_guild_roles();
    let mut updated = Vec::with_capacity(existing.row_count());
    for i in 0..existing.row_count() {
        if let Some(mut item) = existing.row_data(i) {
            item.selected = active.contains(item.id.as_str());
            updated.push(item);
        }
    }
    ps.set_guild_roles(ModelRc::new(VecModel::from(updated)));
    if !active.is_empty() {
        ps.set_policy_require_auth(true);
    }
}

fn toggle_policy_role(ui: &AppWindow, role_id: &str) {
    let needle = role_id.trim();
    if needle.is_empty() {
        return;
    }
    let ps = ui.global::<PublishState>();
    let mut roles = addon_shared::parse_role_tokens(ps.get_policy_roles_csv().as_str());
    if roles.iter().any(|r| r == needle) {
        roles.retain(|r| r != needle);
    } else {
        roles.push(needle.to_string());
    }
    let joined = roles.join(", ");
    ps.set_policy_roles_csv(joined.clone().into());
    sync_policy_role_flags(ui, &joined);
}
