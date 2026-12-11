//! Publish Studio & Moderator Review Queue Slint callbacks and form helpers.

use std::sync::atomic::AtomicU64;

use slint::Model;

use crate::*;

static DRAFT_SYNC_GEN: AtomicU64 = AtomicU64::new(0);
static PUBLISH_ICON_GEN: AtomicU64 = AtomicU64::new(0);
static PUBLISH_SYNC_PICK_GEN: AtomicU64 = AtomicU64::new(0);
static PUBLISH_INSPECT_SUB_GEN: AtomicU64 = AtomicU64::new(0);
static PUBLISH_HISTORY_GEN: AtomicU64 = AtomicU64::new(0);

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

    ui.global::<PublishState>().on_browse_zip({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, ZIP_DIALOG, |ctx, picked| {
                inspect_publish_source_async(&ctx, picked, true, true);
            });
        }
    });

    ui.global::<PublishState>().on_browse_folder({
        let ctx = ctx.clone();
        move || {
            spawn_folder_dialog(&ctx, "Choose an addon folder", |ctx, picked| {
                inspect_publish_source_async(&ctx, picked, true, true);
            });
        }
    });

    let source_debounce = Rc::new(slint::Timer::default());
    ui.global::<PublishState>().on_source_path_changed({
        let ctx = ctx.clone();
        let source_debounce = source_debounce.clone();
        move |raw, explicit| {
            let raw_str = raw.to_string();
            if explicit || raw_str.trim().is_empty() {
                source_debounce.stop();
                inspect_publish_source_async(&ctx, raw_str, false, explicit);
            } else {
                let c = ctx.clone();
                source_debounce.start(
                    slint::TimerMode::SingleShot,
                    std::time::Duration::from_millis(250),
                    move || inspect_publish_source_async(&c, raw_str.clone(), false, false),
                );
            }
        }
    });

    ui.global::<PublishState>().on_browse_icon({
        let ctx = ctx.clone();
        move || {
            let gen = PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let expected_server = resolve_publish_server(&ctx);
            spawn_file_dialog(&ctx, ICON_DIALOG, move |ctx, picked| {
                let preview_bytes = app::publish::read_icon_preview_bytes(&picked, "");
                ctx.with_ui(move |ui| {
                    if PUBLISH_ICON_GEN.load(Ordering::SeqCst) != gen
                        || ui.global::<PublishState>().get_selected_server_url() != expected_server.as_str()
                    {
                        return;
                    }
                    ui.global::<PublishState>().set_draft_icon(picked.into());
                    set_publish_icon_preview(&ui, preview_bytes.as_deref());
                });
            });
        }
    });

    let icon_debounce = Rc::new(slint::Timer::default());
    ui.global::<PublishState>().on_icon_path_changed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let icon_debounce = icon_debounce.clone();
        move |raw| {
            let gen = PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let raw_str = raw.to_string();
            let cleaned = app::publish::clean_user_path(&raw_str);
            if cleaned.is_empty() {
                icon_debounce.stop();
                ctx.with_ui(|ui| set_publish_icon_preview(&ui, None));
                return;
            }
            let zip_path = weak
                .upgrade()
                .map(|ui| ui.global::<PublishState>().get_draft_zip().to_string())
                .unwrap_or_default();
            let ctx = ctx.clone();
            icon_debounce.start(
                slint::TimerMode::SingleShot,
                std::time::Duration::from_millis(250),
                move || {
                    let c = ctx.clone();
                    let rt = c.runtime.clone();
                    let cleaned = cleaned.clone();
                    let zip_path = zip_path.clone();
                    rt.spawn_blocking(move || {
                        let preview_bytes = app::publish::read_icon_preview_bytes(&cleaned, &zip_path);
                        c.with_ui(move |ui| {
                            if PUBLISH_ICON_GEN.load(Ordering::SeqCst) == gen
                                && app::publish::clean_user_path(ui.global::<PublishState>().get_draft_icon().as_str())
                                    == cleaned
                                && ui.global::<PublishState>().get_draft_zip().as_str() == zip_path
                            {
                                set_publish_icon_preview(&ui, preview_bytes.as_deref());
                            }
                        });
                    });
                },
            );
        }
    });

    ui.global::<PublishState>().on_toggle_tag({
        let weak = ui.as_weak();
        move |tag| {
            let Some(ui) = weak.upgrade() else { return };
            toggle_publish_tag(&ui, tag.as_str());
        }
    });

    ui.global::<PublishState>().on_tags_text_changed({
        let weak = ui.as_weak();
        move |csv| {
            let Some(ui) = weak.upgrade() else { return };
            sync_publish_tag_flags(&ui, csv.as_str());
        }
    });

    ui.global::<PublishState>().on_toggle_draft_sync_included({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            if idx < 0 {
                return;
            }
            let ps = ui.global::<PublishState>();
            let model = ps.get_draft_sync_files();
            let Some(cur) = model.row_data(idx as usize) else {
                return;
            };
            if !cur.included && cur.file_path.is_empty() {
                if ui.get_can_browse() {
                    ps.invoke_browse_draft_sync_file(idx);
                } else {
                    set_status(
                        &ui,
                        "Choose a local file for this synced entry before including it.",
                        true,
                    );
                }
                return;
            }
            update_draft_sync_item(&ui, idx, |item| {
                item.included = !item.included;
            });
        }
    });

    ui.global::<PublishState>().on_toggle_draft_sync_live({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            update_draft_sync_item(&ui, idx, |item| {
                item.live = !item.live;
            });
        }
    });

    ui.global::<PublishState>().on_browse_draft_sync_file({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            if idx < 0 {
                return;
            }
            let ps = ui.global::<PublishState>();
            let Some(cur) = ps.get_draft_sync_files().row_data(idx as usize) else {
                return;
            };
            let expected_target = cur.target.to_string();
            let gen = DRAFT_SYNC_GEN.load(Ordering::SeqCst);
            spawn_file_dialog(&ctx, SYNC_FILE_DIALOG, move |ctx, picked| {
                let size_str = std::fs::symlink_metadata(&picked)
                    .ok()
                    .filter(|m| m.is_file())
                    .map(|m| app::human_size(m.len()))
                    .unwrap_or_default();
                let label = Path::new(&picked)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| picked.clone());
                ctx.with_ui(move |ui| {
                    if DRAFT_SYNC_GEN.load(Ordering::SeqCst) != gen {
                        return;
                    }
                    let ps = ui.global::<PublishState>();
                    let model = ps.get_draft_sync_files();
                    let mut items: Vec<PublishDraftSyncItem> =
                        (0..model.row_count()).filter_map(|i| model.row_data(i)).collect();
                    if let Some(item) = items.iter_mut().find(|it| it.target.as_str() == expected_target) {
                        item.file_path = picked.clone().into();
                        item.file_label = label.clone().into();
                        item.size = size_str.clone().into();
                        item.included = true;
                        ps.set_draft_sync_files(ModelRc::new(VecModel::from(items)));
                    }
                });
            });
        }
    });

    ui.global::<PublishState>().on_remove_draft_sync_file({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let ps = ui.global::<PublishState>();
            let model = ps.get_draft_sync_files();
            let idx = idx as usize;
            if idx >= model.row_count() {
                return;
            }
            let mut items: Vec<PublishDraftSyncItem> = (0..model.row_count())
                .filter(|&i| i != idx)
                .filter_map(|i| model.row_data(i))
                .collect();
            items.shrink_to_fit();
            ps.set_draft_sync_files(ModelRc::new(VecModel::from(items)));
        }
    });

    ui.global::<PublishState>().on_add_draft_sync_file({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let ps = ui.global::<PublishState>();
            let normalized = ps.get_draft_sync_target_input().trim().replace('\\', "/");
            let trimmed = normalized.trim_start_matches('/');
            let Some(mut clean_target) = addon_shared::clean_rel_path(trimmed).filter(|p| !p.is_empty()) else {
                set_status(&ui, "Enter a valid relative target path for the synced file.", true);
                return;
            };
            let draft_root_raw = ps.get_draft_path().trim().replace('\\', "/");
            if let Some(draft_root) = addon_shared::clean_rel_path(draft_root_raw.trim_matches('/'))
                .filter(|p| !p.is_empty() && !p.contains('/'))
            {
                let prefix = format!("{draft_root}/");
                if clean_target.len() >= prefix.len()
                    && clean_target.is_char_boundary(prefix.len())
                    && clean_target[..prefix.len()].eq_ignore_ascii_case(&prefix)
                {
                    clean_target = format!("{draft_root}/{}", &clean_target[prefix.len()..]);
                } else {
                    clean_target = format!("{draft_root}/{clean_target}");
                }
            }
            if clean_target.split('/').any(|seg| {
                seg.eq_ignore_ascii_case(".git")
                    || seg.eq_ignore_ascii_case("__macosx")
                    || addon_shared::path_segment_problem(seg).is_some()
            }) {
                set_status(&ui, "Synced file path contains a reserved or disallowed segment.", true);
                return;
            }
            let live = ps.get_draft_sync_live_input();
            let model = ps.get_draft_sync_files();
            let mut items: Vec<PublishDraftSyncItem> =
                (0..model.row_count()).filter_map(|i| model.row_data(i)).collect();
            let new_low = clean_target.to_ascii_lowercase();
            let new_prefix = format!("{new_low}/");
            if items.iter().any(|x| {
                let xl = x.target.to_ascii_lowercase();
                xl == new_low || xl.starts_with(&new_prefix) || new_low.starts_with(&format!("{xl}/"))
            }) {
                set_status(
                    &ui,
                    &format!("Synced file {clean_target:?} duplicates or overlaps an existing entry."),
                    true,
                );
                return;
            }
            items.push(PublishDraftSyncItem {
                target: clean_target.into(),
                live,
                file_path: "".into(),
                file_label: "".into(),
                size: "".into(),
                included: false,
            });
            ps.set_draft_sync_files(ModelRc::new(VecModel::from(items)));
            ps.set_draft_sync_target_input("".into());
        }
    });

    ui.global::<PublishState>().on_reset_draft({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            ctx.publish_inspect_seq.fetch_add(1, Ordering::SeqCst);
            let Some(ui) = weak.upgrade() else { return };
            clear_publish_draft(&ui);
        }
    });

    ui.global::<PublishState>().on_draft_field_edited({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                update_publish_draft_validation(&ui);
            }
        }
    });

    ui.global::<PublishState>().on_pick_updatable_addon({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            if idx < 0 {
                return;
            }
            let ps = ui.global::<PublishState>();
            let model = ps.get_my_addons();
            let picked = (0..model.row_count())
                .filter_map(|i| model.row_data(i))
                .filter(|a| a.is_owner || a.is_collaborator)
                .nth(idx as usize);
            let Some(a) = picked else { return };
            ps.set_draft_selected_addon_index(idx);
            ps.set_draft_is_update(true);
            ps.set_draft_id(a.id);
            ps.set_draft_name(a.name);
            ps.set_draft_version(a.version);
            ps.set_draft_path(a.path);
            ps.set_draft_author(a.author);
            ps.set_draft_description(a.description);
            ps.set_draft_repo(a.repo);
            ps.set_draft_branch(a.branch);
            let tags_csv = a.tags_csv.to_string();
            ps.set_draft_tags(a.tags_csv);
            sync_publish_tag_flags(&ui, &tags_csv);
            ps.set_draft_keywords(a.keywords_csv);
            ps.set_draft_library(a.library);
            ps.set_draft_dependencies(a.dependencies_csv);
            ps.set_draft_kofi(a.kofi);
            update_publish_draft_validation(&ui);
        }
    });

    ui.global::<PublishState>().on_step_inspect_file({
        let weak = ui.as_weak();
        move |delta| {
            let Some(ui) = weak.upgrade() else { return };
            step_inspect_file(&ui, delta);
        }
    });

    ui.global::<PublishState>().on_submit_addon({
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
            let sync_model = ui.global::<PublishState>().get_draft_sync_files();
            let sync_files: Vec<app::publish::DraftSyncFile> = (0..sync_model.row_count())
                .filter_map(|i| sync_model.row_data(i))
                .map(|sf| app::publish::DraftSyncFile {
                    target: sf.target.to_string(),
                    live: sf.live,
                    file_path: sf.file_path.to_string(),
                    size: 0,
                    included: sf.included,
                })
                .collect();
            let draft = app::publish::PublishDraft {
                id: ui.global::<PublishState>().get_draft_id().to_string(),
                name: ui.global::<PublishState>().get_draft_name().to_string(),
                version: ui.global::<PublishState>().get_draft_version().to_string(),
                path: ui.global::<PublishState>().get_draft_path().to_string(),
                description: ui.global::<PublishState>().get_draft_description().to_string(),
                author: ui.global::<PublishState>().get_draft_author().to_string(),
                repo: ui.global::<PublishState>().get_draft_repo().to_string(),
                branch: ui.global::<PublishState>().get_draft_branch().to_string(),
                tags: split_csv(ui.global::<PublishState>().get_draft_tags()),
                keywords: split_csv(ui.global::<PublishState>().get_draft_keywords()),
                dependencies: split_csv(ui.global::<PublishState>().get_draft_dependencies()),
                library: ui.global::<PublishState>().get_draft_library(),
                kofi: ui.global::<PublishState>().get_draft_kofi().to_string(),
                notes: ui.global::<PublishState>().get_draft_notes().to_string(),
                zip_path: ui.global::<PublishState>().get_draft_zip().to_string(),
                icon_path: ui.global::<PublishState>().get_draft_icon().to_string(),
                sync_files,
            };
            let is_update = ui.global::<PublishState>().get_draft_is_update();
            let label = if is_update {
                "Signing and pushing addon update…".into()
            } else {
                "Signing and submitting addon for review…".into()
            };
            run(&ctx, label, move |c| async move {
                let resp = app::publish::submit_addon(&c.shared, &c.api, &url, draft).await?;
                c.with_ui(|ui| {
                    ui.global::<PublishState>().set_draft_is_update(false);
                    clear_publish_draft(&ui);
                });
                sync_publish_view(&c);
                Ok(resp.message)
            });
        }
    });

    ui.global::<PublishState>().on_request_collaborator({
        let ctx = ctx.clone();
        move |addon_id, collab_id, collab_name| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, collab_id, collab_name) =
                (addon_id.to_string(), collab_id.to_string(), collab_name.to_string());
            run(&ctx, "Requesting collaborator…".into(), move |c| async move {
                let msg =
                    app::publish::request_collaborator(&c.shared, &c.api, &url, &addon_id, &collab_id, &collab_name)
                        .await?;
                c.with_ui(|ui| {
                    ui.global::<PublishState>().set_collab_discord_id("".into());
                    ui.global::<PublishState>().set_collab_name("".into());
                    ui.global::<PublishState>().set_collab_addon_id("".into());
                });
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_remove_collaborator({
        let ctx = ctx.clone();
        move |addon_id, collab_id| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, collab_id) = (addon_id.to_string(), collab_id.to_string());
            run(&ctx, "Removing collaborator…".into(), move |c| async move {
                let msg = app::publish::remove_collaborator(&c.shared, &c.api, &url, &addon_id, &collab_id).await?;
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_browse_sync_file({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |addon_folder| {
            let folder = addon_folder.to_string();
            let gen = PUBLISH_SYNC_PICK_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let expected_server = resolve_publish_server(&ctx);
            let expected_addon_id = weak
                .upgrade()
                .map(|ui| ui.global::<PublishState>().get_sync_addon_id().to_string())
                .unwrap_or_default();
            spawn_file_dialog(&ctx, SYNC_FILE_DIALOG, move |ctx, picked| {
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
    });

    ui.global::<PublishState>().on_upsert_sync_file({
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
                    ui.global::<PublishState>().set_sync_file_path("".into());
                    ui.global::<PublishState>().set_sync_target_path("".into());
                    ui.global::<PublishState>().set_sync_live(false);
                    ui.global::<PublishState>().set_sync_addon_id("".into());
                });
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_remove_sync_file({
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

    ui.global::<PublishState>().on_review_submission({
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
                let msg = app::publish::review_submission(&c.shared, &c.api, &url, &sub_id, approve, &note).await?;
                c.with_ui(|ui| {
                    ui.global::<PublishState>().set_review_note("".into());
                    ui.global::<PublishState>().set_reject_confirm_id("".into());
                    clear_inspect_state(&ui);
                });
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_review_collaborator({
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
                let msg = app::publish::review_collaborator(&c.shared, &c.api, &url, &req_id, approve, &note).await?;
                c.with_ui(|ui| ui.global::<PublishState>().set_review_note("".into()));
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_inspect_submission({
        let ctx = ctx.clone();
        move |sub_id| {
            let url = resolve_publish_server(&ctx);
            let sub_id = sub_id.to_string();
            if url.is_empty() || sub_id.is_empty() {
                return;
            }
            let gen = PUBLISH_INSPECT_SUB_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            ctx.with_ui(|ui| {
                let ps = ui.global::<PublishState>();
                ps.set_inspect_loading(true);
                ps.set_inspect_selected(0);
                ps.set_inspect_files(ModelRc::new(VecModel::<PublishSubmissionFileItem>::default()));
                ps.set_inspect_is_update(false);
                ps.set_inspect_diff_summary("".into());
                ps.set_inspect_changed_count(0);
                ps.set_inspect_changed_only(true);
                ps.set_inspect_show_diff(true);
            });
            let ctx = ctx.clone();
            ctx.runtime.clone().spawn(async move {
                let res = app::publish::inspect_submission_files(&ctx.shared, &ctx.api, &url, &sub_id).await;
                let sub_id_check = sub_id.clone();
                let url_check = url.clone();
                match res {
                    Ok(resp) => {
                        ctx.with_ui(move |ui| {
                            let ps = ui.global::<PublishState>();
                            if PUBLISH_INSPECT_SUB_GEN.load(Ordering::SeqCst) == gen
                                && ps.get_selected_server_url() == url_check.as_str()
                                && ps.get_inspect_submission_id() == sub_id_check.as_str()
                            {
                                apply_submission_files_to_ui(&ui, resp);
                            }
                        });
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        ctx.with_ui(move |ui| {
                            let ps = ui.global::<PublishState>();
                            if PUBLISH_INSPECT_SUB_GEN.load(Ordering::SeqCst) == gen
                                && ps.get_selected_server_url() == url_check.as_str()
                                && ps.get_inspect_submission_id() == sub_id_check.as_str()
                            {
                                ps.set_inspect_loading(false);
                                set_status(&ui, &msg, true);
                            }
                        });
                    }
                }
            });
        }
    });

    ui.global::<PublishState>().on_download_submission({
        let ctx = ctx.clone();
        move |sub_id, addon_id, version| {
            let url = resolve_publish_server(&ctx);
            let sub_id = sub_id.to_string();
            if url.is_empty() || sub_id.is_empty() {
                return;
            }
            if ctx
                .file_dialog_open
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            let safe_id: String = addon_id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let safe_ver: String = version
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let trimmed_ver = safe_ver.trim_matches('-').trim_start_matches(['v', 'V']);
            let default_name = match (safe_id.trim_matches('-'), trimmed_ver) {
                ("", _) => format!("submission-{sub_id}.zip"),
                (id, "") => format!("{id}.zip"),
                (id, ver) => format!("{id}-v{ver}.zip"),
            };
            let ctx = ctx.clone();
            std::thread::spawn(move || {
                let picked = os_dialogs::choose_save_file(
                    "Save submission .zip for offline review",
                    "Addon zips",
                    &["zip"],
                    &default_name,
                );
                ctx.file_dialog_open.store(false, Ordering::SeqCst);
                let Some(dest_str) = picked else { return };
                let dest_path = std::path::PathBuf::from(dest_str);
                run(&ctx, "Downloading submission zip…".into(), move |c| async move {
                    app::publish::download_submission_zip(&c.shared, &c.api, &url, &sub_id, &dest_path).await
                });
            });
        }
    });

    ui.global::<PublishState>().on_load_addon_history({
        let ctx = ctx.clone();
        move |addon_id| {
            let url = resolve_publish_server(&ctx);
            let addon_id = addon_id.to_string();
            if url.is_empty() || addon_id.is_empty() {
                return;
            }
            let gen = PUBLISH_HISTORY_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            ctx.with_ui(|ui| {
                ui.global::<PublishState>().set_history_loading(true);
                ui.global::<PublishState>()
                    .set_history_entries(ModelRc::new(VecModel::<PublishHistoryItem>::default()));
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
    });

    ui.global::<PublishState>().on_rollback_addon({
        let ctx = ctx.clone();
        move |addon_id, target_release, reason| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, reason) = (addon_id.to_string(), reason.to_string());
            let target = target_release.max(0) as u64;
            run(
                &ctx,
                format!("Rolling back {addon_id} to r{target}…"),
                move |c| async move {
                    let msg = app::publish::rollback_addon(&c.shared, &c.api, &url, &addon_id, target, &reason).await?;
                    c.with_ui(|ui| {
                        ui.global::<PublishState>().set_history_addon_id("".into());
                        ui.global::<PublishState>().set_manage_reason("".into());
                    });
                    sync_publish_view(&c);
                    Ok(msg)
                },
            );
        }
    });

    ui.global::<PublishState>().on_transfer_addon_owner({
        let ctx = ctx.clone();
        move |addon_id, new_owner_id| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, new_owner_id) = (addon_id.to_string(), new_owner_id.to_string());
            run(
                &ctx,
                format!("Transferring ownership of {addon_id}…"),
                move |c| async move {
                    let msg =
                        app::publish::transfer_addon_owner(&c.shared, &c.api, &url, &addon_id, &new_owner_id).await?;
                    c.with_ui(|ui| {
                        ui.global::<PublishState>().set_manage_addon_id("".into());
                        ui.global::<PublishState>().set_transfer_user_id("".into());
                    });
                    sync_publish_view(&c);
                    Ok(msg)
                },
            );
        }
    });

    ui.global::<PublishState>().on_unpublish_addon({
        let ctx = ctx.clone();
        move |addon_id, reason| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, reason) = (addon_id.to_string(), reason.to_string());
            run(&ctx, format!("Unpublishing {addon_id}…"), move |c| async move {
                let msg = app::publish::unpublish_addon(&c.shared, &c.api, &url, &addon_id, &reason).await?;
                c.with_ui(|ui| {
                    ui.global::<PublishState>().set_manage_addon_id("".into());
                    ui.global::<PublishState>().set_manage_reason("".into());
                    ui.global::<PublishState>().set_unpublish_confirm_id("".into());
                });
                sync_publish_view(&c);
                Ok(msg)
            });
        }
    });

    ui.global::<PublishState>().on_toggle_policy_role({
        let weak = ui.as_weak();
        move |role_id| {
            if let Some(ui) = weak.upgrade() {
                toggle_policy_role(&ui, &role_id);
            }
        }
    });

    ui.global::<PublishState>().on_policy_roles_text_changed({
        let weak = ui.as_weak();
        move |csv| {
            if let Some(ui) = weak.upgrade() {
                sync_policy_role_flags(&ui, &csv);
            }
        }
    });

    ui.global::<PublishState>().on_save_addon_policy({
        let ctx = ctx.clone();
        move |addon_id, require_auth, roles_csv, warning| {
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                return;
            }
            let (addon_id, roles_csv, warning) = (addon_id.to_string(), roles_csv.to_string(), warning.to_string());
            run(
                &ctx,
                format!("Saving access & policy for {addon_id}…"),
                move |c| async move {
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
                    sync_publish_view(&c);
                    Ok(msg)
                },
            );
        }
    });
}

fn sync_policy_role_flags(ui: &AppWindow, roles_csv: &str) {
    use slint::Model;
    let active: HashSet<String> = roles_csv
        .split([',', ' ', '\n', '\r', '\t'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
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
    let mut roles: Vec<String> = ps
        .get_policy_roles_csv()
        .split([',', ' ', '\n', '\r', '\t'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if roles.iter().any(|r| r == needle) {
        roles.retain(|r| r != needle);
    } else {
        roles.push(needle.to_string());
    }
    let joined = roles.join(", ");
    ps.set_policy_roles_csv(joined.clone().into());
    sync_policy_role_flags(ui, &joined);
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
    let flags: Vec<bool> = PUBLISH_PRESET_TAGS.iter().map(|tag| active.contains(*tag)).collect();
    ui.global::<PublishState>()
        .set_draft_tag_active(ModelRc::new(VecModel::from(flags)));
}

fn toggle_publish_tag(ui: &AppWindow, tag: &str) {
    let needle = tag.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return;
    }
    let mut tags: Vec<String> = ui
        .global::<PublishState>()
        .get_draft_tags()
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
    ui.global::<PublishState>().set_draft_tags(joined.clone().into());
    sync_publish_tag_flags(ui, &joined);
}

fn update_draft_sync_item(ui: &AppWindow, idx: i32, f: impl FnOnce(&mut PublishDraftSyncItem)) {
    if idx < 0 {
        return;
    }
    let ps = ui.global::<PublishState>();
    let model = ps.get_draft_sync_files();
    let idx = idx as usize;
    if idx >= model.row_count() {
        return;
    }
    let mut items: Vec<PublishDraftSyncItem> = (0..model.row_count()).filter_map(|i| model.row_data(i)).collect();
    if let Some(item) = items.get_mut(idx) {
        f(item);
    }
    ps.set_draft_sync_files(ModelRc::new(VecModel::from(items)));
}

fn draft_sync_files_to_ui(files: &[app::publish::DraftSyncFile]) -> ModelRc<PublishDraftSyncItem> {
    let items: Vec<PublishDraftSyncItem> = files
        .iter()
        .map(|sf| {
            let label = if sf.file_path.is_empty() {
                String::new()
            } else {
                Path::new(&sf.file_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| sf.file_path.clone())
            };
            PublishDraftSyncItem {
                target: sf.target.clone().into(),
                live: sf.live,
                file_path: sf.file_path.clone().into(),
                file_label: label.into(),
                size: if sf.file_path.is_empty() {
                    "".into()
                } else {
                    app::human_size(sf.size).into()
                },
                included: sf.included,
            }
        })
        .collect();
    ModelRc::new(VecModel::from(items))
}

fn clear_publish_draft(ui: &AppWindow) {
    DRAFT_SYNC_GEN.fetch_add(1, Ordering::SeqCst);
    PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst);
    ui.global::<PublishState>().set_draft_id("".into());
    ui.global::<PublishState>().set_draft_name("".into());
    ui.global::<PublishState>().set_draft_version("".into());
    ui.global::<PublishState>().set_draft_path("".into());
    ui.global::<PublishState>().set_draft_author("".into());
    ui.global::<PublishState>().set_draft_description("".into());
    ui.global::<PublishState>().set_draft_repo("".into());
    ui.global::<PublishState>().set_draft_branch("".into());
    ui.global::<PublishState>().set_draft_tags("".into());
    sync_publish_tag_flags(ui, "");
    ui.global::<PublishState>().set_draft_keywords("".into());
    ui.global::<PublishState>().set_draft_library(false);
    ui.global::<PublishState>().set_draft_dependencies("".into());
    ui.global::<PublishState>().set_draft_kofi("".into());
    ui.global::<PublishState>().set_draft_notes("".into());
    ui.global::<PublishState>().set_draft_zip("".into());
    ui.global::<PublishState>().set_draft_icon("".into());
    set_publish_icon_preview(ui, None);
    ui.global::<PublishState>()
        .set_draft_sync_files(ModelRc::new(VecModel::<PublishDraftSyncItem>::default()));
    ui.global::<PublishState>().set_draft_sync_target_input("".into());
    ui.global::<PublishState>().set_draft_sync_live_input(true);
    ui.global::<PublishState>().set_draft_warnings("".into());
    ui.global::<PublishState>()
        .set_draft_warning_lines(ModelRc::new(VecModel::<SharedString>::default()));
    ui.global::<PublishState>().set_draft_id_error("".into());
    ui.global::<PublishState>().set_draft_path_error("".into());
    ui.global::<PublishState>().set_draft_version_error("".into());
    ui.global::<PublishState>().set_draft_package_error("".into());
    ui.global::<PublishState>().set_draft_ready(false);
    ui.global::<PublishState>().set_draft_selected_addon_index(-1);
}

pub(crate) fn update_publish_draft_validation(ui: &AppWindow) {
    let ps = ui.global::<PublishState>();
    let id_raw = ps.get_draft_id().to_string();
    let id = id_raw.trim();
    let id_err = if !id.is_empty() && !addon_shared::is_valid_id(id) {
        "ID may only use letters, digits, hyphens, and underscores."
    } else {
        ""
    };

    let path_raw = ps.get_draft_path().to_string();
    let path = path_raw.trim();
    let path_err = if !path.is_empty() {
        let normalized = path.replace('\\', "/");
        let clean_ok = addon_shared::clean_rel_path(normalized.trim_matches('/'))
            .filter(|p| !p.is_empty() && !p.contains('/'))
            .is_some();
        let seg_bad = addon_shared::path_segment_problem(normalized.trim_matches('/')).is_some();
        if !clean_ok || seg_bad {
            "Enter a single valid in-game folder name (no slashes or reserved names)."
        } else {
            ""
        }
    } else {
        ""
    };

    let ver_raw = ps.get_draft_version().to_string();
    let ver = ver_raw.trim();
    let ver_err = if ver.chars().any(|c| c.is_whitespace() || c.is_control()) {
        "Version cannot contain spaces or control characters."
    } else {
        ""
    };

    let name_raw = ps.get_draft_name().to_string();
    let zip_raw = ps.get_draft_zip().to_string();
    let pkg_err = ps.get_draft_package_error().to_string();

    let ready = !id.is_empty()
        && id_err.is_empty()
        && !name_raw.trim().is_empty()
        && !ver.is_empty()
        && ver_err.is_empty()
        && !path.is_empty()
        && path_err.is_empty()
        && !zip_raw.trim().is_empty()
        && pkg_err.is_empty();

    ps.set_draft_id_error(id_err.into());
    ps.set_draft_path_error(path_err.into());
    ps.set_draft_version_error(ver_err.into());
    ps.set_draft_ready(ready);
}

pub(crate) fn step_inspect_file(ui: &AppWindow, delta: i32) {
    let ps = ui.global::<PublishState>();
    let model = ps.get_inspect_files();
    let count = model.row_count();
    if count == 0 {
        return;
    }
    let only_changed = ps.get_inspect_is_update() && ps.get_inspect_changed_only();
    let visible: Vec<usize> = (0..count)
        .filter(|&i| !only_changed || model.row_data(i).is_some_and(|f| f.change.as_str() != "unchanged"))
        .collect();
    if visible.is_empty() {
        return;
    }
    let cur = ps.get_inspect_selected().max(0) as usize;
    let next = if delta == 0 {
        if visible.contains(&cur) {
            cur
        } else {
            visible[0]
        }
    } else if delta > 0 {
        match visible.iter().position(|&i| i == cur) {
            Some(pos) => visible[(pos + 1) % visible.len()],
            None => visible[0],
        }
    } else {
        match visible.iter().position(|&i| i == cur) {
            Some(pos) => visible[(pos + visible.len() - 1) % visible.len()],
            None => visible[visible.len() - 1],
        }
    };
    ps.set_inspect_selected(next as i32);
    if let Some(file) = model.row_data(next) {
        ps.set_inspect_show_diff(file.has_diff);
    }
}

fn set_publish_icon_preview(ui: &AppWindow, bytes: Option<&[u8]>) {
    if let Some(img) = bytes.and_then(markdown::decode_icon).and_then(|img| {
        let rgba = img.to_rgba_cow()?;
        let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&rgba, img.width, img.height);
        Some(slint::Image::from_rgba8(buf))
    }) {
        ui.global::<PublishState>().set_draft_icon_preview(img);
        ui.global::<PublishState>().set_draft_has_icon_preview(true);
    } else {
        ui.global::<PublishState>()
            .set_draft_icon_preview(slint::Image::default());
        ui.global::<PublishState>().set_draft_has_icon_preview(false);
    }
}

fn apply_publish_draft_meta(ui: &AppWindow, m: app::publish::DraftZipMeta) {
    DRAFT_SYNC_GEN.fetch_add(1, Ordering::SeqCst);
    let is_update = ui.global::<PublishState>().get_draft_is_update();
    if !is_update {
        ui.global::<PublishState>().set_draft_id(m.suggested_id.into());
        ui.global::<PublishState>().set_draft_path(m.path.into());
        ui.global::<PublishState>().set_draft_name(m.name.into());
        ui.global::<PublishState>().set_draft_version(m.version.into());
        ui.global::<PublishState>().set_draft_author(m.author.into());
        ui.global::<PublishState>().set_draft_description(m.description.into());
        let joined_tags = m.tags.join(", ");
        ui.global::<PublishState>().set_draft_tags(joined_tags.clone().into());
        sync_publish_tag_flags(ui, &joined_tags);
        ui.global::<PublishState>()
            .set_draft_keywords(m.keywords.join(", ").into());
        ui.global::<PublishState>()
            .set_draft_dependencies(m.dependencies.join(", ").into());
        ui.global::<PublishState>().set_draft_library(m.library);
        ui.global::<PublishState>().set_draft_kofi(m.kofi.into());
        ui.global::<PublishState>().set_draft_repo(m.repo.into());
        ui.global::<PublishState>().set_draft_branch(m.branch.into());
        ui.global::<PublishState>().set_draft_icon(m.icon_path.into());
        set_publish_icon_preview(ui, m.icon_bytes.as_deref());
    } else {
        if ui.global::<PublishState>().get_draft_id().trim().is_empty() {
            ui.global::<PublishState>().set_draft_id(m.suggested_id.into());
        }
        if ui.global::<PublishState>().get_draft_path().trim().is_empty() {
            ui.global::<PublishState>().set_draft_path(m.path.into());
        }
        if ui.global::<PublishState>().get_draft_name().trim().is_empty() {
            ui.global::<PublishState>().set_draft_name(m.name.into());
        }
        if !m.version.is_empty() {
            ui.global::<PublishState>().set_draft_version(m.version.into());
        }
        if ui.global::<PublishState>().get_draft_author().trim().is_empty() && !m.author.is_empty() {
            ui.global::<PublishState>().set_draft_author(m.author.into());
        }
        if ui.global::<PublishState>().get_draft_description().trim().is_empty() && !m.description.is_empty() {
            ui.global::<PublishState>().set_draft_description(m.description.into());
        }
        if ui.global::<PublishState>().get_draft_tags().trim().is_empty() && !m.tags.is_empty() {
            let joined = m.tags.join(", ");
            ui.global::<PublishState>().set_draft_tags(joined.clone().into());
            sync_publish_tag_flags(ui, &joined);
        }
        if ui.global::<PublishState>().get_draft_keywords().trim().is_empty() && !m.keywords.is_empty() {
            ui.global::<PublishState>()
                .set_draft_keywords(m.keywords.join(", ").into());
        }
        if ui.global::<PublishState>().get_draft_dependencies().trim().is_empty() && !m.dependencies.is_empty() {
            ui.global::<PublishState>()
                .set_draft_dependencies(m.dependencies.join(", ").into());
        }
        if !ui.global::<PublishState>().get_draft_library() && m.library {
            ui.global::<PublishState>().set_draft_library(true);
        }
        if ui.global::<PublishState>().get_draft_kofi().trim().is_empty() && !m.kofi.is_empty() {
            ui.global::<PublishState>().set_draft_kofi(m.kofi.into());
        }
        if ui.global::<PublishState>().get_draft_repo().trim().is_empty() && !m.repo.is_empty() {
            ui.global::<PublishState>().set_draft_repo(m.repo.into());
        }
        if ui.global::<PublishState>().get_draft_branch().trim().is_empty() && !m.branch.is_empty() {
            ui.global::<PublishState>().set_draft_branch(m.branch.into());
        }
        if ui.global::<PublishState>().get_draft_icon().trim().is_empty() {
            if !m.icon_path.is_empty() {
                ui.global::<PublishState>().set_draft_icon(m.icon_path.into());
                set_publish_icon_preview(ui, m.icon_bytes.as_deref());
            }
        } else if ui.global::<PublishState>().get_draft_icon().trim().starts_with("zip:") {
            if !m.icon_path.is_empty() {
                ui.global::<PublishState>().set_draft_icon(m.icon_path.into());
                set_publish_icon_preview(ui, m.icon_bytes.as_deref());
            } else {
                ui.global::<PublishState>().set_draft_icon("".into());
                set_publish_icon_preview(ui, None);
            }
        }
    }
    ui.global::<PublishState>()
        .set_draft_sync_files(draft_sync_files_to_ui(&m.sync_files));
    ui.global::<PublishState>()
        .set_draft_warnings(m.warnings.join(" • ").into());
    ui.global::<PublishState>()
        .set_draft_warning_lines(ModelRc::new(VecModel::from(
            m.warnings.iter().cloned().map(SharedString::from).collect::<Vec<_>>(),
        )));
    ui.global::<PublishState>().set_draft_package_error("".into());
    update_publish_draft_validation(ui);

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

pub(crate) fn inspect_publish_source_async(ctx: &Ctx, raw_path: String, set_field: bool, report_missing: bool) {
    let seq = ctx.publish_inspect_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let cleaned = app::publish::clean_user_path(&raw_path);
    if cleaned.is_empty() {
        ctx.with_ui(move |ui| {
            if set_field {
                ui.global::<PublishState>().set_draft_zip("".into());
            }
            ui.global::<PublishState>().set_draft_warnings("".into());
            ui.global::<PublishState>()
                .set_draft_warning_lines(ModelRc::new(VecModel::<SharedString>::default()));
            ui.global::<PublishState>().set_draft_package_error("".into());
            if ui.global::<PublishState>().get_draft_icon().trim().starts_with("zip:") {
                ui.global::<PublishState>().set_draft_icon("".into());
                set_publish_icon_preview(&ui, None);
            }
            update_publish_draft_validation(&ui);
        });
        return;
    }
    let ctx = ctx.clone();
    ctx.runtime.clone().spawn_blocking(move || {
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
                        ui.global::<PublishState>().set_draft_warnings("".into());
                        ui.global::<PublishState>()
                            .set_draft_warning_lines(ModelRc::new(VecModel::<SharedString>::default()));
                        ui.global::<PublishState>().set_draft_package_error(
                            "Path must point to an existing addon folder or .zip file.".into(),
                        );
                        update_publish_draft_validation(&ui);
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
                ui.global::<PublishState>().set_draft_zip(cleaned.into());
            }
            match inspected {
                Ok(m) => apply_publish_draft_meta(&ui, m),
                Err(e) => {
                    let msg = format!("{e:#}");
                    ui.global::<PublishState>().set_draft_warnings("".into());
                    ui.global::<PublishState>()
                        .set_draft_warning_lines(ModelRc::new(VecModel::<SharedString>::default()));
                    ui.global::<PublishState>().set_draft_package_error(msg.clone().into());
                    update_publish_draft_validation(&ui);
                    set_status(&ui, &msg, true);
                }
            }
        });
    });
}

fn clear_inspect_state(ui: &AppWindow) {
    let ps = ui.global::<PublishState>();
    ps.set_inspect_submission_id("".into());
    ps.set_inspect_files(ModelRc::new(VecModel::<PublishSubmissionFileItem>::default()));
    ps.set_inspect_selected(0);
    ps.set_inspect_loading(false);
    ps.set_inspect_is_update(false);
    ps.set_inspect_diff_summary("".into());
    ps.set_inspect_changed_count(0);
    ps.set_inspect_changed_only(true);
    ps.set_inspect_show_diff(true);
    ps.set_inspect_modal_open(false);
}

pub(crate) fn apply_submission_files_to_ui(ui: &AppWindow, resp: addon_shared::publish::SubmissionFilesResponse) {
    let items: Vec<PublishSubmissionFileItem> = resp
        .files
        .into_iter()
        .map(|f| {
            let has_diff = !f.diff.is_empty();
            let diff_lines: Vec<PublishDiffLineItem> = f
                .diff
                .into_iter()
                .map(|dl| PublishDiffLineItem {
                    kind: dl.kind.into(),
                    old_line: dl.old_line.map(|n| n.to_string()).unwrap_or_default().into(),
                    new_line: dl.new_line.map(|n| n.to_string()).unwrap_or_default().into(),
                    text: dl.text.into(),
                })
                .collect();
            PublishSubmissionFileItem {
                path: f.path.into(),
                size: app::human_size(f.size).into(),
                sha256: f.sha256.into(),
                has_preview: f.preview.is_some(),
                preview: f.preview.unwrap_or_default().into(),
                truncated: f.truncated,
                change: f.change.into(),
                diff: ModelRc::new(VecModel::from(diff_lines)),
                has_diff,
                diff_truncated: f.diff_truncated,
            }
        })
        .collect();

    let (summary_text, changed_count) = match resp.diff_summary {
        Some(s) => {
            let changed = s.files_added + s.files_modified + s.files_removed;
            let mut parts = Vec::new();
            if s.files_modified > 0 {
                parts.push(format!("~{} modified", s.files_modified));
            }
            if s.files_added > 0 {
                parts.push(format!("+{} added", s.files_added));
            }
            if s.files_removed > 0 {
                parts.push(format!("−{} removed", s.files_removed));
            }
            if parts.is_empty() {
                parts.push("no file changes".into());
            }
            let prefix = match (resp.previous_version.as_deref(), resp.previous_release) {
                (Some(ver), Some(rel)) if !ver.is_empty() => format!("vs v{} (r{rel}): ", ver.trim_start_matches('v')),
                (Some(ver), None) if !ver.is_empty() => format!("vs v{}: ", ver.trim_start_matches('v')),
                (None, Some(rel)) => format!("vs r{rel}: "),
                _ => "vs live: ".into(),
            };
            let line_part = if s.lines_added > 0 || s.lines_removed > 0 {
                format!("  (+{} / −{} lines)", s.lines_added, s.lines_removed)
            } else {
                String::new()
            };
            (format!("{prefix}{}{line_part}", parts.join(" · ")), changed)
        }
        None => (String::new(), 0),
    };

    let changed_only = resp.is_update && changed_count > 0;
    let initial_idx = if changed_only {
        items.iter().position(|f| f.change.as_str() != "unchanged").unwrap_or(0)
    } else {
        0
    };
    let initial_has_diff = items.get(initial_idx).is_some_and(|f| f.has_diff);
    let ps = ui.global::<PublishState>();
    ps.set_inspect_files(ModelRc::new(VecModel::from(items)));
    ps.set_inspect_selected(initial_idx.min(i32::MAX as usize) as i32);
    ps.set_inspect_is_update(resp.is_update);
    ps.set_inspect_diff_summary(summary_text.into());
    ps.set_inspect_changed_count(changed_count.min(i32::MAX as usize) as i32);
    ps.set_inspect_changed_only(changed_only);
    ps.set_inspect_show_diff(initial_has_diff);
    ps.set_inspect_loading(false);
}

fn resolve_publish_server(ctx: &Ctx) -> String {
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
