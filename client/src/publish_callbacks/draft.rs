//! Publish Studio draft editing, source inspection, tag/sync-file pickers, and submission.

use std::sync::atomic::AtomicU64;

use slint::Model;

use super::{resolve_publish_server, sync_publish_view};
use crate::*;

static DRAFT_SYNC_GEN: AtomicU64 = AtomicU64::new(0);
pub(super) static PUBLISH_ICON_GEN: AtomicU64 = AtomicU64::new(0);

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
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
            fill_update_draft_from_addon(&ui, a, idx);
        }
    });

    ui.global::<PublishState>().on_start_update_draft({
        let weak = ui.as_weak();
        move |addon_id| {
            let Some(ui) = weak.upgrade() else { return };
            let ps = ui.global::<PublishState>();
            let model = ps.get_my_addons();
            let mut updatable_idx = 0i32;
            let mut found = None;
            for i in 0..model.row_count() {
                let Some(a) = model.row_data(i) else { continue };
                if a.is_owner || a.is_collaborator {
                    if a.id == addon_id {
                        found = Some((a, updatable_idx));
                        break;
                    }
                    updatable_idx += 1;
                }
            }
            let Some((a, idx)) = found else { return };
            clear_publish_draft(&ui);
            fill_update_draft_from_addon(&ui, a, idx);
            ps.set_publish_tab(0);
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

fn fill_update_draft_from_addon(ui: &AppWindow, a: PublishAddonItem, updatable_idx: i32) {
    let ps = ui.global::<PublishState>();
    ps.set_draft_selected_addon_index(updatable_idx);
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
    sync_publish_tag_flags(ui, &tags_csv);
    ps.set_draft_keywords(a.keywords_csv);
    ps.set_draft_library(a.library);
    ps.set_draft_dependencies(a.dependencies_csv);
    ps.set_draft_kofi(a.kofi);
    update_publish_draft_validation(ui);
}

pub(super) fn clear_publish_draft(ui: &AppWindow) {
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
    ui.global::<PublishState>()
        .set_draft_api_note_lines(ModelRc::new(VecModel::<SharedString>::default()));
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
    ui.global::<PublishState>()
        .set_draft_api_note_lines(ModelRc::new(VecModel::from(
            m.api_notes.iter().cloned().map(SharedString::from).collect::<Vec<_>>(),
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
            ui.global::<PublishState>()
                .set_draft_api_note_lines(ModelRc::new(VecModel::<SharedString>::default()));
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
                        ui.global::<PublishState>()
                            .set_draft_api_note_lines(ModelRc::new(VecModel::<SharedString>::default()));
                        ui.global::<PublishState>().set_draft_package_error(
                            "Path must point to an existing addon folder or .zip file.".into(),
                        );
                        update_publish_draft_validation(&ui);
                    }
                });
                return;
            }
        }
        let (check_api, api_spec_res) = {
            let app = ctx.shared.read_or_recover();
            if app.settings.check_aac_api {
                (true, Some(app.resolve_aac_api_spec()))
            } else {
                (false, None)
            }
        };
        let inspected = match api_spec_res {
            Some(Ok(spec)) => app::publish::inspect_draft_source_with_api(&path, Some(&spec)),
            Some(Err(err)) => app::publish::inspect_draft_source_with_api(&path, None).map(|mut m| {
                m.api_notes
                    .push(format!("[api note] Could not load custom api.lua: {err}"));
                m
            }),
            None => {
                let _ = check_api;
                app::publish::inspect_draft_source_with_api(&path, None)
            }
        };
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
                    ui.global::<PublishState>()
                        .set_draft_api_note_lines(ModelRc::new(VecModel::<SharedString>::default()));
                    ui.global::<PublishState>().set_draft_package_error(msg.clone().into());
                    update_publish_draft_validation(&ui);
                    set_status(&ui, &msg, true);
                }
            }
        });
    });
}
