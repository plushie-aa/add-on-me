//! Publish Studio draft editing, source inspection, tag/sync-file pickers, and submission.

use std::sync::atomic::AtomicU64;

use slint::Model;

use super::{resolve_publish_server, sync_publish_view};
use crate::*;

static DRAFT_SYNC_GEN: AtomicU64 = AtomicU64::new(0);
pub(super) static PUBLISH_ICON_GEN: AtomicU64 = AtomicU64::new(0);

const DEBOUNCE_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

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

#[derive(Clone, Copy)]
enum MetaPolicy {
    OverwritePresent,
    FillBlank,
    FillBlankPresent,
}

impl MetaPolicy {
    fn applies(self, is_update: bool, cur_blank: impl FnOnce() -> bool, non_empty: bool) -> bool {
        !is_update
            || match self {
                Self::OverwritePresent => non_empty,
                Self::FillBlank => cur_blank(),
                Self::FillBlankPresent => cur_blank() && non_empty,
            }
    }
}

/// Generates the 4 `PublishState.draft-*` plumbing helpers from one central field table,
/// keeping every Slint property name and two-way binding intact.
macro_rules! define_draft_field_ops {
    (
        core: [ $(($get:ident, $set:ident, $df:ident, $af:ident, $mf:ident, $pol:ident),)* ],
        csv: [ $(($cget:ident, $cset:ident, $cdf:ident, $caf:ident, $cmf:ident),)* ],
        extra: [ $(($eget:ident, $eset:ident, $edf:ident),)* ],
        clear_only: [ $($clr:ident,)* ],
    ) => {
        fn read_draft_from_ui(ps: &PublishState<'_>) -> app::publish::PublishDraft {
            let sync_model = ps.get_draft_sync_files();
            let sync_files = (0..sync_model.row_count())
                .filter_map(|i| sync_model.row_data(i))
                .map(|sf| app::publish::DraftSyncFile {
                    target: sf.target.to_string(),
                    live: sf.live,
                    file_path: sf.file_path.to_string(),
                    size: 0,
                    included: sf.included,
                })
                .collect();
            app::publish::PublishDraft {
                $($df: ps.$get().to_string(),)*
                $($cdf: parse_csv(ps.$cget().as_str()),)*
                $($edf: ps.$eget().to_string(),)*
                library: ps.get_draft_library(),
                sync_files,
            }
        }

        fn populate_edit_draft_fields(ps: &PublishState<'_>, a: PublishAddonItem) {
            $(ps.$set(a.$af);)*
            $(ps.$cset(a.$caf);)*
            ps.set_draft_library(a.library);
        }

        fn apply_draft_meta_fields(ps: &PublishState<'_>, m: &app::publish::DraftZipMeta, is_update: bool) {
            $(
                if MetaPolicy::$pol.applies(is_update, || ps.$get().trim().is_empty(), !m.$mf.is_empty()) {
                    ps.$set(m.$mf.as_str().into());
                }
            )*
            $(
                if MetaPolicy::FillBlankPresent.applies(is_update, || ps.$cget().trim().is_empty(), !m.$cmf.is_empty()) {
                    ps.$cset(m.$cmf.join(", ").into());
                }
            )*
            if !is_update || m.library {
                ps.set_draft_library(m.library);
            }
        }

        fn clear_draft_str_fields(ps: &PublishState<'_>) {
            $(ps.$set(SharedString::default());)*
            $(ps.$cset(SharedString::default());)*
            $(ps.$eset(SharedString::default());)*
            $(ps.$clr(SharedString::default());)*
        }
    };
}

define_draft_field_ops! {
    core: [
        (get_draft_id, set_draft_id, id, id, suggested_id, FillBlank),
        (get_draft_path, set_draft_path, path, path, path, FillBlank),
        (get_draft_name, set_draft_name, name, name, name, FillBlank),
        (get_draft_version, set_draft_version, version, version, version, OverwritePresent),
        (get_draft_author, set_draft_author, author, author, author, FillBlankPresent),
        (get_draft_description, set_draft_description, description, description, description, FillBlankPresent),
        (get_draft_repo, set_draft_repo, repo, repo, repo, FillBlankPresent),
        (get_draft_branch, set_draft_branch, branch, branch, branch, FillBlankPresent),
        (get_draft_kofi, set_draft_kofi, kofi, kofi, kofi, FillBlankPresent),
    ],
    csv: [
        (get_draft_tags, set_draft_tags, tags, tags_csv, tags),
        (get_draft_keywords, set_draft_keywords, keywords, keywords_csv, keywords),
        (get_draft_dependencies, set_draft_dependencies, dependencies, dependencies_csv, dependencies),
    ],
    extra: [
        (get_draft_notes, set_draft_notes, notes),
        (get_draft_zip, set_draft_zip, zip_path),
        (get_draft_icon, set_draft_icon, icon_path),
    ],
    clear_only: [
        set_draft_sync_target_input,
        set_draft_id_error,
        set_draft_path_error,
        set_draft_version_error,
        set_draft_package_error,
    ],
}

pub(super) fn wire(ui: &AppWindow, ctx: &Ctx) {
    let ps = ui.global::<PublishState>();
    ps.on_browse_zip({
        let ctx = ctx.clone();
        move || {
            spawn_file_dialog(&ctx, ZIP_DIALOG, |ctx, picked| {
                inspect_publish_source_async(&ctx, picked, true, true);
            });
        }
    });

    ps.on_browse_folder({
        let ctx = ctx.clone();
        move || {
            spawn_folder_dialog(&ctx, "Choose an addon folder", |ctx, picked| {
                inspect_publish_source_async(&ctx, picked, true, true);
            });
        }
    });

    let source_debounce = Rc::new(slint::Timer::default());
    ps.on_source_path_changed({
        let ctx = ctx.clone();
        let source_debounce = source_debounce.clone();
        move |raw, explicit| {
            let raw_str = raw.to_string();
            if explicit || raw_str.trim().is_empty() {
                source_debounce.stop();
                inspect_publish_source_async(&ctx, raw_str, false, explicit);
            } else {
                let c = ctx.clone();
                start_debounce(&source_debounce, move || {
                    inspect_publish_source_async(&c, raw_str.clone(), false, false);
                });
            }
        }
    });

    ps.on_browse_icon({
        let ctx = ctx.clone();
        move || {
            let gen = PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let expected_server = resolve_publish_server(&ctx);
            spawn_file_dialog(&ctx, ICON_DIALOG, move |ctx, picked| {
                let preview_bytes = app::publish::read_icon_preview_bytes(&picked, "");
                ctx.with_ui(move |ui| {
                    let ps = ui.global::<PublishState>();
                    if PUBLISH_ICON_GEN.load(Ordering::SeqCst) != gen
                        || ps.get_selected_server_url() != expected_server.as_str()
                    {
                        return;
                    }
                    ps.set_draft_icon(picked.into());
                    set_publish_icon_preview(&ui, preview_bytes.as_deref());
                });
            });
        }
    });

    let icon_debounce = Rc::new(slint::Timer::default());
    ps.on_icon_path_changed({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        let icon_debounce = icon_debounce.clone();
        move |raw| {
            let gen = PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst) + 1;
            let cleaned = app::publish::clean_user_path(raw.as_str());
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
            start_debounce(&icon_debounce, move || {
                let c = ctx.clone();
                let cleaned = cleaned.clone();
                let zip_path = zip_path.clone();
                c.runtime.clone().spawn_blocking(move || {
                    let preview_bytes = app::publish::read_icon_preview_bytes(&cleaned, &zip_path);
                    c.with_ui(move |ui| {
                        let ps = ui.global::<PublishState>();
                        if PUBLISH_ICON_GEN.load(Ordering::SeqCst) == gen
                            && app::publish::clean_user_path(ps.get_draft_icon().as_str()) == cleaned
                            && ps.get_draft_zip().as_str() == zip_path
                        {
                            set_publish_icon_preview(&ui, preview_bytes.as_deref());
                        }
                    });
                });
            });
        }
    });

    ps.on_toggle_tag({
        let weak = ui.as_weak();
        move |tag| {
            if let Some(ui) = weak.upgrade() {
                toggle_publish_tag(&ui, tag.as_str());
            }
        }
    });

    ps.on_tags_text_changed({
        let weak = ui.as_weak();
        move |csv| {
            if let Some(ui) = weak.upgrade() {
                sync_publish_tag_flags(&ui, csv.as_str());
            }
        }
    });

    ps.on_toggle_draft_sync_included({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let ps = ui.global::<PublishState>();
            let Some(cur) = draft_sync_row(&ps, idx) else { return };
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
            update_draft_sync_item(&ui, idx, |item| item.included = !item.included);
        }
    });

    ps.on_toggle_draft_sync_live({
        let weak = ui.as_weak();
        move |idx| {
            if let Some(ui) = weak.upgrade() {
                update_draft_sync_item(&ui, idx, |item| item.live = !item.live);
            }
        }
    });

    ps.on_browse_draft_sync_file({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let Some(cur) = draft_sync_row(&ui.global::<PublishState>(), idx) else {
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
                let label = file_name_label(&picked);
                ctx.with_ui(move |ui| {
                    if DRAFT_SYNC_GEN.load(Ordering::SeqCst) != gen {
                        return;
                    }
                    mutate_draft_sync_files(&ui.global::<PublishState>(), |items| {
                        let Some(item) = items.iter_mut().find(|it| it.target.as_str() == expected_target) else {
                            return false;
                        };
                        item.file_path = picked.clone().into();
                        item.file_label = label.clone().into();
                        item.size = size_str.clone().into();
                        item.included = true;
                        true
                    });
                });
            });
        }
    });

    ps.on_remove_draft_sync_file({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            let Ok(idx) = usize::try_from(idx) else { return };
            mutate_draft_sync_files(&ui.global::<PublishState>(), |items| {
                if idx < items.len() {
                    items.remove(idx);
                    items.shrink_to_fit();
                    true
                } else {
                    false
                }
            });
        }
    });

    ps.on_add_draft_sync_file({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                add_draft_sync_file(&ui);
            }
        }
    });

    ps.on_reset_draft({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            ctx.publish_inspect_seq.fetch_add(1, Ordering::SeqCst);
            if let Some(ui) = weak.upgrade() {
                clear_publish_draft(&ui);
            }
        }
    });

    ps.on_draft_field_edited({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                update_publish_draft_validation(&ui);
            }
        }
    });

    ps.on_pick_updatable_addon({
        let weak = ui.as_weak();
        move |idx| {
            let Some(ui) = weak.upgrade() else { return };
            if let Some((updatable_idx, a)) = updatable_addons(&ui.global::<PublishState>()).find(|(i, _)| *i == idx) {
                populate_edit_draft(&ui, a, updatable_idx);
            }
        }
    });

    ps.on_start_update_draft({
        let weak = ui.as_weak();
        move |addon_id| {
            let Some(ui) = weak.upgrade() else { return };
            let ps = ui.global::<PublishState>();
            let Some((idx, a)) = updatable_addons(&ps).find(|(_, a)| a.id == addon_id) else {
                return;
            };
            clear_publish_draft(&ui);
            populate_edit_draft(&ui, a, idx);
            ps.set_publish_tab(0);
        }
    });

    ps.on_submit_addon({
        let ctx = ctx.clone();
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            let url = resolve_publish_server(&ctx);
            if url.is_empty() {
                set_status(&ui, "Choose a publishing-enabled server first.", true);
                return;
            }
            let ps = ui.global::<PublishState>();
            let draft = read_draft_from_ui(&ps);
            let label = if ps.get_draft_is_update() {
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

fn start_debounce(timer: &slint::Timer, f: impl FnMut() + 'static) {
    timer.start(slint::TimerMode::SingleShot, DEBOUNCE_DELAY, f);
}

fn parse_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

fn file_name_label(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| path.to_string())
}

fn str_list_model(items: Vec<String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        items.into_iter().map(SharedString::from).collect::<Vec<_>>(),
    ))
}

fn updatable_addons(ps: &PublishState<'_>) -> impl Iterator<Item = (i32, PublishAddonItem)> {
    let model = ps.get_my_addons();
    (0..model.row_count())
        .filter_map(move |i| model.row_data(i))
        .filter(|a| a.is_owner || a.is_collaborator)
        .enumerate()
        .map(|(idx, a)| (idx as i32, a))
}

fn sync_publish_tag_flags(ui: &AppWindow, tags_csv: &str) {
    let active: HashSet<String> = parse_csv(tags_csv)
        .into_iter()
        .map(|t| t.to_ascii_lowercase())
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
    let ps = ui.global::<PublishState>();
    let mut tags = parse_csv(ps.get_draft_tags().as_str());
    if tags.iter().any(|t| t.eq_ignore_ascii_case(&needle)) {
        tags.retain(|t| !t.eq_ignore_ascii_case(&needle));
    } else {
        tags.push(needle);
    }
    let joined = tags.join(", ");
    ps.set_draft_tags(joined.clone().into());
    sync_publish_tag_flags(ui, &joined);
}

fn draft_sync_row(ps: &PublishState<'_>, idx: i32) -> Option<PublishDraftSyncItem> {
    ps.get_draft_sync_files().row_data(usize::try_from(idx).ok()?)
}

fn mutate_draft_sync_files(ps: &PublishState<'_>, f: impl FnOnce(&mut Vec<PublishDraftSyncItem>) -> bool) {
    let model = ps.get_draft_sync_files();
    let mut items: Vec<PublishDraftSyncItem> = (0..model.row_count()).filter_map(|i| model.row_data(i)).collect();
    if f(&mut items) {
        ps.set_draft_sync_files(ModelRc::new(VecModel::from(items)));
    }
}

fn update_draft_sync_item(ui: &AppWindow, idx: i32, f: impl FnOnce(&mut PublishDraftSyncItem)) {
    let Ok(idx) = usize::try_from(idx) else { return };
    mutate_draft_sync_files(&ui.global::<PublishState>(), |items| {
        if let Some(item) = items.get_mut(idx) {
            f(item);
            true
        } else {
            false
        }
    });
}

fn add_draft_sync_file(ui: &AppWindow) {
    let ps = ui.global::<PublishState>();
    let normalized = ps.get_draft_sync_target_input().trim().replace('\\', "/");
    let Some(mut clean_target) =
        addon_shared::clean_rel_path(normalized.trim_start_matches('/')).filter(|p| !p.is_empty())
    else {
        set_status(ui, "Enter a valid relative target path for the synced file.", true);
        return;
    };
    let draft_root_raw = ps.get_draft_path().trim().replace('\\', "/");
    if let Some(draft_root) =
        addon_shared::clean_rel_path(draft_root_raw.trim_matches('/')).filter(|p| !p.is_empty() && !p.contains('/'))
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
        set_status(ui, "Synced file path contains a reserved or disallowed segment.", true);
        return;
    }
    let live = ps.get_draft_sync_live_input();
    let mut duplicate = false;
    mutate_draft_sync_files(&ps, |items| {
        let new_low = clean_target.to_ascii_lowercase();
        let new_prefix = format!("{new_low}/");
        if items.iter().any(|x| {
            let xl = x.target.to_ascii_lowercase();
            xl == new_low || xl.starts_with(&new_prefix) || new_low.starts_with(&format!("{xl}/"))
        }) {
            duplicate = true;
            return false;
        }
        items.push(PublishDraftSyncItem {
            target: clean_target.clone().into(),
            live,
            file_path: "".into(),
            file_label: "".into(),
            size: "".into(),
            included: false,
        });
        true
    });
    if duplicate {
        set_status(
            ui,
            &format!("Synced file {clean_target:?} duplicates or overlaps an existing entry."),
            true,
        );
    } else {
        ps.set_draft_sync_target_input("".into());
    }
}

fn clear_draft_diagnostics(ps: &PublishState<'_>) {
    ps.set_draft_warnings("".into());
    ps.set_draft_warning_lines(ModelRc::default());
    ps.set_draft_api_note_lines(ModelRc::default());
}

fn draft_sync_files_to_ui(files: &[app::publish::DraftSyncFile]) -> ModelRc<PublishDraftSyncItem> {
    let items: Vec<PublishDraftSyncItem> = files
        .iter()
        .map(|sf| PublishDraftSyncItem {
            target: sf.target.clone().into(),
            live: sf.live,
            file_path: sf.file_path.clone().into(),
            file_label: file_name_label(&sf.file_path).into(),
            size: if sf.file_path.is_empty() {
                "".into()
            } else {
                app::human_size(sf.size).into()
            },
            included: sf.included,
        })
        .collect();
    ModelRc::new(VecModel::from(items))
}

fn populate_edit_draft(ui: &AppWindow, a: PublishAddonItem, updatable_idx: i32) {
    let ps = ui.global::<PublishState>();
    ps.set_draft_selected_addon_index(updatable_idx);
    ps.set_draft_is_update(true);
    populate_edit_draft_fields(&ps, a);
    sync_publish_tag_flags(ui, ps.get_draft_tags().as_str());
    update_publish_draft_validation(ui);
}

pub(super) fn clear_publish_draft(ui: &AppWindow) {
    DRAFT_SYNC_GEN.fetch_add(1, Ordering::SeqCst);
    PUBLISH_ICON_GEN.fetch_add(1, Ordering::SeqCst);
    let ps = ui.global::<PublishState>();
    clear_draft_str_fields(&ps);
    sync_publish_tag_flags(ui, "");
    ps.set_draft_library(false);
    set_publish_icon_preview(ui, None);
    ps.set_draft_sync_files(ModelRc::default());
    ps.set_draft_sync_live_input(true);
    clear_draft_diagnostics(&ps);
    ps.set_draft_ready(false);
    ps.set_draft_selected_addon_index(-1);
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

    let ready = !id.is_empty()
        && id_err.is_empty()
        && !ps.get_draft_name().trim().is_empty()
        && !ver.is_empty()
        && ver_err.is_empty()
        && !path.is_empty()
        && path_err.is_empty()
        && !ps.get_draft_zip().trim().is_empty()
        && ps.get_draft_package_error().is_empty();

    ps.set_draft_id_error(id_err.into());
    ps.set_draft_path_error(path_err.into());
    ps.set_draft_version_error(ver_err.into());
    ps.set_draft_ready(ready);
}

fn set_publish_icon_preview(ui: &AppWindow, bytes: Option<&[u8]>) {
    let ps = ui.global::<PublishState>();
    if let Some(img) = bytes.and_then(markdown::decode_icon).and_then(|img| {
        let rgba = img.to_rgba_cow()?;
        let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&rgba, img.width, img.height);
        Some(slint::Image::from_rgba8(buf))
    }) {
        ps.set_draft_icon_preview(img);
        ps.set_draft_has_icon_preview(true);
    } else {
        ps.set_draft_icon_preview(slint::Image::default());
        ps.set_draft_has_icon_preview(false);
    }
}

fn apply_publish_draft_meta(ui: &AppWindow, m: app::publish::DraftZipMeta) {
    DRAFT_SYNC_GEN.fetch_add(1, Ordering::SeqCst);
    let ps = ui.global::<PublishState>();
    let is_update = ps.get_draft_is_update();
    apply_draft_meta_fields(&ps, &m, is_update);
    sync_publish_tag_flags(ui, ps.get_draft_tags().as_str());

    let cur_icon = ps.get_draft_icon();
    let cur_trimmed = cur_icon.trim();
    if !is_update || cur_trimmed.starts_with("zip:") || (cur_trimmed.is_empty() && !m.icon_path.is_empty()) {
        let preview = (!is_update || !m.icon_path.is_empty())
            .then_some(m.icon_bytes.as_deref())
            .flatten();
        ps.set_draft_icon(m.icon_path.into());
        set_publish_icon_preview(ui, preview);
    }
    ps.set_draft_sync_files(draft_sync_files_to_ui(&m.sync_files));
    ps.set_draft_warnings(m.warnings.join(" • ").into());
    ps.set_draft_warning_lines(str_list_model(m.warnings));
    ps.set_draft_api_note_lines(str_list_model(m.api_notes));
    ps.set_draft_package_error("".into());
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
            let ps = ui.global::<PublishState>();
            if set_field {
                ps.set_draft_zip("".into());
            }
            clear_draft_diagnostics(&ps);
            ps.set_draft_package_error("".into());
            if ps.get_draft_icon().trim().starts_with("zip:") {
                ps.set_draft_icon("".into());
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
                        let ps = ui.global::<PublishState>();
                        clear_draft_diagnostics(&ps);
                        ps.set_draft_package_error("Path must point to an existing addon folder or .zip file.".into());
                        update_publish_draft_validation(&ui);
                    }
                });
                return;
            }
        }
        let api_spec_res = {
            let app = ctx.shared.read_or_recover();
            app.settings.check_aac_api.then(|| app.resolve_aac_api_spec())
        };
        let inspected = match api_spec_res {
            Some(Ok(spec)) => app::publish::inspect_draft_source_with_api(&path, Some(&spec)),
            Some(Err(err)) => app::publish::inspect_draft_source_with_api(&path, None).map(|mut m| {
                m.api_notes
                    .push(format!("[api note] Could not load custom api.lua: {err}"));
                m
            }),
            None => app::publish::inspect_draft_source_with_api(&path, None),
        };
        let seq_ref = ctx.publish_inspect_seq.clone();
        ctx.with_ui(move |ui| {
            if seq_ref.load(Ordering::SeqCst) != seq {
                return;
            }
            let ps = ui.global::<PublishState>();
            if set_field {
                ps.set_draft_zip(cleaned.into());
            }
            match inspected {
                Ok(m) => apply_publish_draft_meta(&ui, m),
                Err(e) => {
                    let msg = format!("{e:#}");
                    clear_draft_diagnostics(&ps);
                    ps.set_draft_package_error(msg.clone().into());
                    update_publish_draft_validation(&ui);
                    set_status(&ui, &msg, true);
                }
            }
        });
    });
}
