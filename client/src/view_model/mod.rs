//! Slint view-model mapping, UI-thread image cache, and responsive grid helpers.

mod images;
mod list;
mod publish;
#[cfg(test)]
mod tests;
mod theme;

pub use images::{cached_slint_image, clear_image_cache, patch_icons};
pub use list::{load_more_list_items, load_prev_list_items, reset_list_pagination};
pub use publish::{apply_publish, PublishViewData};
#[cfg(test)]
pub use theme::hsv_to_rgb;
pub use theme::{
    apply_color_picker_hsv, apply_theme, clear_color_wheel_cache, color_wheel_image, parse_color, rgb_to_hsv,
    sync_custom_theme_input_slot, sync_custom_theme_inputs,
};

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api, app, markdown, settings, AddonDetails, AppWindow, ChangelogItem, ListItem, MarkdownBlock, SettingsState,
    SidebarSourceItem, SourceItem, UpdatePreviewItem,
};

use images::{set_icon_slots, IconSlot};
use list::{build_list_items, sync_list_items, sync_vec_model};

const README_PREVIEW_MAX_BLOCKS: usize = 8;

thread_local! {
    /// Memoized parsed Markdown blocks for `app_update_notes` so repeated `apply()` calls avoid re-parsing.
    static APP_UPDATE_NOTES_CACHE: RefCell<(String, ModelRc<MarkdownBlock>)> =
        RefCell::new((String::new(), ModelRc::default()));
}

pub(super) fn clear_app_update_notes_cache() {
    APP_UPDATE_NOTES_CACHE.with(|c| *c.borrow_mut() = (String::new(), ModelRc::default()));
}

fn cached_app_update_notes_blocks(raw: &str) -> ModelRc<MarkdownBlock> {
    APP_UPDATE_NOTES_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.0 == raw {
            return cache.1.clone();
        }
        let blocks = markdown_text_blocks(raw);
        cache.0 = raw.to_string();
        cache.1 = blocks.clone();
        blocks
    })
}

/// Responsive grid column count for the given logical window width and sidebar state.
pub fn grid_columns_for_width(logical_window_width: f32, sidebar_open: bool) -> usize {
    let content = logical_window_width - if sidebar_open { 224.0 } else { 0.0 };
    if content >= 1340.0 {
        4
    } else if content >= 980.0 {
        3
    } else if content >= 640.0 {
        2
    } else {
        1
    }
}

/// Computes the responsive grid column count for the current live window size.
pub fn window_grid_columns(ui: &AppWindow, sidebar_override: Option<bool>) -> usize {
    let scale = ui.window().scale_factor().max(0.5);
    let phys_w = ui.window().size().width;
    let logical_w = if phys_w > 0 { phys_w as f32 / scale } else { 1120.0 };
    let sidebar = sidebar_override.unwrap_or_else(|| ui.get_sidebar_open());
    grid_columns_for_width(logical_w, sidebar)
}

/// Parses plain Markdown text (excluding remote images) into Slint [`MarkdownBlock`] rows.
pub fn markdown_text_blocks(raw: &str) -> ModelRc<MarkdownBlock> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ModelRc::default();
    }
    let blocks: Vec<MarkdownBlock> = markdown::parse(trimmed)
        .into_iter()
        .filter(|b| b.kind != "image")
        .map(|b| MarkdownBlock {
            kind: b.kind.into(),
            text: b.text.into(),
            prefix: b.prefix.into(),
            indent: b.indent,
            image: slint::Image::default(),
            has_image: false,
            image_loading: false,
            image_width: 0,
            image_height: 0,
        })
        .collect();
    if blocks.is_empty() {
        ModelRc::default()
    } else {
        ModelRc::from(Rc::new(VecModel::from(blocks)))
    }
}

pub fn sync_update_preview_ui(ui: &AppWindow, entries: &[(app::PendingUpdate, bool)]) {
    let mut selected_count = 0usize;
    let mut selected_bytes = 0u64;
    let items: Vec<UpdatePreviewItem> = entries
        .iter()
        .map(|(u, selected)| {
            if *selected {
                selected_count += 1;
                selected_bytes = selected_bytes.saturating_add(u.size);
            }
            UpdatePreviewItem {
                id: u.id.clone().into(),
                name: u.name.clone().into(),
                source_name: u.source_name.clone().into(),
                old_version: u.old_version.clone().into(),
                new_version: u.new_version.clone().into(),
                size: if u.size > 0 {
                    app::human_size(u.size).into()
                } else {
                    "".into()
                },
                summary: u.summary.clone().into(),
                release_notes: u.release_notes.clone().into(),
                release_notes_blocks: markdown_text_blocks(&u.release_notes),
                selected: *selected,
            }
        })
        .collect();
    ui.set_update_preview_items(ModelRc::from(Rc::new(VecModel::from(items))));
    ui.set_update_preview_selected_count(selected_count as i32);
    ui.set_update_preview_total_size(if selected_bytes > 0 {
        app::human_size(selected_bytes).into()
    } else {
        "".into()
    });
}

#[inline]
fn set_str_if_changed(current: SharedString, next: &str, set: impl FnOnce(SharedString)) {
    if current.as_str() != next {
        set(next.into());
    }
}

#[inline]
fn set_bool_if_changed(current: bool, next: bool, set: impl FnOnce(bool)) {
    if current != next {
        set(next);
    }
}

#[inline]
fn set_i32_if_changed(current: i32, next: i32, set: impl FnOnce(i32)) {
    if current != next {
        set(next);
    }
}

fn update_preview_totals(ui: &AppWindow, entries: &[(app::PendingUpdate, bool)]) {
    let mut selected_count = 0usize;
    let mut selected_bytes = 0u64;
    for (u, selected) in entries {
        if *selected {
            selected_count += 1;
            selected_bytes = selected_bytes.saturating_add(u.size);
        }
    }
    ui.set_update_preview_selected_count(selected_count as i32);
    ui.set_update_preview_total_size(if selected_bytes > 0 {
        app::human_size(selected_bytes).into()
    } else {
        "".into()
    });
}

/// Flips `selected` on one row of the Update Preview `VecModel` in place without re-parsing Markdown.
pub fn toggle_update_preview_row(ui: &AppWindow, index: usize, selected: bool, entries: &[(app::PendingUpdate, bool)]) {
    use slint::Model;
    let model = ui.get_update_preview_items();
    if let Some(vm) = model.as_any().downcast_ref::<VecModel<UpdatePreviewItem>>() {
        if let Some(mut row) = vm.row_data(index) {
            if row.selected != selected {
                row.selected = selected;
                vm.set_row_data(index, row);
            }
            update_preview_totals(ui, entries);
            return;
        }
    }
    sync_update_preview_ui(ui, entries);
}

/// Updates `selected` on all rows of the Update Preview `VecModel` in place without re-parsing Markdown.
pub fn select_all_update_preview_rows(ui: &AppWindow, selected: bool, entries: &[(app::PendingUpdate, bool)]) {
    use slint::Model;
    let model = ui.get_update_preview_items();
    if let Some(vm) = model.as_any().downcast_ref::<VecModel<UpdatePreviewItem>>() {
        if vm.row_count() == entries.len() {
            for i in 0..vm.row_count() {
                if let Some(mut row) = vm.row_data(i) {
                    if row.selected != selected {
                        row.selected = selected;
                        vm.set_row_data(i, row);
                    }
                }
            }
            update_preview_totals(ui, entries);
            return;
        }
    }
    sync_update_preview_ui(ui, entries);
}

pub fn set_status(ui: &AppWindow, text: &str, is_error: bool) {
    ui.set_status(text.into());
    ui.set_status_is_error(is_error);
}

pub fn apply_changelog(ui: &AppWindow, repo_url: &str, releases: &[api::ChangelogRelease], current_version: &str) {
    let mut marked_latest = false;
    let items: Vec<ChangelogItem> = releases
        .iter()
        .map(|r| {
            let clean_tag = r.tag.trim_start_matches(['v', 'V']);
            let is_current = clean_tag.eq_ignore_ascii_case(current_version.trim_start_matches(['v', 'V']));
            let is_latest = if !r.prerelease && !marked_latest {
                marked_latest = true;
                true
            } else {
                false
            };
            ChangelogItem {
                tag: r.tag.clone().into(),
                title: r.title.clone().into(),
                date: r.date.clone().into(),
                url: r.url.clone().into(),
                is_current,
                is_latest,
                prerelease: r.prerelease,
                blocks: markdown_text_blocks(&r.body),
            }
        })
        .collect();
    let ss = ui.global::<SettingsState>();
    ss.set_changelog_repo_url(repo_url.into());
    ss.set_changelog_items(ModelRc::from(Rc::new(VecModel::from(items))));
    ss.set_changelog_loading(false);
    ss.set_changelog_error("".into());
}

pub fn init_static_models(ui: &AppWindow) {
    let sort_names: Vec<SharedString> = settings::SortBy::ALL.iter().map(|s| s.label().into()).collect();
    ui.set_sort_names(ModelRc::from(Rc::new(VecModel::from(sort_names))));
}

pub fn apply(ui: &AppWindow, s: app::Snapshot, grid_columns: usize, signing_in: &HashSet<String>) {
    let ss = ui.global::<SettingsState>();
    if !ss.get_color_picker_open() {
        apply_theme(ui, s.theme, &s.custom_theme, &s.accent);
    }
    set_str_if_changed(ss.get_theme_preset(), s.theme.key(), |v| ss.set_theme_preset(v));
    set_str_if_changed(ss.get_theme_export_code(), &s.theme_export_code, |v| {
        ss.set_theme_export_code(v)
    });
    set_str_if_changed(ss.get_saved_install_dir(), &s.install_dir, |v| {
        ss.set_saved_install_dir(v)
    });
    set_str_if_changed(ss.get_saved_accent(), &s.accent, |v| ss.set_saved_accent(v));
    set_str_if_changed(ss.get_saved_self_update_url(), &s.self_update_url, |v| {
        ss.set_saved_self_update_url(v)
    });
    set_str_if_changed(ss.get_saved_self_update_key(), &s.self_update_key, |v| {
        ss.set_saved_self_update_key(v)
    });
    set_bool_if_changed(ss.get_allow_http(), s.allow_http, |v| ss.set_allow_http(v));
    set_bool_if_changed(ss.get_allow_unsigned(), s.allow_unsigned, |v| ss.set_allow_unsigned(v));
    set_bool_if_changed(ss.get_check_aac_api(), s.check_aac_api, |v| ss.set_check_aac_api(v));
    set_str_if_changed(ss.get_aac_api_spec_path(), &s.aac_api_spec_path, |v| {
        ss.set_aac_api_spec_path(v)
    });
    set_str_if_changed(ss.get_aac_api_spec_status(), &s.aac_api_spec_status, |v| {
        ss.set_aac_api_spec_status(v)
    });
    set_bool_if_changed(ss.get_use_gpu(), s.renderer == settings::Renderer::OpenGl, |v| {
        ss.set_use_gpu(v)
    });
    set_bool_if_changed(ss.get_installed_first(), s.installed_first, |v| {
        ss.set_installed_first(v)
    });
    let sort_idx = settings::SortBy::ALL.iter().position(|x| *x == s.sort).unwrap_or(0) as i32;
    set_i32_if_changed(ui.get_sort_index(), sort_idx, |v| ui.set_sort_index(v));
    set_bool_if_changed(ui.get_sort_descending(), s.descending, |v| ui.set_sort_descending(v));
    set_bool_if_changed(ui.get_installed_first(), s.installed_first, |v| {
        ui.set_installed_first(v)
    });
    set_bool_if_changed(ui.get_grid_view(), s.view_mode == settings::ViewMode::Grid, |v| {
        ui.set_grid_view(v)
    });
    set_bool_if_changed(ui.get_sidebar_open(), s.sidebar_open, |v| ui.set_sidebar_open(v));
    set_str_if_changed(ui.get_selected_source(), &s.selected_source, |v| {
        ui.set_selected_source(v)
    });
    let selected_source_name = s
        .sidebar_sources
        .iter()
        .find(|it| it.selected)
        .map(|it| it.name.as_str())
        .unwrap_or("");
    set_str_if_changed(ui.get_selected_source_name(), selected_source_name, |v| {
        ui.set_selected_source_name(v)
    });
    let mut icon_slots: HashMap<markdown::ImageSource, Vec<IconSlot>> = HashMap::new();
    let mut source_url_to_icon_src: HashMap<String, markdown::ImageSource> = HashMap::new();
    let mut seen_server_header = false;
    let mut seen_local_header = false;
    let sidebar_items: Vec<SidebarSourceItem> = s
        .sidebar_sources
        .into_iter()
        .enumerate()
        .map(|(idx, it)| {
            if let Some(src) = it.icon_source {
                source_url_to_icon_src.insert(it.key.clone(), src.clone());
                icon_slots.entry(src).or_default().push(IconSlot::SidebarSource(idx));
            }
            let group_header = if it.kind == "server" && !seen_server_header {
                seen_server_header = true;
                "SERVERS"
            } else if matches!(it.kind, "github" | "local" | "other") && !seen_local_header {
                seen_local_header = true;
                "LOCAL & DIRECT"
            } else {
                ""
            };
            let (icon, has_icon) = match &it.icon {
                Some(img) => (cached_slint_image(img), true),
                None => (slint::Image::default(), false),
            };
            SidebarSourceItem {
                key: it.key.into(),
                name: it.name.into(),
                kind: it.kind.into(),
                initial: it.initial.into(),
                icon,
                has_icon,
                is_classic: it.is_classic,
                count: it.count as i32,
                updates: it.updates as i32,
                status_tone: it.status_tone.into(),
                selected: it.selected,
                group_header: group_header.into(),
            }
        })
        .collect();
    sync_vec_model(
        ui.get_sidebar_sources(),
        sidebar_items,
        |a, b| a == b,
        |m| ui.set_sidebar_sources(m),
    );
    set_i32_if_changed(ui.get_filter_index(), s.filter.index(), |v| ui.set_filter_index(v));
    set_i32_if_changed(ui.get_count_all(), s.filter_counts.all as i32, |v| ui.set_count_all(v));
    set_i32_if_changed(ui.get_count_installed(), s.filter_counts.installed as i32, |v| {
        ui.set_count_installed(v)
    });
    set_i32_if_changed(ui.get_count_updates(), s.filter_counts.updates as i32, |v| {
        ui.set_count_updates(v)
    });
    set_i32_if_changed(ui.get_count_disabled(), s.filter_counts.disabled as i32, |v| {
        ui.set_count_disabled(v)
    });
    set_i32_if_changed(ui.get_count_warnings(), s.filter_counts.warnings as i32, |v| {
        ui.set_count_warnings(v)
    });
    set_i32_if_changed(ui.get_pending_update_count(), s.pending_update_count as i32, |v| {
        ui.set_pending_update_count(v)
    });
    set_bool_if_changed(ss.get_autostart_supported(), s.autostart_supported, |v| {
        ss.set_autostart_supported(v)
    });
    set_bool_if_changed(ss.get_autostart_enabled(), s.autostart_enabled, |v| {
        ss.set_autostart_enabled(v)
    });
    set_bool_if_changed(ui.get_show_autostart_prompt(), s.show_autostart_prompt, |v| {
        ui.set_show_autostart_prompt(v)
    });
    set_str_if_changed(ui.get_last_refreshed_label(), &s.last_refreshed_label, |v| {
        ui.set_last_refreshed_label(v)
    });
    set_bool_if_changed(ui.get_has_sources(), !s.sources.is_empty(), |v| ui.set_has_sources(v));
    set_bool_if_changed(
        ss.get_has_classic_catalog(),
        s.sources.iter().any(|src| src.url == api::CLASSIC_CATALOG_URL),
        |v| ss.set_has_classic_catalog(v),
    );
    set_i32_if_changed(ui.get_addon_count(), s.shown_addon_count as i32, |v| {
        ui.set_addon_count(v)
    });
    set_i32_if_changed(ui.get_total_addon_count(), s.total_addon_count as i32, |v| {
        ui.set_total_addon_count(v)
    });
    let active_tags: HashSet<String> = s
        .query
        .split_whitespace()
        .filter_map(|tok| tok.strip_prefix('#'))
        .map(str::to_lowercase)
        .filter(|t| !t.is_empty())
        .collect();
    let expanded_before = ui.get_expanded_key().to_string();
    let full_readme_dialog_blocks = if ui.get_show_readme() {
        let open_key = ui.get_readme_dialog_key().to_string();
        s.items.iter().find_map(|it| match it {
            app::Item::Addon(r) if list::matches_card_key(&open_key, &r.source_url, &r.id) => {
                Some(readme_blocks_model(&r.details.readme_blocks, usize::MAX))
            }
            _ => None,
        })
    } else {
        None
    };
    let mut expanded_details: Option<AddonDetails> = None;
    let items: Vec<ListItem> = build_list_items(
        s.items,
        s.view_mode,
        grid_columns,
        signing_in,
        &expanded_before,
        &active_tags,
        &mut icon_slots,
        &mut expanded_details,
    );
    if let Some(blocks) = full_readme_dialog_blocks {
        ui.set_readme_dialog_blocks(blocks);
    }
    if !expanded_before.is_empty() && expanded_details.is_none() {
        ui.set_expanded_key("".into());
        ui.set_expanded_row_y(-1.0);
        ui.set_expanded_base_viewport_h(0.0);
    }
    ui.set_expanded_details(expanded_details.unwrap_or_default());
    sync_list_items(ui, items);
    let mut total_pending_reviews: usize = 0;
    let sources: Vec<SourceItem> = s
        .sources
        .iter()
        .enumerate()
        .map(|(idx, src)| {
            if let Some(icon_src) = source_url_to_icon_src.get(&src.url) {
                icon_slots
                    .entry(icon_src.clone())
                    .or_default()
                    .push(IconSlot::SettingsSource(idx));
            }
            let auth = s.source_auth.get(&src.url);
            let auth_status = auth.and_then(|a| a.status.as_deref()).unwrap_or_else(|| {
                if auth.is_some_and(|a| a.user.is_some()) {
                    "ok"
                } else {
                    ""
                }
            });
            let is_reviewer = auth.is_some_and(|a| a.is_reviewer);
            let pending_reviews = if is_reviewer {
                auth.map_or(0, |a| a.pending_reviews)
            } else {
                0
            };
            total_pending_reviews = total_pending_reviews.saturating_add(pending_reviews);
            let initial: String = src
                .name
                .chars()
                .find(|c| c.is_alphanumeric())
                .unwrap_or('?')
                .to_uppercase()
                .collect();
            let (icon, has_icon) = match s.source_icons.get(&src.url) {
                Some(img) => (cached_slint_image(img), true),
                None => (slint::Image::default(), false),
            };
            SourceItem {
                name: src.name.clone().into(),
                url: src.url.clone().into(),
                key: src.key.clone().unwrap_or_default().into(),
                kind: src.kind.key().into(),
                initial: initial.into(),
                icon,
                has_icon,
                insecure: !src.url.to_ascii_lowercase().starts_with("https://"),
                auth_enabled: auth.is_some_and(|a| a.enabled),
                auth_user: auth
                    .and_then(|a| a.user.as_ref())
                    .map(|u| u.username.clone())
                    .unwrap_or_default()
                    .into(),
                auth_status: auth_status.into(),
                signing_in: signing_in.contains(&src.url),
                publish_enabled: auth.is_some_and(|a| a.publish_enabled),
                is_reviewer,
                pending_reviews: pending_reviews.min(i32::MAX as usize) as i32,
                auto_update: src.auto_update,
            }
        })
        .collect();
    sync_vec_model(ui.get_sources(), sources, |a, b| a == b, |m| ui.set_sources(m));
    set_icon_slots(icon_slots);
    set_i32_if_changed(
        ui.get_total_pending_reviews(),
        total_pending_reviews.min(i32::MAX as usize) as i32,
        |v| ui.set_total_pending_reviews(v),
    );
    set_bool_if_changed(ui.get_busy(), s.busy, |v| ui.set_busy(v));
    set_str_if_changed(ss.get_settings_path(), &s.settings_path, |v| ss.set_settings_path(v));
    set_bool_if_changed(ss.get_auto_detect_install_dir(), s.auto_detect_install_dir, |v| {
        ss.set_auto_detect_install_dir(v)
    });
    set_bool_if_changed(ss.get_auto_update(), s.auto_update, |v| ss.set_auto_update(v));
    set_i32_if_changed(ss.get_update_interval(), s.update_interval_minutes as i32, |v| {
        ss.set_update_interval(v)
    });
    set_bool_if_changed(ss.get_tray_notifications(), s.tray_notifications, |v| {
        ss.set_tray_notifications(v)
    });
    set_str_if_changed(ss.get_app_version(), &s.app_version, |v| ss.set_app_version(v));
    set_bool_if_changed(ss.get_self_update_enabled(), s.self_update_enabled, |v| {
        ss.set_self_update_enabled(v)
    });
    set_str_if_changed(ss.get_app_update_pinned_key(), &s.self_update_key, |v| {
        ss.set_app_update_pinned_key(v)
    });
    set_bool_if_changed(ss.get_app_update_key_locked(), s.app_update_key_locked, |v| {
        ss.set_app_update_key_locked(v)
    });
    set_str_if_changed(ss.get_app_update_status(), &s.app_update_status, |v| {
        ss.set_app_update_status(v)
    });
    set_str_if_changed(ss.get_app_update_version(), &s.app_update_version, |v| {
        ss.set_app_update_version(v)
    });
    if ss.get_app_update_notes().as_str() != s.app_update_notes.as_str() {
        ss.set_app_update_notes_blocks(cached_app_update_notes_blocks(&s.app_update_notes));
        ss.set_app_update_notes(s.app_update_notes.into());
    }
    set_bool_if_changed(ss.get_app_update_banner(), s.app_update_banner, |v| {
        ss.set_app_update_banner(v)
    });
    if let Some(prompt) = s.bundled_prompt {
        ui.set_bundled_prompt_path(prompt.path.into());
        ui.set_bundled_prompt_items(ModelRc::from(Rc::new(VecModel::from(
            prompt.items.into_iter().map(SharedString::from).collect::<Vec<_>>(),
        ))));
        ui.set_show_bundled_prompt(true);
    } else {
        ui.set_show_bundled_prompt(false);
    }
}

pub fn readme_blocks_model(blocks: &[app::ReadmeBlock], limit: usize) -> ModelRc<MarkdownBlock> {
    if blocks.is_empty() || limit == 0 {
        return ModelRc::default();
    }
    ModelRc::from(Rc::new(VecModel::from(
        blocks
            .iter()
            .take(limit)
            .map(|b| {
                let (image, has_image, image_width, image_height) = match &b.image {
                    Some(img) => {
                        let slint_img = cached_slint_image(img);
                        let sz = slint_img.size();
                        if sz.width > 0 && sz.height > 0 {
                            (slint_img, true, img.width as i32, img.height as i32)
                        } else {
                            (slint::Image::default(), false, 0, 0)
                        }
                    }
                    None => (slint::Image::default(), false, 0, 0),
                };
                MarkdownBlock {
                    kind: b.kind.into(),
                    text: b.text.as_str().into(),
                    prefix: b.prefix.as_str().into(),
                    indent: b.indent,
                    image,
                    has_image,
                    image_loading: b.image_loading,
                    image_width,
                    image_height,
                }
            })
            .collect::<Vec<_>>(),
    )))
}
