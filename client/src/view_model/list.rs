//! Addon list-item assembly, expanded-details mapping, and incremental VecModel diffing.

use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

use slint::{ModelRc, SharedString, VecModel};

use crate::{app, markdown, settings, AddonDetails, AddonRow, AppWindow, Fact, FileEntry, ListItem};

use super::images::{cached_slint_image, IconSlot};
use super::{markdown_text_blocks, readme_blocks_model, README_PREVIEW_MAX_BLOCKS};

fn model_eq<T, F>(a: &ModelRc<T>, b: &ModelRc<T>, eq: F) -> bool
where
    T: 'static,
    F: Fn(&T, &T) -> bool,
{
    use slint::Model;
    if a.row_count() != b.row_count() {
        return false;
    }
    (0..a.row_count()).all(|i| match (a.row_data(i), b.row_data(i)) {
        (Some(x), Some(y)) => eq(&x, &y),
        _ => false,
    })
}

fn addon_row_eq(a: &AddonRow, b: &AddonRow) -> bool {
    a.source_url == b.source_url
        && a.id == b.id
        && a.name == b.name
        && a.alias == b.alias
        && a.author == b.author
        && a.description == b.description
        && a.warning == b.warning
        && a.library == b.library
        && a.initial == b.initial
        && a.has_icon == b.has_icon
        && a.icon == b.icon
        && a.version == b.version
        && a.status == b.status
        && a.tone == b.tone
        && a.unsigned == b.unsigned
        && a.restricted == b.restricted
        && a.disabled == b.disabled
        && a.has_live_sync == b.has_live_sync
        && a.dependents_warning == b.dependents_warning
        && a.metrics == b.metrics
        && a.has_rating == b.has_rating
        && a.note == b.note
        && a.action == b.action
        && a.installed == b.installed
        && model_eq(&a.tags, &b.tags, |x, y| x == y)
        && model_eq(&a.tag_active, &b.tag_active, |x, y| x == y)
}

fn list_item_eq(a: &ListItem, b: &ListItem) -> bool {
    a.kind == b.kind
        && a.title == b.title
        && a.detail == b.detail
        && a.error == b.error
        && a.collapsed == b.collapsed
        && a.key == b.key
        && a.section == b.section
        && a.address == b.address
        && a.insecure == b.insecure
        && a.auth_enabled == b.auth_enabled
        && a.auth_required == b.auth_required
        && a.auth_user == b.auth_user
        && a.auth_status == b.auth_status
        && a.signing_in == b.signing_in
        && a.count == b.count
        && a.installed == b.installed
        && a.updates == b.updates
        && a.key_mismatch_count == b.key_mismatch_count
        && a.initial == b.initial
        && a.has_source_icon == b.has_source_icon
        && a.source_icon == b.source_icon
        && a.is_classic == b.is_classic
        && a.section_has_body == b.section_has_body
        && a.section_first == b.section_first
        && a.section_last == b.section_last
        && a.grid_cols == b.grid_cols
        && addon_row_eq(&a.addon, &b.addon)
        && model_eq(&a.grid_cards, &b.grid_cards, addon_row_eq)
}

/// Patches an existing `VecModel<T>` in place so unchanged rows/inputs are not torn down.
pub(super) fn sync_vec_model<T: Clone + 'static>(
    existing: ModelRc<T>,
    items: Vec<T>,
    eq: impl Fn(&T, &T) -> bool,
    set_new: impl FnOnce(ModelRc<T>),
) {
    use slint::Model;
    if let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<T>>() {
        let old_len = vec_model.row_count();
        let new_len = items.len();
        let common = old_len.min(new_len);
        let mut iter = items.into_iter();
        for i in 0..common {
            if let Some(new_item) = iter.next() {
                let unchanged = vec_model.row_data(i).is_some_and(|old_item| eq(&old_item, &new_item));
                if !unchanged {
                    vec_model.set_row_data(i, new_item);
                }
            }
        }
        for new_item in iter {
            vec_model.push(new_item);
        }
        for _ in new_len..old_len {
            let last = vec_model.row_count() - 1;
            vec_model.remove(last);
        }
    } else {
        set_new(ModelRc::from(Rc::new(VecModel::from(items))));
    }
}

/// Patches the existing `VecModel<ListItem>` in place so unchanged rows are not torn down.
pub(super) fn sync_list_items(ui: &AppWindow, items: Vec<ListItem>) {
    sync_vec_model(ui.get_items(), items, list_item_eq, |m| ui.set_items(m));
}

pub(super) fn empty_list_item() -> ListItem {
    ListItem {
        kind: "".into(),
        title: "".into(),
        detail: "".into(),
        error: false,
        collapsed: false,
        key: "".into(),
        section: "".into(),
        address: "".into(),
        insecure: false,
        auth_enabled: false,
        auth_required: false,
        auth_user: "".into(),
        auth_status: "".into(),
        signing_in: false,
        count: 0,
        installed: 0,
        updates: 0,
        key_mismatch_count: 0,
        initial: "".into(),
        source_icon: slint::Image::default(),
        has_source_icon: false,
        is_classic: false,
        section_has_body: false,
        section_first: false,
        section_last: false,
        grid_cols: 0,
        addon: AddonRow::default(),
        grid_cards: ModelRc::default(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_list_items(
    items: Vec<app::Item>,
    view_mode: settings::ViewMode,
    grid_columns: usize,
    signing_in: &HashSet<String>,
    expanded_key: &str,
    active_tags: &HashSet<String>,
    icon_slots: &mut HashMap<markdown::ImageSource, Vec<IconSlot>>,
    expanded_details: &mut Option<AddonDetails>,
) -> Vec<ListItem> {
    let cols = grid_columns.clamp(1, 4);
    let mut out = Vec::with_capacity(items.len());
    let mut iter = items.into_iter().peekable();
    while let Some(item) = iter.next() {
        match item {
            app::Item::Addon(first) if view_mode == settings::ViewMode::Grid => {
                let row_idx = out.len();
                let mut cards = Vec::with_capacity(cols);
                let mut expanded_card: Option<AddonRow> = None;
                let mut grid_rows = Vec::with_capacity(cols);
                grid_rows.push(*first);
                while grid_rows.len() < cols && matches!(iter.peek(), Some(app::Item::Addon(_))) {
                    if let Some(app::Item::Addon(next)) = iter.next() {
                        grid_rows.push(*next);
                    }
                }
                for (col_idx, r) in grid_rows.into_iter().enumerate() {
                    if let Some(src) = r.icon_source.clone() {
                        icon_slots
                            .entry(src)
                            .or_default()
                            .push(IconSlot::GridCard(row_idx, col_idx));
                    }
                    let is_exp = !expanded_key.is_empty() && format!("{}|{}", r.source_url, r.id) == expanded_key;
                    let row = addon_row(r, expanded_key, active_tags, expanded_details);
                    if is_exp {
                        expanded_card = Some(row.clone());
                    }
                    cards.push(row);
                }
                out.push(ListItem {
                    kind: "addon-grid-row".into(),
                    grid_cols: cols as i32,
                    grid_cards: ModelRc::from(Rc::new(VecModel::from(cards))),
                    ..empty_list_item()
                });
                if let Some(card) = expanded_card {
                    out.push(ListItem {
                        kind: "addon-details".into(),
                        grid_cols: 1, // grid drawer mode (show header + close button)
                        addon: card,
                        ..empty_list_item()
                    });
                }
            }
            app::Item::Source(h) => {
                let row_idx = out.len();
                if let Some(src) = h.icon_source.clone() {
                    icon_slots.entry(src).or_default().push(IconSlot::ListSource(row_idx));
                }
                let needs_signin_card =
                    !h.collapsed && h.auth_enabled && h.auth_required && h.auth_user.is_empty() && h.count == 0;
                let heading_item = source_heading_item(*h, signing_in);
                if needs_signin_card {
                    let card = ListItem {
                        kind: "discord-signin".into(),
                        title: heading_item.title.clone(),
                        key: heading_item.key.clone(),
                        signing_in: heading_item.signing_in,
                        ..empty_list_item()
                    };
                    out.push(heading_item);
                    out.push(card);
                } else {
                    out.push(heading_item);
                }
            }
            app::Item::Addon(r) => {
                let row_idx = out.len();
                if let Some(src) = r.icon_source.clone() {
                    icon_slots.entry(src).or_default().push(IconSlot::ListAddon(row_idx));
                }
                let is_exp = !expanded_key.is_empty() && format!("{}|{}", r.source_url, r.id) == expanded_key;
                let item = list_item(
                    app::Item::Addon(r),
                    signing_in,
                    expanded_key,
                    active_tags,
                    expanded_details,
                );
                let expanded_addon = is_exp.then(|| item.addon.clone());
                out.push(item);
                if let Some(addon) = expanded_addon {
                    out.push(ListItem {
                        kind: "addon-details".into(),
                        grid_cols: 0, // inline list mode
                        addon,
                        ..empty_list_item()
                    });
                }
            }
            other => out.push(list_item(
                other,
                signing_in,
                expanded_key,
                active_tags,
                expanded_details,
            )),
        }
    }
    // Mark section panel boundaries so each source heading and its rows render
    // as one continuous grouped panel in the virtualized ListView.
    let len = out.len();
    for i in 0..len {
        let is_source = out[i].kind == "source";
        let next_is_child = i + 1 < len && out[i + 1].kind != "source";
        if is_source {
            out[i].section_has_body = next_is_child;
        } else {
            out[i].section_first = i > 0 && (out[i - 1].kind == "source" || out[i - 1].kind == "tag");
            out[i].section_last = !next_is_child;
        }
    }
    out
}

fn compact_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

/// 1–2 char fallback icon monogram (first 2 letters, else 1–2 alphanumerics, else `"?"`).
pub(super) fn addon_monogram(name: &str) -> String {
    let letters: Vec<char> = name.chars().filter(|c| c.is_alphabetic()).take(2).collect();
    let chosen: Vec<char> = if letters.len() >= 2 {
        letters
    } else {
        let alnum: Vec<char> = name.chars().filter(|c| c.is_alphanumeric()).take(2).collect();
        if !alnum.is_empty() {
            alnum
        } else {
            return "?".into();
        }
    };
    chosen.into_iter().flat_map(char::to_uppercase).take(2).collect()
}

pub(super) fn format_compact_metrics(like_percentage: Option<u8>, downloads: u64) -> String {
    match (like_percentage, downloads > 0) {
        (Some(pct), true) => format!("{pct}% · {}", compact_count(downloads)),
        (Some(pct), false) => format!("{pct}%"),
        (None, true) => compact_count(downloads),
        (None, false) => String::new(),
    }
}

fn build_addon_details(details: app::Details, folder_path: String) -> AddonDetails {
    let release_notes_blocks = markdown_text_blocks(&details.release_notes);
    let readme_total_blocks = details.readme_blocks.len() as i32;
    let readme_blocks = readme_blocks_model(&details.readme_blocks, README_PREVIEW_MAX_BLOCKS);
    AddonDetails {
        long_description: details.long_description.into(),
        release_notes_blocks,
        release_notes: details.release_notes.into(),
        readme_blocks,
        readme_total_blocks,
        readme_loading: details.readme_loading,
        readme_source: details.readme_source.into(),
        folder_path: folder_path.into(),
        facts: if details.facts.is_empty() {
            ModelRc::default()
        } else {
            ModelRc::from(Rc::new(VecModel::from(
                details
                    .facts
                    .into_iter()
                    .map(|f| Fact {
                        label: f.label.into(),
                        value: f.value.into(),
                        link: f.link.unwrap_or_default().into(),
                    })
                    .collect::<Vec<_>>(),
            )))
        },
        files: if details.files.is_empty() {
            ModelRc::default()
        } else {
            ModelRc::from(Rc::new(VecModel::from(
                details
                    .files
                    .into_iter()
                    .map(|f| FileEntry {
                        path: f.path.into(),
                        syncable: f.syncable,
                        sync_enabled: f.sync_enabled,
                        live: f.live,
                    })
                    .collect::<Vec<_>>(),
            )))
        },
    }
}

/// Converts one [`app::Row`] into a compact Slint [`AddonRow`], populating `expanded_details`
/// only for the single currently expanded card and pre-slicing collapsed tags to the visible set.
fn addon_row(
    r: app::Row,
    expanded_key: &str,
    active_tags: &HashSet<String>,
    expanded_details: &mut Option<AddonDetails>,
) -> AddonRow {
    let (icon, has_icon) = match &r.icon {
        Some(img) => (cached_slint_image(img), true),
        None => (slint::Image::default(), false),
    };
    let dependents_warning = if r.dependents.is_empty() {
        String::new()
    } else {
        format!("Required by {}. Delete anyway?", r.dependents.join(", "))
    };
    let metrics = format_compact_metrics(r.like_percentage, r.downloads);
    let initial = addon_monogram(&r.name);
    let is_expanded = !expanded_key.is_empty()
        && expanded_key.len() == r.source_url.len() + 1 + r.id.len()
        && expanded_key.starts_with(&r.source_url)
        && expanded_key.as_bytes()[r.source_url.len()] == b'|'
        && expanded_key[r.source_url.len() + 1..] == r.id;
    if is_expanded {
        *expanded_details = Some(build_addon_details(r.details, r.folder_path));
    }
    let (tags, tag_active) = if r.tags.is_empty() {
        (ModelRc::default(), ModelRc::default())
    } else {
        let mut visible_tags: Vec<SharedString> = Vec::with_capacity(if is_expanded { r.tags.len() } else { 2 });
        let mut visible_active: Vec<bool> = Vec::with_capacity(if is_expanded { r.tags.len() } else { 2 });
        for (ti, tag) in r.tags.into_iter().enumerate() {
            let active = !active_tags.is_empty() && active_tags.contains(&tag.to_lowercase());
            if is_expanded || ti < 2 || active {
                visible_tags.push(tag.into());
                visible_active.push(active);
            }
        }
        if visible_tags.is_empty() {
            (ModelRc::default(), ModelRc::default())
        } else {
            (
                ModelRc::from(Rc::new(VecModel::from(visible_tags))),
                ModelRc::from(Rc::new(VecModel::from(visible_active))),
            )
        }
    };
    AddonRow {
        source_url: r.source_url.into(),
        id: r.id.into(),
        name: r.name.into(),
        alias: r.alias.into(),
        author: r.author.into(),
        description: r.description.into(),
        tag_active,
        tags,
        warning: r.warning.into(),
        library: r.library,
        initial: initial.into(),
        icon,
        has_icon,
        version: r.version.into(),
        status: r.status.into(),
        tone: match r.tone {
            app::Tone::Ok => "ok",
            app::Tone::Attention => "attention",
            app::Tone::Error => "error",
            app::Tone::Muted => "muted",
        }
        .into(),
        unsigned: r.unsigned,
        restricted: r.restricted,
        disabled: r.disabled,
        has_live_sync: r.has_live_sync,
        dependents_warning: dependents_warning.into(),
        metrics: metrics.into(),
        has_rating: r.like_percentage.is_some(),
        note: r.note.into(),
        action: r.action.into(),
        installed: r.installed,
    }
}

fn source_heading_item(h: app::SourceHeading, signing_in: &HashSet<String>) -> ListItem {
    let is_signing_in = signing_in.contains(&h.key);
    let (source_icon, has_source_icon) = match &h.icon {
        Some(img) => (cached_slint_image(img), true),
        None => (slint::Image::default(), false),
    };
    ListItem {
        kind: "source".into(),
        section: match h.key.as_str() {
            app::DASHBOARD_KEY => "dashboard",
            app::LOCAL_SECTION | app::DETECTED_SECTION => "local",
            app::GITHUB_SECTION => "github",
            app::OTHER_SECTION => "other",
            _ => "server",
        }
        .into(),
        initial: h
            .name
            .chars()
            .find(|c| c.is_alphanumeric())
            .unwrap_or('?')
            .to_uppercase()
            .collect::<String>()
            .into(),
        source_icon,
        has_source_icon,
        is_classic: h.is_classic,
        title: h.name.into(),
        detail: h.note.into(),
        address: h.address.into(),
        insecure: h.insecure,
        auth_enabled: h.auth_enabled,
        auth_required: h.auth_required,
        auth_user: h.auth_user.into(),
        auth_status: h.auth_status.into(),
        signing_in: is_signing_in,
        error: h.error,
        collapsed: h.collapsed,
        count: h.count as i32,
        installed: h.installed as i32,
        updates: h.updates as i32,
        key_mismatch_count: h.key_mismatch_count.min(i32::MAX as usize) as i32,
        key: h.key.into(),
        ..empty_list_item()
    }
}

/// One entry of the window's list model.
fn list_item(
    item: app::Item,
    signing_in: &HashSet<String>,
    expanded_key: &str,
    active_tags: &HashSet<String>,
    expanded_details: &mut Option<AddonDetails>,
) -> ListItem {
    let empty = empty_list_item();
    match item {
        app::Item::Source(h) => source_heading_item(*h, signing_in),
        app::Item::Tag { name, count } => ListItem {
            kind: "tag".into(),
            title: if name.is_empty() {
                "untagged".into()
            } else {
                name.into()
            },
            detail: count.to_string().into(),
            ..empty
        },
        app::Item::Addon(r) => ListItem {
            kind: "addon".into(),
            addon: addon_row(*r, expanded_key, active_tags, expanded_details),
            ..empty
        },
    }
}
