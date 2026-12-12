//! Addon list-item assembly, expanded-details mapping, and incremental VecModel diffing.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
};

use slint::{ModelRc, SharedString, VecModel};

use crate::{app, markdown, settings, AddonBadge, AddonDetails, AddonRow, AppWindow, Fact, FileEntry, ListItem};

use super::images::{cached_slint_image, IconSlot};
use super::{markdown_text_blocks, readme_blocks_model, README_PREVIEW_MAX_BLOCKS};

/// Number of list rows loaded per page for large catalogs.
pub(crate) const LIST_PAGE_SIZE: usize = 60;
/// Maximum number of pages kept live in the Slint `VecModel` at once (3 pages = 180 rows).
const LIST_MAX_WINDOW_PAGES: usize = 3;
const LIST_MAX_WINDOW_ROWS: usize = LIST_PAGE_SIZE * LIST_MAX_WINDOW_PAGES;

struct ListPaginator {
    all_items: Vec<ListItem>,
    window_start: usize,
    window_end: usize,
}

impl ListPaginator {
    const fn new() -> Self {
        Self {
            all_items: Vec::new(),
            window_start: 0,
            window_end: LIST_PAGE_SIZE,
        }
    }

    fn reset(&mut self) {
        self.window_start = 0;
        self.window_end = LIST_PAGE_SIZE;
    }

    fn clear(&mut self) {
        self.all_items.clear();
        self.all_items.shrink_to_fit();
        self.reset();
    }

    fn build_window(&self) -> Vec<ListItem> {
        let total = self.all_items.len();
        if total == 0 {
            return Vec::new();
        }
        let start = self.window_start.min(total);
        let end = self.window_end.clamp(start, total);
        let has_prev = start > 0;
        let has_more = end < total;
        let mut out = Vec::with_capacity((end - start) + usize::from(has_prev) + usize::from(has_more));
        if has_prev {
            let step = start.min(LIST_PAGE_SIZE);
            out.push(ListItem {
                kind: "load-prev".into(),
                title: format!("Show previous {step} items ({start} earlier)").into(),
                ..empty_list_item()
            });
        }
        out.extend(self.all_items[start..end].iter().cloned());
        if has_more {
            let remaining = total - end;
            let next = remaining.min(LIST_PAGE_SIZE);
            out.push(ListItem {
                kind: "load-more".into(),
                title: format!("Load {next} more ({remaining} remaining)").into(),
                ..empty_list_item()
            });
        }
        out
    }
}

thread_local! {
    static LIST_PAGINATOR: RefCell<ListPaginator> = const { RefCell::new(ListPaginator::new()) };
}

pub fn reset_list_pagination() {
    LIST_PAGINATOR.with(|p| p.borrow_mut().reset());
}

pub(super) fn clear_list_paginator() {
    LIST_PAGINATOR.with(|p| p.borrow_mut().clear());
}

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
        && a.card_key == b.card_key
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
        && a.disabled == b.disabled
        && a.dependents_warning == b.dependents_warning
        && a.metrics == b.metrics
        && a.has_rating == b.has_rating
        && a.note == b.note
        && a.action == b.action
        && a.installed == b.installed
        && model_eq(&a.tags, &b.tags, |x, y| x == y)
        && model_eq(&a.tag_active, &b.tag_active, |x, y| x == y)
        && model_eq(&a.badges, &b.badges, |x, y| x == y)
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
/// For large bulk replacements (>64 rows with a >32 row delta), swaps the backing vector in one
/// reset; for single-row insertions/removals (e.g. expanding/collapsing details), aligns the tail
/// via `insert`/`remove` so all unaffected rows keep their Slint widget instances.
pub(super) fn sync_vec_model<T: Clone + 'static>(
    existing: ModelRc<T>,
    mut items: Vec<T>,
    eq: impl Fn(&T, &T) -> bool,
    set_new: impl FnOnce(ModelRc<T>),
) {
    use slint::Model;
    if let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<T>>() {
        let old_len = vec_model.row_count();
        let new_len = items.len();
        if old_len.max(new_len) > 64 && old_len.abs_diff(new_len) > 32 {
            vec_model.set_vec(items);
            return;
        }
        // Single-row insertion fast path (e.g. expanding one addon card in a 100+ row list).
        if new_len == old_len + 1 && old_len > 0 {
            let mut tail_match = 0usize;
            while tail_match < old_len {
                let oi = old_len - 1 - tail_match;
                let ni = new_len - 1 - tail_match;
                if vec_model.row_data(oi).is_some_and(|o| eq(&o, &items[ni])) {
                    tail_match += 1;
                } else {
                    break;
                }
            }
            if tail_match > 0 {
                let insert_at = old_len - tail_match;
                let inserted = items[insert_at].clone();
                vec_model.insert(insert_at, inserted);
                for (i, new_item) in items.into_iter().take(insert_at).enumerate() {
                    let unchanged = vec_model.row_data(i).is_some_and(|o| eq(&o, &new_item));
                    if !unchanged {
                        vec_model.set_row_data(i, new_item);
                    }
                }
                return;
            }
        }
        // Single-row removal fast path (e.g. collapsing one addon card in a 100+ row list).
        if old_len == new_len + 1 && new_len > 0 {
            let mut tail_match = 0usize;
            while tail_match < new_len {
                let oi = old_len - 1 - tail_match;
                let ni = new_len - 1 - tail_match;
                if vec_model.row_data(oi).is_some_and(|o| eq(&o, &items[ni])) {
                    tail_match += 1;
                } else {
                    break;
                }
            }
            if tail_match > 0 {
                let remove_at = new_len - tail_match;
                vec_model.remove(remove_at);
                for (i, new_item) in items.into_iter().take(remove_at).enumerate() {
                    let unchanged = vec_model.row_data(i).is_some_and(|o| eq(&o, &new_item));
                    if !unchanged {
                        vec_model.set_row_data(i, new_item);
                    }
                }
                return;
            }
        }
        let common = old_len.min(new_len);
        let mut iter = items.drain(..);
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

pub(super) fn matches_card_key(key: &str, source_url: &str, id: &str) -> bool {
    !key.is_empty()
        && key.len() == source_url.len() + 1 + id.len()
        && key.starts_with(source_url)
        && key.as_bytes().get(source_url.len()) == Some(&b'|')
        && key[source_url.len() + 1..] == *id
}

/// Patches the live `VecModel<ListItem>` in place, moving an existing `addon-details` row directly
/// when the user switches which card is expanded so intermediate cards are not rebuilt.
fn sync_list_items_direct(ui: &AppWindow, items: Vec<ListItem>) {
    use slint::Model;
    let existing = ui.get_items();
    if let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<ListItem>>() {
        if vec_model.row_count() == items.len() && items.len() > 2 {
            let old_details = (0..vec_model.row_count())
                .find(|&i| vec_model.row_data(i).is_some_and(|it| it.kind == "addon-details"));
            let new_details = items.iter().position(|it| it.kind == "addon-details");
            if let (Some(od), Some(nd)) = (old_details, new_details) {
                if od != nd {
                    vec_model.remove(od);
                    vec_model.insert(nd, items[nd].clone());
                }
            }
        }
    }
    sync_vec_model(existing, items, list_item_eq, |m| ui.set_items(m));
}

/// Updates the 3-page sliding-window paginator and patches the live `VecModel<ListItem>`.
pub(super) fn sync_list_items(ui: &AppWindow, items: Vec<ListItem>) {
    let (window, invalidate_anchor) = LIST_PAGINATOR.with(|cell| {
        let mut p = cell.borrow_mut();
        let old_len = p.all_items.len();
        let new_len = items.len();
        p.all_items = items;
        if new_len <= LIST_PAGE_SIZE {
            p.window_start = 0;
            p.window_end = new_len;
        } else {
            // Preserve the current sliding window across incremental updates (such as card expand/collapse).
            if new_len == old_len + 1 && p.window_end < new_len {
                p.window_end = (p.window_end + 1).min(new_len);
            } else if old_len == new_len + 1 && p.window_end > LIST_PAGE_SIZE {
                p.window_end = p.window_end.saturating_sub(1).max(LIST_PAGE_SIZE);
            }
            if p.window_start >= new_len {
                p.window_start = new_len.saturating_sub(LIST_PAGE_SIZE);
            }
            let min_end = (p.window_start + LIST_PAGE_SIZE).min(new_len);
            let mut max_end = (p.window_start + LIST_MAX_WINDOW_ROWS).min(new_len);
            // If the last visible row in a full 3-page window is expanded, allow +1 row so its
            // `addon-details` panel is not clipped off the bottom of the window.
            if p.all_items.get(max_end).is_some_and(|it| it.kind == "addon-details") {
                max_end = (max_end + 1).min(new_len);
            }
            p.window_end = p.window_end.clamp(min_end, max_end);
        }
        let invalidate = new_len != old_len && new_len != old_len + 1 && old_len != new_len + 1;
        (p.build_window(), invalidate)
    });
    sync_list_items_direct(ui, window);
    if invalidate_anchor {
        ui.invoke_invalidate_expanded_anchor();
    }
}

/// Advances the sliding window by one page (keeping at most 3 pages mounted in Slint).
pub fn load_more_list_items(ui: &AppWindow) -> bool {
    let shift = LIST_PAGINATOR.with(|cell| {
        let mut p = cell.borrow_mut();
        let total = p.all_items.len();
        if p.window_end >= total {
            return None;
        }
        let old_start = p.window_start;
        let old_span = p.window_end.saturating_sub(old_start);
        p.window_end = (p.window_end + LIST_PAGE_SIZE).min(total);
        if p.window_end.saturating_sub(p.window_start) > LIST_MAX_WINDOW_ROWS {
            p.window_start = p.window_end - LIST_MAX_WINDOW_ROWS;
        }
        let evicted = p.window_start.saturating_sub(old_start);
        let ratio = if evicted > 0 && old_span > 0 {
            Some(evicted as f32 / old_span as f32)
        } else {
            None
        };
        Some((p.build_window(), ratio))
    });
    if let Some((w, ratio)) = shift {
        sync_list_items_direct(ui, w);
        if let Some(r) = ratio {
            ui.invoke_adjust_list_scroll_ratio(r);
        } else {
            ui.invoke_invalidate_expanded_anchor();
        }
        true
    } else {
        false
    }
}

/// Shifts the sliding window backward by one page (keeping at most 3 pages mounted in Slint).
pub fn load_prev_list_items(ui: &AppWindow) -> bool {
    let shift = LIST_PAGINATOR.with(|cell| {
        let mut p = cell.borrow_mut();
        if p.window_start == 0 {
            return None;
        }
        let old_start = p.window_start;
        let old_span = p.window_end.saturating_sub(old_start);
        p.window_start = p.window_start.saturating_sub(LIST_PAGE_SIZE);
        let max_end = (p.window_start + LIST_MAX_WINDOW_ROWS).min(p.all_items.len());
        if p.window_end > max_end {
            p.window_end = max_end;
        }
        let prepended = old_start.saturating_sub(p.window_start);
        let ratio = if prepended > 0 && old_span > 0 {
            Some(-(prepended as f32 / old_span as f32))
        } else {
            None
        };
        Some((p.build_window(), ratio))
    });
    if let Some((w, ratio)) = shift {
        sync_list_items_direct(ui, w);
        if let Some(r) = ratio {
            ui.invoke_adjust_list_scroll_ratio(r);
        } else {
            ui.invoke_invalidate_expanded_anchor();
        }
        true
    } else {
        false
    }
}

/// Patches a decoded icon into the backing paginated list and (if currently in-window) the live `VecModel`.
pub(super) fn patch_paginated_icon(items_vm: Option<&VecModel<ListItem>>, slot: IconSlot, slint_img: &slint::Image) {
    use slint::Model;
    LIST_PAGINATOR.with(|cell| {
        let mut p = cell.borrow_mut();
        let (window_start, window_end) = (p.window_start, p.window_end);
        let top_offset = usize::from(window_start > 0);
        let in_window = |idx: usize| -> Option<usize> {
            (idx >= window_start && idx < window_end).then(|| idx - window_start + top_offset)
        };
        match slot {
            IconSlot::ListAddon(idx) => {
                if let Some(item) = p.all_items.get_mut(idx) {
                    if item.kind == "addon" {
                        item.addon.icon = slint_img.clone();
                        item.addon.has_icon = true;
                    }
                }
                if let (Some(vm), Some(live_idx)) = (items_vm, in_window(idx)) {
                    if let Some(mut item) = vm.row_data(live_idx) {
                        if item.kind == "addon" {
                            item.addon.icon = slint_img.clone();
                            item.addon.has_icon = true;
                            vm.set_row_data(live_idx, item);
                        }
                    }
                }
            }
            IconSlot::GridCard(row_idx, col_idx) => {
                let mut backing_ptr: Option<*const VecModel<AddonRow>> = None;
                if let Some(item) = p.all_items.get(row_idx) {
                    if item.kind == "addon-grid-row" {
                        if let Some(cards_vm) = item.grid_cards.as_any().downcast_ref::<VecModel<AddonRow>>() {
                            backing_ptr = Some(cards_vm as *const _);
                            if let Some(mut card) = cards_vm.row_data(col_idx) {
                                card.icon = slint_img.clone();
                                card.has_icon = true;
                                cards_vm.set_row_data(col_idx, card);
                            }
                        }
                    }
                }
                // If `sync_vec_model` kept an earlier identical `Rc<VecModel<AddonRow>>` on the live row,
                // patch that live `VecModel` too so decoded icons always appear immediately.
                if let (Some(vm), Some(live_idx)) = (items_vm, in_window(row_idx)) {
                    if let Some(live_item) = vm.row_data(live_idx) {
                        if live_item.kind == "addon-grid-row" {
                            if let Some(live_cards_vm) =
                                live_item.grid_cards.as_any().downcast_ref::<VecModel<AddonRow>>()
                            {
                                let same_rc = backing_ptr.is_some_and(|bp| std::ptr::eq(bp, live_cards_vm));
                                if !same_rc {
                                    if let Some(mut card) = live_cards_vm.row_data(col_idx) {
                                        card.icon = slint_img.clone();
                                        card.has_icon = true;
                                        live_cards_vm.set_row_data(col_idx, card);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            IconSlot::ListSource(idx) => {
                if let Some(item) = p.all_items.get_mut(idx) {
                    if item.kind == "source" {
                        item.source_icon = slint_img.clone();
                        item.has_source_icon = true;
                    }
                }
                if let (Some(vm), Some(live_idx)) = (items_vm, in_window(idx)) {
                    if let Some(mut item) = vm.row_data(live_idx) {
                        if item.kind == "source" {
                            item.source_icon = slint_img.clone();
                            item.has_source_icon = true;
                            vm.set_row_data(live_idx, item);
                        }
                    }
                }
            }
            IconSlot::SidebarSource(_) | IconSlot::SettingsSource(_) => {}
        }
    });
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
                grid_rows.push(std::sync::Arc::unwrap_or_clone(first));
                while grid_rows.len() < cols && matches!(iter.peek(), Some(app::Item::Addon(_))) {
                    if let Some(app::Item::Addon(next)) = iter.next() {
                        grid_rows.push(std::sync::Arc::unwrap_or_clone(next));
                    }
                }
                for (col_idx, r) in grid_rows.into_iter().enumerate() {
                    if let Some(src) = r.icon_source.clone() {
                        icon_slots
                            .entry(src)
                            .or_default()
                            .push(IconSlot::GridCard(row_idx, col_idx));
                    }
                    let is_exp = matches_card_key(expanded_key, &r.source_url, &r.id);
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
                let is_exp = matches_card_key(expanded_key, &r.source_url, &r.id);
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
    let mut letters = ['\0'; 2];
    let mut n_letters = 0usize;
    let mut alnum = ['\0'; 2];
    let mut n_alnum = 0usize;
    for c in name.chars() {
        if n_letters < 2 && c.is_alphabetic() {
            letters[n_letters] = c;
            n_letters += 1;
        }
        if n_alnum < 2 && c.is_alphanumeric() {
            alnum[n_alnum] = c;
            n_alnum += 1;
        }
        if n_letters == 2 {
            break;
        }
    }
    let slice = if n_letters >= 2 {
        &letters[..2]
    } else if n_alnum > 0 {
        &alnum[..n_alnum]
    } else {
        return "?".into();
    };
    let mut out = String::with_capacity(4);
    for &c in slice {
        for uc in c.to_uppercase() {
            if out.chars().count() >= 2 {
                break;
            }
            out.push(uc);
        }
    }
    out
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
    let is_expanded = matches_card_key(expanded_key, &r.source_url, &r.id);
    if is_expanded {
        *expanded_details = Some(build_addon_details(r.details, r.folder_path));
    }
    let (tags, tag_active) = if r.tags.is_empty() {
        (ModelRc::default(), ModelRc::default())
    } else {
        let mut visible_tags: Vec<SharedString> = Vec::with_capacity(if is_expanded { r.tags.len() } else { 2 });
        let mut visible_active: Vec<bool> = Vec::with_capacity(if is_expanded { r.tags.len() } else { 2 });
        for (ti, tag) in r.tags.into_iter().enumerate() {
            let active = !active_tags.is_empty()
                && if tag.is_ascii() {
                    active_tags.iter().any(|t| t.eq_ignore_ascii_case(&tag))
                } else {
                    active_tags.contains(&tag.to_lowercase())
                };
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
    let mut badge_vec: Vec<AddonBadge> = Vec::new();
    if r.has_live_sync {
        badge_vec.push(AddonBadge {
            text: "Live sync".into(),
            tone: "live".into(),
        });
    }
    if r.disabled {
        badge_vec.push(AddonBadge {
            text: "Disabled".into(),
            tone: "muted".into(),
        });
    }
    if r.unsigned {
        badge_vec.push(AddonBadge {
            text: "Unsigned".into(),
            tone: "attention".into(),
        });
    }
    if r.library {
        badge_vec.push(AddonBadge {
            text: "Library".into(),
            tone: "accent".into(),
        });
    }
    if r.restricted {
        badge_vec.push(AddonBadge {
            text: "Members".into(),
            tone: "members".into(),
        });
    }
    if !r.warning.is_empty() {
        badge_vec.push(AddonBadge {
            text: "⚠ Warning".into(),
            tone: "attention".into(),
        });
    }
    let badges = if badge_vec.is_empty() {
        ModelRc::default()
    } else {
        ModelRc::from(Rc::new(VecModel::from(badge_vec)))
    };
    let card_key: SharedString = format!("{}|{}", r.source_url, r.id).into();
    AddonRow {
        source_url: r.source_url.into(),
        id: r.id.into(),
        card_key,
        name: r.name.into(),
        alias: r.alias.into(),
        author: r.author.into(),
        description: r.description.into(),
        tag_active,
        tags,
        badges,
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
        disabled: r.disabled,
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
            addon: addon_row(
                std::sync::Arc::unwrap_or_clone(r),
                expanded_key,
                active_tags,
                expanded_details,
            ),
            ..empty
        },
    }
}
