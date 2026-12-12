//! Addon list-item assembly, expanded-details mapping, and incremental VecModel diffing.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
};

use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{app, markdown, settings, AddonBadge, AddonDetails, AddonRow, AppWindow, Fact, FileEntry, ListItem};

use super::images::{cached_slint_image, IconSlot};
use super::{markdown_text_blocks, model_rc, readme_blocks_model, README_PREVIEW_MAX_BLOCKS};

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

    /// Borrowed sliding-window view (0-2 sentinel rows + slice of `all_items`), avoiding up to
    /// 180 full `ListItem` clones when the live `VecModel` already matches.
    fn window_view(&self) -> WindowView<'_> {
        let total = self.all_items.len();
        if total == 0 {
            return WindowView {
                prev: None,
                slice: &[],
                more: None,
            };
        }
        let start = self.window_start.min(total);
        let end = self.window_end.clamp(start, total);
        let prev = (start > 0).then(|| {
            let step = start.min(LIST_PAGE_SIZE);
            ListItem {
                kind: "load-prev".into(),
                title: format!("Show previous {step} items ({start} earlier)").into(),
                ..ListItem::default()
            }
        });
        let more = (end < total).then(|| {
            let remaining = total - end;
            let next = remaining.min(LIST_PAGE_SIZE);
            ListItem {
                kind: "load-more".into(),
                title: format!("Load {next} more ({remaining} remaining)").into(),
                ..ListItem::default()
            }
        });
        WindowView {
            prev,
            slice: &self.all_items[start..end],
            more,
        }
    }
}

struct WindowView<'a> {
    prev: Option<ListItem>,
    slice: &'a [ListItem],
    more: Option<ListItem>,
}

impl<'a> WindowView<'a> {
    fn len(&self) -> usize {
        usize::from(self.prev.is_some()) + self.slice.len() + usize::from(self.more.is_some())
    }

    fn get(&self, idx: usize) -> Option<&ListItem> {
        let off = usize::from(self.prev.is_some());
        if off == 1 && idx == 0 {
            return self.prev.as_ref();
        }
        let rel = idx - off;
        if rel < self.slice.len() {
            return self.slice.get(rel);
        }
        if rel == self.slice.len() {
            return self.more.as_ref();
        }
        None
    }

    fn to_vec(&self) -> Vec<ListItem> {
        let mut out = Vec::with_capacity(self.len());
        if let Some(ref p) = self.prev {
            out.push(p.clone());
        }
        out.extend(self.slice.iter().cloned());
        if let Some(ref m) = self.more {
            out.push(m.clone());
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
    if a.row_count() != b.row_count() {
        return false;
    }
    (0..a.row_count()).all(|i| match (a.row_data(i), b.row_data(i)) {
        (Some(x), Some(y)) => eq(&x, &y),
        _ => false,
    })
}

fn addon_row_eq(a: &AddonRow, b: &AddonRow) -> bool {
    a.card_key == b.card_key
        && a.status == b.status
        && a.action == b.action
        && a.installed == b.installed
        && a.disabled == b.disabled
        && a.has_icon == b.has_icon
        && a.version == b.version
        && a.tone == b.tone
        && a.name == b.name
        && a.note == b.note
        && a.metrics == b.metrics
        && a.has_rating == b.has_rating
        && a.warning == b.warning
        && a.description == b.description
        && a.author == b.author
        && a.alias == b.alias
        && a.library == b.library
        && a.initial == b.initial
        && a.dependents_warning == b.dependents_warning
        && a.icon == b.icon
        && a.source_url == b.source_url
        && a.id == b.id
        && model_eq(&a.tags, &b.tags, |x, y| x == y)
        && model_eq(&a.tag_active, &b.tag_active, |x, y| x == y)
        && model_eq(&a.badges, &b.badges, |x, y| x == y)
}

fn list_item_eq(a: &ListItem, b: &ListItem) -> bool {
    if a.kind != b.kind {
        return false;
    }
    match a.kind.as_str() {
        "addon" => {
            a.section_first == b.section_first && a.section_last == b.section_last && addon_row_eq(&a.addon, &b.addon)
        }
        "addon-grid-row" => {
            a.section_first == b.section_first
                && a.section_last == b.section_last
                && a.grid_cols == b.grid_cols
                && model_eq(&a.grid_cards, &b.grid_cards, addon_row_eq)
        }
        "addon-details" => {
            a.section_last == b.section_last && a.grid_cols == b.grid_cols && addon_row_eq(&a.addon, &b.addon)
        }
        "source" => {
            a.key == b.key
                && a.collapsed == b.collapsed
                && a.count == b.count
                && a.installed == b.installed
                && a.updates == b.updates
                && a.section_has_body == b.section_has_body
                && a.title == b.title
                && a.detail == b.detail
                && a.error == b.error
                && a.section == b.section
                && a.address == b.address
                && a.insecure == b.insecure
                && a.auth_enabled == b.auth_enabled
                && a.auth_required == b.auth_required
                && a.auth_user == b.auth_user
                && a.auth_status == b.auth_status
                && a.signing_in == b.signing_in
                && a.key_mismatch_count == b.key_mismatch_count
                && a.initial == b.initial
                && a.has_source_icon == b.has_source_icon
                && a.source_icon == b.source_icon
                && a.is_classic == b.is_classic
        }
        "tag" => a.title == b.title && a.detail == b.detail && a.section_last == b.section_last,
        "load-prev" | "load-more" => a.title == b.title,
        "discord-signin" => {
            a.key == b.key && a.title == b.title && a.signing_in == b.signing_in && a.section_last == b.section_last
        }
        _ => {
            a.title == b.title
                && a.detail == b.detail
                && a.key == b.key
                && a.section_last == b.section_last
                && addon_row_eq(&a.addon, &b.addon)
        }
    }
}

/// Patches a small existing `VecModel<T>` in place (sidebar, sources, top tags, discovery shelf)
/// so unchanged items keep their Slint widget instances.
pub(super) fn sync_vec_model<T: Clone + 'static>(
    existing: ModelRc<T>,
    mut items: Vec<T>,
    eq: impl Fn(&T, &T) -> bool,
    set_new: impl FnOnce(ModelRc<T>),
) {
    let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<T>>() else {
        set_new(model_rc(items));
        return;
    };
    let (old_len, new_len) = (vec_model.row_count(), items.len());
    let common = old_len.min(new_len);
    let mut iter = items.drain(..);
    for (i, new_item) in iter.by_ref().take(common).enumerate() {
        if !vec_model.row_data(i).is_some_and(|o| eq(&o, &new_item)) {
            vec_model.set_row_data(i, new_item);
        }
    }
    for new_item in iter {
        vec_model.push(new_item);
    }
    for _ in new_len..old_len {
        let last = vec_model.row_count() - 1;
        vec_model.remove(last);
    }
}

pub(super) fn matches_card_key(key: &str, source_url: &str, id: &str) -> bool {
    !key.is_empty()
        && key.len() == source_url.len() + 1 + id.len()
        && key.starts_with(source_url)
        && key.as_bytes().get(source_url.len()) == Some(&b'|')
        && key[source_url.len() + 1..] == *id
}

/// Patches the live `VecModel<ListItem>` in place directly from a borrowed [`WindowView`],
/// cloning only rows that actually changed/inserted and moving an existing `addon-details` row
/// when switching which card is expanded.
fn sync_list_window(ui: &AppWindow, view: &WindowView<'_>) {
    let existing = ui.get_items();
    let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<ListItem>>() else {
        ui.set_items(model_rc(view.to_vec()));
        return;
    };
    let (old_len, new_len) = (vec_model.row_count(), view.len());
    if old_len.max(new_len) > 64 && old_len.abs_diff(new_len) > 32 {
        vec_model.set_vec(view.to_vec());
        return;
    }
    if old_len == new_len && new_len > 2 {
        let old_details = (0..old_len).find(|&i| vec_model.row_data(i).is_some_and(|it| it.kind == "addon-details"));
        let new_details = (0..new_len).find(|&i| view.get(i).is_some_and(|it| it.kind == "addon-details"));
        if let (Some(od), Some(nd)) = (old_details, new_details) {
            if od != nd {
                vec_model.remove(od);
                if let Some(item) = view.get(nd) {
                    vec_model.insert(nd, item.clone());
                }
            }
        }
    }
    // Single-row insertion or removal fast path (e.g. expanding/collapsing one card).
    if old_len.abs_diff(new_len) == 1 && old_len.min(new_len) > 0 {
        let limit = old_len.min(new_len);
        let tail_match = (0..limit)
            .take_while(|&k| {
                matches!(
                    (vec_model.row_data(old_len - 1 - k), view.get(new_len - 1 - k)),
                    (Some(o), Some(n)) if list_item_eq(&o, n)
                )
            })
            .count();
        if tail_match > 0 {
            let pivot = limit - tail_match;
            if new_len > old_len {
                if let Some(item) = view.get(pivot) {
                    vec_model.insert(pivot, item.clone());
                }
            } else {
                vec_model.remove(pivot);
            }
            for i in 0..pivot {
                if let Some(new_item) = view.get(i) {
                    if !vec_model.row_data(i).is_some_and(|o| list_item_eq(&o, new_item)) {
                        vec_model.set_row_data(i, new_item.clone());
                    }
                }
            }
            return;
        }
    }
    let common = old_len.min(new_len);
    for i in 0..common {
        if let Some(new_item) = view.get(i) {
            if !vec_model.row_data(i).is_some_and(|o| list_item_eq(&o, new_item)) {
                vec_model.set_row_data(i, new_item.clone());
            }
        }
    }
    for i in common..new_len {
        if let Some(new_item) = view.get(i) {
            vec_model.push(new_item.clone());
        }
    }
    for _ in new_len..old_len {
        let last = vec_model.row_count() - 1;
        vec_model.remove(last);
    }
}

/// Updates the 3-page sliding-window paginator and patches the live `VecModel<ListItem>`.
pub(super) fn sync_list_items(ui: &AppWindow, items: Vec<ListItem>) {
    let invalidate_anchor = LIST_PAGINATOR.with(|cell| {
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
        let view = p.window_view();
        sync_list_window(ui, &view);
        new_len != old_len && new_len != old_len + 1 && old_len != new_len + 1
    });
    if invalidate_anchor {
        ui.invoke_invalidate_expanded_anchor();
    }
}

fn shift_list_window(ui: &AppWindow, update: impl FnOnce(&mut ListPaginator) -> Option<Option<f32>>) -> bool {
    let shift = LIST_PAGINATOR.with(|cell| {
        let mut p = cell.borrow_mut();
        let ratio = update(&mut p)?;
        let view = p.window_view();
        sync_list_window(ui, &view);
        Some(ratio)
    });
    if let Some(ratio) = shift {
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

/// Advances the sliding window by one page (keeping at most 3 pages mounted in Slint).
pub fn load_more_list_items(ui: &AppWindow) -> bool {
    shift_list_window(ui, |p| {
        let total = p.all_items.len();
        if p.window_end >= total {
            return None;
        }
        let (old_start, old_span) = (p.window_start, p.window_end.saturating_sub(p.window_start));
        p.window_end = (p.window_end + LIST_PAGE_SIZE).min(total);
        if p.window_end.saturating_sub(p.window_start) > LIST_MAX_WINDOW_ROWS {
            p.window_start = p.window_end - LIST_MAX_WINDOW_ROWS;
        }
        let evicted = p.window_start.saturating_sub(old_start);
        let ratio = (evicted > 0 && old_span > 0).then_some(evicted as f32 / old_span as f32);
        Some(ratio)
    })
}

/// Shifts the sliding window backward by one page (keeping at most 3 pages mounted in Slint).
pub fn load_prev_list_items(ui: &AppWindow) -> bool {
    shift_list_window(ui, |p| {
        if p.window_start == 0 {
            return None;
        }
        let (old_start, old_span) = (p.window_start, p.window_end.saturating_sub(p.window_start));
        p.window_start = p.window_start.saturating_sub(LIST_PAGE_SIZE);
        let max_end = (p.window_start + LIST_MAX_WINDOW_ROWS).min(p.all_items.len());
        p.window_end = p.window_end.min(max_end);
        let prepended = old_start.saturating_sub(p.window_start);
        let ratio = (prepended > 0 && old_span > 0).then_some(-(prepended as f32 / old_span as f32));
        Some(ratio)
    })
}

/// Patches a decoded icon into the backing paginated list and (if currently in-window) the live `VecModel`.
pub(super) fn patch_paginated_icon(items_vm: Option<&VecModel<ListItem>>, slot: IconSlot, slint_img: &slint::Image) {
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
            IconSlot::SidebarSource(_)
            | IconSlot::SettingsSource(_)
            | IconSlot::Discovery(_)
            | IconSlot::BundledDiscord => {}
        }
    });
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
                    grid_cards: model_rc(cards),
                    ..ListItem::default()
                });
                if let Some(card) = expanded_card {
                    out.push(ListItem {
                        kind: "addon-details".into(),
                        grid_cols: 1, // grid drawer mode (show header + close button)
                        addon: card,
                        ..ListItem::default()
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
                        ..ListItem::default()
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
                        ..ListItem::default()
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
        facts: model_rc(
            details
                .facts
                .into_iter()
                .map(|f| Fact {
                    label: f.label.into(),
                    value: f.value.into(),
                    link: f.link.unwrap_or_default().into(),
                })
                .collect(),
        ),
        files: model_rc(
            details
                .files
                .into_iter()
                .map(|f| FileEntry {
                    path: f.path.into(),
                    syncable: f.syncable,
                    sync_enabled: f.sync_enabled,
                    live: f.live,
                })
                .collect(),
        ),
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
    let metrics = app::format_compact_metrics(r.like_percentage, r.downloads);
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
        (model_rc(visible_tags), model_rc(visible_active))
    };
    let badges = model_rc(
        [
            (r.has_live_sync, "Live sync", "live"),
            (r.disabled, "Disabled", "muted"),
            (r.unsigned, "Unsigned", "attention"),
            (r.library, "Library", "accent"),
            (r.restricted, "Members", "members"),
            (!r.warning.is_empty(), "⚠ Warning", "attention"),
        ]
        .into_iter()
        .filter(|(on, _, _)| *on)
        .map(|(_, text, tone)| AddonBadge {
            text: text.into(),
            tone: tone.into(),
        })
        .collect(),
    );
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
        initial: app::first_alnum_upper(&h.name).into(),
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
        ..ListItem::default()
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
            ..ListItem::default()
        },
        app::Item::Addon(r) => ListItem {
            kind: "addon".into(),
            addon: addon_row(
                std::sync::Arc::unwrap_or_clone(r),
                expanded_key,
                active_tags,
                expanded_details,
            ),
            ..ListItem::default()
        },
    }
}
