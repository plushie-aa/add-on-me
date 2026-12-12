//! UI-thread LRU image cache and incremental icon patching for Slint list rows.

use std::{
    cell::RefCell,
    collections::HashMap,
    sync::{Arc, Weak},
};

use slint::VecModel;

use super::list::{clear_list_paginator, patch_paginated_icon};
use super::{clear_app_update_notes_cache, clear_color_wheel_cache};
use crate::{markdown, AppWindow, DiscoveryCardItem, ListItem, SidebarSourceItem, SourceItem};

const MAX_SLINT_IMAGE_CACHE_ENTRIES: usize = 256;
// Sized to hold up to MAX_IMAGES_PER_README (24 × ~1.25 MiB) without re-decode thrashing; cleared on tray hide.
const MAX_SLINT_IMAGE_CACHE_BYTES: usize = 36 * 1024 * 1024;

struct SlintImageCache {
    entries: HashMap<usize, (Weak<markdown::DecodedImage>, slint::Image, usize, u64)>,
    bytes: usize,
    seq: u64,
}

impl SlintImageCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            seq: 0,
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn prune_dead(&mut self) {
        let mut bytes = 0usize;
        self.entries.retain(|_, (w, _, b, _)| {
            if w.strong_count() > 0 {
                bytes = bytes.saturating_add(*b);
                true
            } else {
                false
            }
        });
        self.bytes = bytes;
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
        self.bytes = 0;
    }
}

#[derive(Clone, Copy)]
pub(super) enum IconSlot {
    ListAddon(usize),
    GridCard(usize, usize),
    ListSource(usize),
    SidebarSource(usize),
    SettingsSource(usize),
    Discovery(usize),
    BundledDiscord,
}

thread_local! {
    /// UI-thread cache mapping live `Arc<DecodedImage>` pointers to `slint::Image` handles.
    static IMAGE_CACHE: RefCell<SlintImageCache> = RefCell::new(SlintImageCache::new());
    /// Maps icon `ImageSource`s from the last `apply()` to live Slint `VecModel` indices for in-place patching.
    static ICON_SLOTS: RefCell<HashMap<markdown::ImageSource, Vec<IconSlot>>> = RefCell::new(HashMap::new());
}

pub(super) fn set_icon_slots(slots: HashMap<markdown::ImageSource, Vec<IconSlot>>) {
    ICON_SLOTS.with(|cell| *cell.borrow_mut() = slots);
}

pub fn cached_slint_image(img: &Arc<markdown::DecodedImage>) -> slint::Image {
    let key = Arc::as_ptr(img) as usize;
    IMAGE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        let seq = cache.next_seq();
        if let Some((weak, existing, _, entry_seq)) = cache.entries.get_mut(&key) {
            if weak.strong_count() > 0 {
                *entry_seq = seq;
                return existing.clone();
            }
        }
        if let Some((_, _, old_bytes, _)) = cache.entries.remove(&key) {
            cache.bytes = cache.bytes.saturating_sub(old_bytes);
        }
        let byte_len = img.decoded_byte_len();
        if cache.entries.len() >= MAX_SLINT_IMAGE_CACHE_ENTRIES
            || cache.bytes.saturating_add(byte_len) > MAX_SLINT_IMAGE_CACHE_BYTES
        {
            cache.prune_dead();
        }
        while cache.entries.len() >= MAX_SLINT_IMAGE_CACHE_ENTRIES
            || cache.bytes.saturating_add(byte_len) > MAX_SLINT_IMAGE_CACHE_BYTES
        {
            let Some(victim) = cache.entries.iter().min_by_key(|(_, (_, _, _, s))| *s).map(|(k, _)| *k) else {
                break;
            };
            if let Some((_, _, removed_bytes, _)) = cache.entries.remove(&victim) {
                cache.bytes = cache.bytes.saturating_sub(removed_bytes);
            }
        }
        let Some(rgba) = img.to_rgba_cow() else {
            return slint::Image::default();
        };
        let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&rgba, img.width, img.height);
        let slint_img = slint::Image::from_rgba8(buf);
        cache.bytes = cache.bytes.saturating_add(byte_len);
        cache
            .entries
            .insert(key, (Arc::downgrade(img), slint_img.clone(), byte_len, seq));
        slint_img
    })
}

/// Drops all cached Slint image handles (called when closing the window to tray).
pub fn clear_image_cache() {
    IMAGE_CACHE.with(|c| c.borrow_mut().clear());
    ICON_SLOTS.with(|c| {
        let mut map = c.borrow_mut();
        map.clear();
        map.shrink_to_fit();
    });
    clear_list_paginator();
    clear_color_wheel_cache();
    clear_app_update_notes_cache();
}

/// Patches newly decoded icons directly into live Slint `VecModel` rows without rebuilding `App::snapshot()`.
pub fn patch_icons(ui: &AppWindow, batch: Vec<(markdown::ImageSource, Arc<markdown::DecodedImage>)>) {
    use slint::Model;
    if batch.is_empty() {
        return;
    }
    let items_rc = ui.get_items();
    let items_vm = items_rc.as_any().downcast_ref::<VecModel<ListItem>>();
    let sidebar_rc = ui.get_sidebar_sources();
    let sidebar_vm = sidebar_rc.as_any().downcast_ref::<VecModel<SidebarSourceItem>>();
    let sources_rc = ui.get_sources();
    let sources_vm = sources_rc.as_any().downcast_ref::<VecModel<SourceItem>>();
    let discovery_rc = ui.get_discovery_items();
    let discovery_vm = discovery_rc.as_any().downcast_ref::<VecModel<DiscoveryCardItem>>();

    ICON_SLOTS.with(|cell| {
        let slots_map = cell.borrow();
        for (src, decoded) in batch {
            let Some(slots) = slots_map.get(&src) else {
                continue;
            };
            let slint_img = cached_slint_image(&decoded);
            for &slot in slots {
                match slot {
                    IconSlot::ListAddon(_) | IconSlot::GridCard(_, _) | IconSlot::ListSource(_) => {
                        patch_paginated_icon(items_vm, slot, &slint_img);
                    }
                    IconSlot::SidebarSource(idx) => {
                        if let Some(vm) = sidebar_vm {
                            if let Some(mut item) = vm.row_data(idx) {
                                item.icon = slint_img.clone();
                                item.has_icon = true;
                                vm.set_row_data(idx, item);
                            }
                        }
                    }
                    IconSlot::SettingsSource(idx) => {
                        if let Some(vm) = sources_vm {
                            if let Some(mut item) = vm.row_data(idx) {
                                item.icon = slint_img.clone();
                                item.has_icon = true;
                                vm.set_row_data(idx, item);
                            }
                        }
                    }
                    IconSlot::Discovery(idx) => {
                        if let Some(vm) = discovery_vm {
                            if let Some(mut item) = vm.row_data(idx) {
                                item.icon = slint_img.clone();
                                item.has_icon = true;
                                vm.set_row_data(idx, item);
                            }
                        }
                    }
                    IconSlot::BundledDiscord => {
                        if ui.get_show_bundled_discord_prompt() {
                            ui.set_bundled_discord_source_icon(slint_img.clone());
                            ui.set_bundled_discord_has_icon(true);
                        }
                    }
                }
            }
        }
    });
}
