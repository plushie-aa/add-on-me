//! Slint view-model mapping, UI-thread image cache, and responsive grid helpers.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::{Arc, Weak},
};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api, app, markdown, settings, AddonDetails, AddonRow, AppWindow, ChangelogItem, Colors, Fact, FileEntry, ListItem,
    MarkdownBlock, PublishAddonItem, PublishCollabRequestItem, PublishCollaboratorItem, PublishGuildRoleItem,
    PublishState, PublishSubmissionItem, PublishSyncFileItem, SettingsState, SidebarSourceItem, SourceItem, Theme,
    UpdatePreviewItem,
};

const MAX_SLINT_IMAGE_CACHE_ENTRIES: usize = 256;
// Sized to hold up to MAX_IMAGES_PER_README (24 × ~1.25 MiB) without re-decode thrashing; cleared on tray hide.
const MAX_SLINT_IMAGE_CACHE_BYTES: usize = 36 * 1024 * 1024;
const README_PREVIEW_MAX_BLOCKS: usize = 8;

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
enum IconSlot {
    ListAddon(usize),
    GridCard(usize, usize),
    ListSource(usize),
    SidebarSource(usize),
    SettingsSource(usize),
}

thread_local! {
    /// UI-thread cache mapping live `Arc<DecodedImage>` pointers to `slint::Image` handles.
    static IMAGE_CACHE: RefCell<SlintImageCache> = RefCell::new(SlintImageCache::new());
    /// Maps icon `ImageSource`s from the last `apply()` to live Slint `VecModel` indices for in-place patching.
    static ICON_SLOTS: RefCell<HashMap<markdown::ImageSource, Vec<IconSlot>>> = RefCell::new(HashMap::new());
    /// Lazily generated 220×220 HSV color wheel image (freed when picker closes or on tray hide).
    static COLOR_WHEEL_CACHE: RefCell<Option<slint::Image>> = const { RefCell::new(None) };
    /// Memoized parsed Markdown blocks for `app_update_notes` so repeated `apply()` calls avoid re-parsing.
    static APP_UPDATE_NOTES_CACHE: RefCell<(String, ModelRc<MarkdownBlock>)> =
        RefCell::new((String::new(), ModelRc::default()));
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

/// Drops the cached color wheel bitmap (called when closing the color picker or hiding to tray).
pub fn clear_color_wheel_cache() {
    COLOR_WHEEL_CACHE.with(|c| *c.borrow_mut() = None);
}

/// Drops all cached Slint image handles (called when closing the window to tray).
pub fn clear_image_cache() {
    IMAGE_CACHE.with(|c| c.borrow_mut().clear());
    ICON_SLOTS.with(|c| {
        let mut map = c.borrow_mut();
        map.clear();
        map.shrink_to_fit();
    });
    clear_color_wheel_cache();
    APP_UPDATE_NOTES_CACHE.with(|c| *c.borrow_mut() = (String::new(), ModelRc::default()));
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

    ICON_SLOTS.with(|cell| {
        let slots_map = cell.borrow();
        for (src, decoded) in batch {
            let Some(slots) = slots_map.get(&src) else {
                continue;
            };
            let slint_img = cached_slint_image(&decoded);
            for &slot in slots {
                match slot {
                    IconSlot::ListAddon(idx) => {
                        if let Some(vm) = items_vm {
                            if let Some(mut item) = vm.row_data(idx) {
                                if item.kind == "addon" {
                                    item.addon.icon = slint_img.clone();
                                    item.addon.has_icon = true;
                                    vm.set_row_data(idx, item);
                                }
                            }
                        }
                    }
                    IconSlot::GridCard(row_idx, col_idx) => {
                        if let Some(vm) = items_vm {
                            if let Some(item) = vm.row_data(row_idx) {
                                if item.kind == "addon-grid-row" {
                                    if let Some(cards_vm) =
                                        item.grid_cards.as_any().downcast_ref::<VecModel<AddonRow>>()
                                    {
                                        if let Some(mut card) = cards_vm.row_data(col_idx) {
                                            card.icon = slint_img.clone();
                                            card.has_icon = true;
                                            cards_vm.set_row_data(col_idx, card);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    IconSlot::ListSource(idx) => {
                        if let Some(vm) = items_vm {
                            if let Some(mut item) = vm.row_data(idx) {
                                if item.kind == "source" {
                                    item.source_icon = slint_img.clone();
                                    item.has_source_icon = true;
                                    vm.set_row_data(idx, item);
                                }
                            }
                        }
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
                }
            }
        }
    });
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

pub fn set_status(ui: &AppWindow, text: &str, is_error: bool) {
    ui.set_status(text.into());
    ui.set_status_is_error(is_error);
}

/// Snapshot of Publish Studio state for the currently selected server.
pub struct PublishViewData {
    pub server_url: String,
    pub server_name: String,
    pub server_publish_enabled: bool,
    pub server_review_updates: bool,
    pub signed_in: bool,
    pub auth_user: String,
    pub is_reviewer: bool,
    pub local_key: String,
    pub registered_key: String,
    pub status: Option<addon_shared::publish::PublishStatus>,
}

/// Pushes the per-server Publish Studio & Review Queue data into the Slint window.
pub fn apply_publish(ui: &AppWindow, data: PublishViewData) {
    let ps = ui.global::<PublishState>();
    let key_linked = !data.local_key.is_empty() && data.local_key == data.registered_key;
    let key_mismatch = !data.registered_key.is_empty() && data.local_key != data.registered_key;
    ps.set_selected_server_url(data.server_url.into());
    ps.set_selected_server_name(data.server_name.into());
    ps.set_server_publish_enabled(data.server_publish_enabled);
    ps.set_server_review_updates(data.server_review_updates);
    ps.set_server_signed_in(data.signed_in);
    ps.set_server_auth_user(data.auth_user.into());
    ps.set_is_reviewer(data.is_reviewer);
    if !data.is_reviewer && ps.get_publish_tab() == 3 {
        ps.set_publish_tab(0);
    }
    ps.set_local_author_key(data.local_key.into());
    ps.set_server_registered_key(data.registered_key.into());
    ps.set_author_key_linked(key_linked);
    ps.set_author_key_mismatch(key_mismatch);

    let st = data.status.unwrap_or_default();
    let my_addons: Vec<PublishAddonItem> = st
        .my_addons
        .into_iter()
        .map(|a| {
            let collaborators: Vec<PublishCollaboratorItem> = a
                .collaborators
                .into_iter()
                .map(|c| PublishCollaboratorItem {
                    discord_id: c.discord_id.into(),
                    username: c.username.into(),
                    approved_at: c.approved_at.into(),
                })
                .collect();
            let pending_collaborators: Vec<PublishCollabRequestItem> =
                a.pending_collaborators.into_iter().map(map_collab_req).collect();
            let sync_files: Vec<PublishSyncFileItem> = a
                .sync_files
                .into_iter()
                .map(|sf| PublishSyncFileItem {
                    target: sf.target.into(),
                    size: app::human_size(sf.size).into(),
                    live: sf.live,
                })
                .collect();
            let is_server_catalog = a.owner_id.is_empty();
            let require_roles_count = a.require_roles.len().min(i32::MAX as usize) as i32;
            let require_roles_csv = a.require_roles.join(", ");
            PublishAddonItem {
                id: a.id.into(),
                name: a.name.into(),
                version: a.version.into(),
                release: a.release as i32,
                path: a.path.into(),
                author: a.author.into(),
                description: a.description.into(),
                repo: a.repo.into(),
                branch: a.branch.into(),
                tags_csv: a.tags.join(", ").into(),
                keywords_csv: a.keywords.join(", ").into(),
                dependencies_csv: a.dependencies.join(", ").into(),
                library: a.library,
                kofi: a.kofi.into(),
                owner_name: a.owner_name.into(),
                is_owner: a.is_owner,
                is_collaborator: a.is_collaborator,
                is_server_catalog,
                require_auth: a.require_auth || require_roles_count > 0,
                require_roles_csv: require_roles_csv.into(),
                require_roles_count,
                warning: a.warning.into(),
                collaborators: ModelRc::from(Rc::new(VecModel::from(collaborators))),
                pending_collaborators: ModelRc::from(Rc::new(VecModel::from(pending_collaborators))),
                sync_files: ModelRc::from(Rc::new(VecModel::from(sync_files))),
            }
        })
        .collect();
    let my_submissions: Vec<PublishSubmissionItem> = st.my_submissions.into_iter().map(map_submission).collect();
    let pending_reviews: Vec<PublishSubmissionItem> = st.pending_reviews.into_iter().map(map_submission).collect();
    let pending_collabs: Vec<PublishCollabRequestItem> = st
        .pending_collaborator_reviews
        .into_iter()
        .map(map_collab_req)
        .collect();
    let total_reviews = (pending_reviews.len() + pending_collabs.len()) as i32;
    let active_policy_roles: HashSet<String> = ps
        .get_policy_roles_csv()
        .split([',', ' ', '\n', '\r', '\t'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let guild_roles: Vec<PublishGuildRoleItem> = st
        .guild_roles
        .into_iter()
        .map(|r| {
            let selected = active_policy_roles.contains(&r.id);
            PublishGuildRoleItem {
                id: r.id.into(),
                name: r.name.into(),
                selected,
            }
        })
        .collect();

    let my_updatable_labels: Vec<SharedString> = my_addons
        .iter()
        .filter(|a| a.is_owner || a.is_collaborator)
        .map(|a| format!("{} ({}) — v{}", a.name, a.id, a.version).into())
        .collect();
    ps.set_my_addons(ModelRc::from(Rc::new(VecModel::from(my_addons))));
    ps.set_my_updatable_addon_labels(ModelRc::from(Rc::new(VecModel::from(my_updatable_labels))));
    ps.set_my_submissions(ModelRc::from(Rc::new(VecModel::from(my_submissions))));
    ps.set_pending_reviews(ModelRc::from(Rc::new(VecModel::from(pending_reviews))));
    ps.set_pending_collab_reviews(ModelRc::from(Rc::new(VecModel::from(pending_collabs))));
    ps.set_pending_review_total(total_reviews);
    ps.set_guild_roles(ModelRc::from(Rc::new(VecModel::from(guild_roles))));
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

fn map_collab_req(r: addon_shared::publish::CollaboratorRequestInfo) -> PublishCollabRequestItem {
    PublishCollabRequestItem {
        request_id: r.request_id.into(),
        addon_id: r.addon_id.into(),
        addon_name: r.addon_name.into(),
        owner_name: r.owner_name.into(),
        collaborator_id: r.collaborator_id.into(),
        collaborator_name: r.collaborator_name.into(),
        status: r.status.into(),
        created_at: r.created_at.into(),
        review_note: r.review_note.into(),
    }
}

fn map_submission(s: addon_shared::publish::SubmissionSummary) -> PublishSubmissionItem {
    let warnings = s.lua_warnings.join(" • ");
    let warning_lines: Vec<SharedString> = s.lua_warnings.into_iter().map(SharedString::from).collect();
    PublishSubmissionItem {
        submission_id: s.submission_id.into(),
        addon_id: s.addon_id.into(),
        name: s.name.into(),
        version: s.version.into(),
        path: s.path.into(),
        description: s.description.into(),
        author: s.author.into(),
        submitter_name: s.submitter_name.into(),
        submitter_id: s.submitter_id.into(),
        is_update: s.is_update,
        status: s.status.into(),
        size: app::human_size(s.zip_size).into(),
        sync_count: s.sync_files.len() as i32,
        warnings: warnings.into(),
        warning_lines: ModelRc::from(Rc::new(VecModel::from(warning_lines))),
        notes: s.notes.into(),
        created_at: s.created_at.into(),
        review_note: s.review_note.into(),
    }
}

/// Parses `#rrggbb`.
pub fn parse_color(hex: &str) -> Option<slint::Color> {
    let v = u32::from_str_radix(hex.strip_prefix('#')?, 16).ok()?;
    Some(slint::Color::from_rgb_u8((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

/// Converts HSV (`h` in `0..360`, `s` and `v` in `0..=1`) to 8-bit RGB.
pub fn hsv_to_rgb(h: f32, s: f32, v: f32) -> (u8, u8, u8) {
    let h = h.rem_euclid(360.0);
    let s = s.clamp(0.0, 1.0);
    let v = v.clamp(0.0, 1.0);
    let c = v * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = v - c;
    let (r1, g1, b1) = match (h / 60.0).floor() as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let to_u8 = |ch: f32| ((ch + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    (to_u8(r1), to_u8(g1), to_u8(b1))
}

/// Converts 8-bit RGB to HSV (`h` in `0..360`, `s` and `v` in `0..=1`).
pub fn rgb_to_hsv(r: u8, g: u8, b: u8) -> (f32, f32, f32) {
    let rf = r as f32 / 255.0;
    let gf = g as f32 / 255.0;
    let bf = b as f32 / 255.0;
    let max = rf.max(gf).max(bf);
    let min = rf.min(gf).min(bf);
    let d = max - min;
    let h = if d <= f32::EPSILON {
        0.0
    } else if (max - rf).abs() <= f32::EPSILON {
        60.0 * (((gf - bf) / d).rem_euclid(6.0))
    } else if (max - gf).abs() <= f32::EPSILON {
        60.0 * (((bf - rf) / d) + 2.0)
    } else {
        60.0 * (((rf - gf) / d) + 4.0)
    };
    let s = if max <= f32::EPSILON { 0.0 } else { d / max };
    (h.rem_euclid(360.0), s, max)
}

/// Generates and caches a smooth anti-aliased 220×220 circular HSV color wheel image on demand.
pub fn color_wheel_image() -> slint::Image {
    COLOR_WHEEL_CACHE.with(|cell| {
        if let Some(img) = cell.borrow().as_ref() {
            return img.clone();
        }
        const SIZE: u32 = 220;
        let center = (SIZE as f32 - 1.0) * 0.5;
        let radius = center - 2.0;
        let mut buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(SIZE, SIZE);
        let pixels = buf.make_mut_slice();
        for y in 0..SIZE {
            for x in 0..SIZE {
                let dx = x as f32 - center;
                let dy = y as f32 - center;
                let dist_px = (dx * dx + dy * dy).sqrt();
                let alpha = ((radius + 0.5 - dist_px) / 1.5).clamp(0.0, 1.0);
                let idx = (y * SIZE + x) as usize;
                if alpha <= 0.0 {
                    pixels[idx] = slint::Rgba8Pixel { r: 0, g: 0, b: 0, a: 0 };
                } else {
                    let sat = (dist_px / radius).clamp(0.0, 1.0);
                    let hue = dy.atan2(dx).to_degrees().rem_euclid(360.0);
                    let (r, g, b) = hsv_to_rgb(hue, sat, 1.0);
                    pixels[idx] = slint::Rgba8Pixel {
                        r,
                        g,
                        b,
                        a: (alpha * 255.0).round().clamp(0.0, 255.0) as u8,
                    };
                }
            }
        }
        let img = slint::Image::from_rgba8(buf);
        *cell.borrow_mut() = Some(img.clone());
        img
    })
}

/// Pushes an `(h, s, v)` color picker state into `SettingsState` (syncing thumb, preview, and `#rrggbb`).
pub fn apply_color_picker_hsv(ui: &AppWindow, h: f32, s: f32, v: f32, sync_hex: bool) {
    let h = h.rem_euclid(360.0);
    let s = s.clamp(0.0, 1.0);
    let v = v.clamp(0.0, 1.0);
    let (fr, fg, fb) = hsv_to_rgb(h, s, 1.0);
    let (r, g, b) = hsv_to_rgb(h, s, v);
    let rad = h.to_radians();
    let dot_x = 0.5 + 0.5 * s * rad.cos();
    let dot_y = 0.5 + 0.5 * s * rad.sin();
    let ss = ui.global::<SettingsState>();
    ss.set_color_picker_dot_x(dot_x);
    ss.set_color_picker_dot_y(dot_y);
    ss.set_color_picker_val(v);
    ss.set_color_picker_full_color(slint::Color::from_rgb_u8(fr, fg, fb));
    ss.set_color_picker_color(slint::Color::from_rgb_u8(r, g, b));
    if sync_hex {
        ss.set_color_picker_hex(format!("#{r:02x}{g:02x}{b:02x}").into());
    }
}

fn color_rgb(c: slint::Color) -> (u8, u8, u8) {
    (c.red(), c.green(), c.blue())
}

fn color_luma(c: slint::Color) -> f32 {
    0.2126 * c.red() as f32 + 0.7152 * c.green() as f32 + 0.0722 * c.blue() as f32
}

fn shift_color(c: slint::Color, delta: i16) -> slint::Color {
    let (r, g, b) = color_rgb(c);
    let clamp = |v: u8| (v as i16 + delta).clamp(0, 255) as u8;
    slint::Color::from_rgb_u8(clamp(r), clamp(g), clamp(b))
}

fn blend_color(fg: slint::Color, bg: slint::Color, fg_weight: f32) -> slint::Color {
    let w = fg_weight.clamp(0.0, 1.0);
    let inv = 1.0 - w;
    let mix = |a: u8, b: u8| ((a as f32) * w + (b as f32) * inv).round().clamp(0.0, 255.0) as u8;
    slint::Color::from_rgb_u8(
        mix(fg.red(), bg.red()),
        mix(fg.green(), bg.green()),
        mix(fg.blue(), bg.blue()),
    )
}

fn with_alpha(c: slint::Color, alpha: u8) -> slint::Color {
    slint::Color::from_argb_u8(alpha, c.red(), c.green(), c.blue())
}

/// Base `(window, bar, card, text)` `#rrggbb` hexes for each built-in theme preset.
pub fn theme_base_hexes(preset: settings::ThemePreset) -> (&'static str, &'static str, &'static str, &'static str) {
    preset.base_hexes()
}

/// Populates the Settings → Appearance custom colour text boxes with the active hex values.
pub fn sync_custom_theme_inputs(ui: &AppWindow, preset: settings::ThemePreset, custom: &settings::CustomThemeColors) {
    let (base_w, base_b, base_c, base_t) = theme_base_hexes(preset);
    let ss = ui.global::<SettingsState>();
    let use_custom = preset == settings::ThemePreset::Custom;
    ss.set_custom_window_hex(
        if use_custom {
            custom.window.as_deref().unwrap_or(base_w)
        } else {
            base_w
        }
        .into(),
    );
    ss.set_custom_bar_hex(
        if use_custom {
            custom.bar.as_deref().unwrap_or(base_b)
        } else {
            base_b
        }
        .into(),
    );
    ss.set_custom_card_hex(
        if use_custom {
            custom.card.as_deref().unwrap_or(base_c)
        } else {
            base_c
        }
        .into(),
    );
    ss.set_custom_text_hex(
        if use_custom {
            custom.text.as_deref().unwrap_or(base_t)
        } else {
            base_t
        }
        .into(),
    );
}

/// Updates only one Settings → Appearance custom colour text box so unsaved edits in other slots stay intact.
pub fn sync_custom_theme_input_slot(
    ui: &AppWindow,
    preset: settings::ThemePreset,
    custom: &settings::CustomThemeColors,
    slot: &str,
) {
    let (base_w, base_b, base_c, base_t) = theme_base_hexes(preset);
    let ss = ui.global::<SettingsState>();
    let use_custom = preset == settings::ThemePreset::Custom;
    let pick = |val: Option<&str>, base: &str| SharedString::from(if use_custom { val.unwrap_or(base) } else { base });
    match slot {
        "window" => ss.set_custom_window_hex(pick(custom.window.as_deref(), base_w)),
        "bar" => ss.set_custom_bar_hex(pick(custom.bar.as_deref(), base_b)),
        "card" => ss.set_custom_card_hex(pick(custom.card.as_deref(), base_c)),
        "text" => ss.set_custom_text_hex(pick(custom.text.as_deref(), base_t)),
        _ => {}
    }
}

/// Applies the active accent colour, theme preset, and any custom palette overrides to `Theme` and `Colors`.
pub fn apply_theme(
    ui: &AppWindow,
    preset: settings::ThemePreset,
    custom: &settings::CustomThemeColors,
    accent_hex: &str,
) {
    if let Some(accent) = parse_color(accent_hex) {
        let theme = ui.global::<Theme>();
        theme.set_accent(accent);
        theme.set_on_accent(if color_luma(accent) > 140.0 {
            slint::Color::from_rgb_u8(0, 0, 0)
        } else {
            slint::Color::from_rgb_u8(255, 255, 255)
        });
    }

    let (base_w, base_b, base_c, base_t) = theme_base_hexes(preset);
    let pick = |override_hex: Option<&str>, fallback: &str| {
        if preset == settings::ThemePreset::Custom {
            override_hex.and_then(parse_color)
        } else {
            None
        }
        .or_else(|| parse_color(fallback))
        .unwrap_or_else(|| slint::Color::from_rgb_u8(0x17, 0x17, 0x1a))
    };

    let window = pick(custom.window.as_deref(), base_w);
    let bar = pick(custom.bar.as_deref(), base_b);
    let card = pick(custom.card.as_deref(), base_c);
    let text = pick(custom.text.as_deref(), base_t);

    let is_light = color_luma(window) > 128.0;
    let is_hc = preset == settings::ThemePreset::HighContrast;
    let dir: i16 = if is_light { -1 } else { 1 };

    let card_hover = shift_color(card, dir * if is_hc { 14 } else { 6 });
    let card_expanded = shift_color(card, dir * if is_hc { 10 } else { 4 });
    let section = if is_light {
        blend_color(window, bar, 0.55)
    } else {
        blend_color(card, window, 0.60)
    };
    let section_hover = shift_color(section, dir * if is_hc { 14 } else { 7 });
    let surface_alt = if is_light {
        shift_color(window, -5)
    } else {
        blend_color(card, window, 0.35)
    };
    let inset = if is_light {
        shift_color(window, -8)
    } else {
        shift_color(window, 3)
    };

    let ink = if is_light {
        slint::Color::from_rgb_u8(0, 0, 0)
    } else {
        slint::Color::from_rgb_u8(255, 255, 255)
    };
    let (border_a, divider_a, fill_a, hover_a, pressed_a, disabled_a, switch_a) = if is_hc {
        (0x68, 0x40, 0x20, 0x34, 0x46, 0x10, 0x48)
    } else if is_light {
        (0x22, 0x14, 0x0d, 0x18, 0x24, 0x08, 0x30)
    } else {
        (0x17, 0x0e, 0x10, 0x1c, 0x26, 0x08, 0x24)
    };

    let (soft_w, muted_w) = if is_hc {
        (0.92, 0.78)
    } else if is_light {
        (0.78, 0.55)
    } else {
        (0.82, 0.58)
    };

    let colors = ui.global::<Colors>();
    colors.set_window(window);
    colors.set_bar(bar);
    colors.set_card(card);
    colors.set_card_hover(card_hover);
    colors.set_card_expanded(card_expanded);
    colors.set_section(section);
    colors.set_section_hover(section_hover);
    colors.set_surface_alt(surface_alt);
    colors.set_inset(inset);
    colors.set_border(with_alpha(ink, border_a));
    colors.set_divider(with_alpha(ink, divider_a));
    colors.set_subtle_fill(with_alpha(ink, fill_a));
    colors.set_subtle_hover(with_alpha(ink, hover_a));
    colors.set_subtle_pressed(with_alpha(ink, pressed_a));
    colors.set_subtle_disabled(with_alpha(ink, disabled_a));
    colors.set_switch_off(with_alpha(ink, switch_a));
    colors.set_text(text);
    colors.set_text_soft(blend_color(text, card, soft_w));
    colors.set_muted(blend_color(text, card, muted_w));
    if is_light {
        colors.set_ok(slint::Color::from_rgb_u8(0x1c, 0x82, 0x46));
        colors.set_attention(slint::Color::from_rgb_u8(0xb5, 0x67, 0x00));
        colors.set_on_attention(slint::Color::from_rgb_u8(0xff, 0xff, 0xff));
        colors.set_error(slint::Color::from_rgb_u8(0xc9, 0x2a, 0x2a));
        colors.set_members(slint::Color::from_rgb_u8(0x6b, 0x4f, 0xd6));
        colors.set_live(slint::Color::from_rgb_u8(0x0d, 0x85, 0x76));
    } else {
        colors.set_ok(slint::Color::from_rgb_u8(0x5c, 0xc8, 0x78));
        colors.set_attention(slint::Color::from_rgb_u8(0xf0, 0xa0, 0x30));
        colors.set_on_attention(slint::Color::from_rgb_u8(0x14, 0x10, 0x08));
        colors.set_error(slint::Color::from_rgb_u8(0xff, 0x70, 0x70));
        colors.set_members(slint::Color::from_rgb_u8(0x9b, 0x87, 0xf5));
        colors.set_live(slint::Color::from_rgb_u8(0x3e, 0xc9, 0xb6));
    }
}

/// Populates static models that never change during the window's lifetime.
pub fn init_static_models(ui: &AppWindow) {
    let sort_names: Vec<SharedString> = settings::SortBy::ALL.iter().map(|s| s.label().into()).collect();
    ui.set_sort_names(ModelRc::from(Rc::new(VecModel::from(sort_names))));
}

pub fn apply(ui: &AppWindow, s: app::Snapshot, grid_columns: usize, signing_in: &HashSet<String>) {
    let ss = ui.global::<SettingsState>();
    if !ss.get_color_picker_open() {
        apply_theme(ui, s.theme, &s.custom_theme, &s.accent);
    }
    ss.set_theme_preset(s.theme.key().into());
    ss.set_theme_export_code(s.theme_export_code.into());
    ss.set_saved_install_dir(s.install_dir.clone().into());
    ss.set_saved_accent(s.accent.clone().into());
    ss.set_saved_self_update_url(s.self_update_url.clone().into());
    ss.set_saved_self_update_key(s.self_update_key.clone().into());
    ss.set_allow_http(s.allow_http);
    ss.set_allow_unsigned(s.allow_unsigned);
    ss.set_use_gpu(s.renderer == settings::Renderer::OpenGl);
    ss.set_installed_first(s.installed_first);
    ui.set_sort_index(settings::SortBy::ALL.iter().position(|x| *x == s.sort).unwrap_or(0) as i32);
    ui.set_sort_descending(s.descending);
    ui.set_installed_first(s.installed_first);
    ui.set_grid_view(s.view_mode == settings::ViewMode::Grid);
    ui.set_sidebar_open(s.sidebar_open);
    ui.set_selected_source(s.selected_source.into());
    let selected_source_name = s
        .sidebar_sources
        .iter()
        .find(|it| it.selected)
        .map(|it| it.name.clone())
        .unwrap_or_default();
    ui.set_selected_source_name(selected_source_name.into());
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
    ui.set_filter_index(s.filter.index());
    ui.set_count_all(s.filter_counts.all as i32);
    ui.set_count_installed(s.filter_counts.installed as i32);
    ui.set_count_updates(s.filter_counts.updates as i32);
    ui.set_count_disabled(s.filter_counts.disabled as i32);
    ui.set_count_warnings(s.filter_counts.warnings as i32);
    ui.set_pending_update_count(s.pending_update_count as i32);
    ss.set_autostart_supported(s.autostart_supported);
    ss.set_autostart_enabled(s.autostart_enabled);
    ui.set_show_autostart_prompt(s.show_autostart_prompt);
    ui.set_last_refreshed_label(s.last_refreshed_label.into());
    ui.set_has_sources(!s.sources.is_empty());
    ss.set_has_classic_catalog(s.sources.iter().any(|src| src.url == api::CLASSIC_CATALOG_URL));
    ui.set_addon_count(s.shown_addon_count as i32);
    ui.set_total_addon_count(s.total_addon_count as i32);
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
            app::Item::Addon(r) if format!("{}|{}", r.source_url, r.id) == open_key => {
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
    ICON_SLOTS.with(|cell| *cell.borrow_mut() = icon_slots);
    ui.set_total_pending_reviews(total_pending_reviews.min(i32::MAX as usize) as i32);
    ui.set_busy(s.busy);
    ss.set_settings_path(s.settings_path.into());
    ss.set_auto_detect_install_dir(s.auto_detect_install_dir);
    ss.set_auto_update(s.auto_update);
    ss.set_update_interval(s.update_interval_minutes as i32);
    ss.set_tray_notifications(s.tray_notifications);
    ss.set_app_version(s.app_version.into());
    ss.set_self_update_enabled(s.self_update_enabled);
    ss.set_app_update_pinned_key(s.self_update_key.into());
    ss.set_app_update_key_locked(s.app_update_key_locked);
    ss.set_app_update_status(s.app_update_status.into());
    ss.set_app_update_version(s.app_update_version.into());
    ss.set_app_update_notes_blocks(cached_app_update_notes_blocks(&s.app_update_notes));
    ss.set_app_update_notes(s.app_update_notes.into());
    ss.set_app_update_banner(s.app_update_banner);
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
fn sync_vec_model<T: Clone + 'static>(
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
fn sync_list_items(ui: &AppWindow, items: Vec<ListItem>) {
    sync_vec_model(ui.get_items(), items, list_item_eq, |m| ui.set_items(m));
}

fn empty_list_item() -> ListItem {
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
fn build_list_items(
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
                if let Some(src) = first.icon_source.clone() {
                    icon_slots.entry(src).or_default().push(IconSlot::GridCard(row_idx, 0));
                }
                cards.push(addon_row(*first, expanded_key, active_tags, expanded_details));
                while cards.len() < cols && matches!(iter.peek(), Some(app::Item::Addon(_))) {
                    if let Some(app::Item::Addon(next)) = iter.next() {
                        let col_idx = cards.len();
                        if let Some(src) = next.icon_source.clone() {
                            icon_slots
                                .entry(src)
                                .or_default()
                                .push(IconSlot::GridCard(row_idx, col_idx));
                        }
                        cards.push(addon_row(*next, expanded_key, active_tags, expanded_details));
                    }
                }
                out.push(ListItem {
                    kind: "addon-grid-row".into(),
                    grid_cols: cols as i32,
                    grid_cards: ModelRc::from(Rc::new(VecModel::from(cards))),
                    ..empty_list_item()
                });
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
                out.push(list_item(
                    app::Item::Addon(r),
                    signing_in,
                    expanded_key,
                    active_tags,
                    expanded_details,
                ));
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
fn addon_monogram(name: &str) -> String {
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

fn format_compact_metrics(like_percentage: Option<u8>, downloads: u64) -> String {
    match (like_percentage, downloads > 0) {
        (Some(pct), true) => format!("{pct}% · {}", compact_count(downloads)),
        (Some(pct), false) => format!("{pct}%"),
        (None, true) => compact_count(downloads),
        (None, false) => String::new(),
    }
}

/// Converts up to `limit` [`app::ReadmeBlock`]s into a Slint model.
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

/// Builds the single expanded details payload for the currently expanded card.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsv_rgb_round_trip_and_wheel_image() {
        for (r, g, b) in [
            (0xff, 0x00, 0x00),
            (0x00, 0xff, 0x00),
            (0x00, 0x00, 0xff),
            (0x60, 0xcd, 0xff),
            (0x17, 0x17, 0x1a),
            (0xff, 0xff, 0xff),
            (0x00, 0x00, 0x00),
        ] {
            let (h, s, v) = rgb_to_hsv(r, g, b);
            let (r2, g2, b2) = hsv_to_rgb(h, s, v);
            assert!(
                r.abs_diff(r2) <= 1 && g.abs_diff(g2) <= 1 && b.abs_diff(b2) <= 1,
                "round-trip mismatch for ({r},{g},{b}) -> ({h},{s},{v}) -> ({r2},{g2},{b2})"
            );
        }
        let img = color_wheel_image();
        assert_eq!((img.size().width, img.size().height), (220, 220));
    }

    #[test]
    fn formats_compact_metrics() {
        assert_eq!(format_compact_metrics(Some(96), 1_200), "96% · 1.2k");
        assert_eq!(format_compact_metrics(Some(100), 3_400_000), "100% · 3.4M");
        assert_eq!(format_compact_metrics(Some(88), 0), "88%");
        assert_eq!(format_compact_metrics(None, 420), "420");
        assert_eq!(format_compact_metrics(None, 0), "");
    }

    #[test]
    fn computes_responsive_grid_columns() {
        assert_eq!(grid_columns_for_width(880.0, true), 2);
        assert_eq!(grid_columns_for_width(880.0, false), 2);
        assert_eq!(grid_columns_for_width(640.0, true), 1);
        assert_eq!(grid_columns_for_width(640.0, false), 2);
        assert_eq!(grid_columns_for_width(1220.0, true), 3);
        assert_eq!(grid_columns_for_width(1000.0, false), 3);
        assert_eq!(grid_columns_for_width(1580.0, true), 4);
        assert_eq!(grid_columns_for_width(1360.0, false), 4);
    }

    #[test]
    fn builds_two_letter_monogram_with_short_name_fallbacks() {
        assert_eq!(addon_monogram("Accountant"), "AC");
        assert_eq!(addon_monogram("Local Marks"), "LO");
        assert_eq!(addon_monogram("<TnT> Raid Tools"), "TN");
        assert_eq!(addon_monogram("X-Up"), "XU");
        assert_eq!(addon_monogram("3D Map"), "DM");
        assert_eq!(addon_monogram("X"), "X");
        assert_eq!(addon_monogram("a!"), "A");
        assert_eq!(addon_monogram("A1"), "A1");
        assert_eq!(addon_monogram("42"), "42");
        assert_eq!(addon_monogram("7"), "7");
        assert_eq!(addon_monogram(""), "?");
        assert_eq!(addon_monogram("---"), "?");
        assert_eq!(addon_monogram("ß"), "SS");
    }

    #[test]
    fn app_window_renders_list_grid_and_expanded_without_recursion() {
        crate::ui_tests::run_on_ui_thread(|| {
            use slint::platform::software_renderer::Rgb565Pixel;

            let (ui, win) = crate::ui_tests::create_headless_window();
            win.set_size(slint::PhysicalSize::new(900, 640));

            let mut buf = vec![Rgb565Pixel(0); 900 * 640];
            let mut render = || {
                slint::platform::update_timers_and_animations();
                win.draw_if_needed(|renderer| {
                    renderer.render(&mut buf, 900);
                });
            };

            // 1. Empty initial render.
            render();

            // 2. List mode with source heading + two addons (and expand one).
            let sample_addon = |id: &str| AddonRow {
                source_url: "https://example.test".into(),
                id: id.into(),
                name: format!("Addon {id}").into(),
                description: "Sample addon".into(),
                ..AddonRow::default()
            };
            let list_items = vec![
                ListItem {
                    kind: "source".into(),
                    title: "Test Server".into(),
                    key: "https://example.test".into(),
                    section: "server".into(),
                    section_has_body: true,
                    count: 2,
                    ..empty_list_item()
                },
                ListItem {
                    kind: "addon".into(),
                    addon: sample_addon("a1"),
                    section_first: true,
                    ..empty_list_item()
                },
                ListItem {
                    kind: "addon".into(),
                    addon: sample_addon("a2"),
                    section_last: true,
                    ..empty_list_item()
                },
            ];
            sync_list_items(&ui, list_items.clone());
            render();

            ui.set_expanded_key("https://example.test|a1".into());
            ui.set_expanded_details(AddonDetails {
                release_notes: "## Changes\n- Added feature\n- Fixed bug".into(),
                release_notes_blocks: markdown_text_blocks("## Changes\n- Added feature\n- Fixed bug"),
                ..AddonDetails::default()
            });
            sync_list_items(&ui, list_items);
            render();

            // 3. Grid mode with expanded card.
            let grid_items = vec![
                ListItem {
                    kind: "source".into(),
                    title: "Test Server".into(),
                    key: "https://example.test".into(),
                    section: "server".into(),
                    section_has_body: true,
                    count: 2,
                    ..empty_list_item()
                },
                ListItem {
                    kind: "addon-grid-row".into(),
                    grid_cols: 2,
                    section_first: true,
                    section_last: true,
                    grid_cards: ModelRc::from(Rc::new(VecModel::from(vec![sample_addon("a1"), sample_addon("a2")]))),
                    ..empty_list_item()
                },
            ];
            ui.set_grid_view(true);
            sync_list_items(&ui, grid_items);
            render();
        });
    }
}
