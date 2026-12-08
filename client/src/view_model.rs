//! Slint view-model mapping, UI-thread image cache, and responsive grid helpers.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    rc::Rc,
    sync::{Arc, Weak},
};

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::{
    api, app, markdown, settings, AddonRow, AppWindow, ChangelogItem, Fact, FileEntry, ListItem, MarkdownBlock,
    PublishAddonItem, PublishCollabRequestItem, PublishCollaboratorItem, PublishGuildRoleItem, PublishState,
    PublishSubmissionItem, PublishSyncFileItem, SettingsState, SidebarSourceItem, SourceItem, Theme, UpdatePreviewItem,
};

thread_local! {
    /// UI-thread cache mapping live `Arc<DecodedImage>` pointers to `slint::Image` handles.
    static IMAGE_CACHE: RefCell<HashMap<usize, (Weak<markdown::DecodedImage>, slint::Image)>> =
        RefCell::new(HashMap::new());
    /// Memoized parsed Markdown blocks for `app_update_notes` so repeated `apply()` calls avoid re-parsing.
    static APP_UPDATE_NOTES_CACHE: RefCell<(String, ModelRc<MarkdownBlock>)> =
        RefCell::new((String::new(), ModelRc::default()));
}

pub fn cached_slint_image(img: &Arc<markdown::DecodedImage>) -> slint::Image {
    let key = Arc::as_ptr(img) as usize;
    IMAGE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some((weak, existing)) = cache.get(&key) {
            if weak.strong_count() > 0 {
                return existing.clone();
            }
        }
        if cache.len() >= 256 {
            cache.retain(|_, (w, _)| w.strong_count() > 0);
        }
        let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&img.rgba, img.width, img.height);
        let slint_img = slint::Image::from_rgba8(buf);
        cache.insert(key, (Arc::downgrade(img), slint_img.clone()));
        slint_img
    })
}

/// Drops all cached Slint image handles (called when closing the window to tray).
pub fn clear_image_cache() {
    IMAGE_CACHE.with(|c| c.borrow_mut().clear());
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
    let content = logical_window_width - if sidebar_open { 204.0 } else { 0.0 };
    if content >= 1200.0 {
        4
    } else if content >= 880.0 {
        3
    } else if content >= 560.0 {
        2
    } else {
        1
    }
}

/// Computes the responsive grid column count for the current live window size.
pub fn window_grid_columns(ui: &AppWindow, sidebar_override: Option<bool>) -> usize {
    let scale = ui.window().scale_factor().max(0.5);
    let phys_w = ui.window().size().width;
    let logical_w = if phys_w > 0 { phys_w as f32 / scale } else { 860.0 };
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

    ps.set_my_addons(ModelRc::from(Rc::new(VecModel::from(my_addons))));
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
        warnings: s.lua_warnings.join(" • ").into(),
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

/// Populates static models that never change during the window's lifetime.
pub fn init_static_models(ui: &AppWindow) {
    let sort_names: Vec<SharedString> = settings::SortBy::ALL.iter().map(|s| s.label().into()).collect();
    ui.set_sort_names(ModelRc::from(Rc::new(VecModel::from(sort_names))));
}

pub fn apply(ui: &AppWindow, s: app::Snapshot, grid_columns: usize, signing_in: &HashSet<String>) {
    if let Some(accent) = parse_color(&s.accent) {
        let theme = ui.global::<Theme>();
        theme.set_accent(accent);
        // Dark text on light accents, white on dark ones.
        let luminance = 0.2126 * accent.red() as f32 + 0.7152 * accent.green() as f32 + 0.0722 * accent.blue() as f32;
        theme.set_on_accent(if luminance > 140.0 {
            slint::Color::from_rgb_u8(0, 0, 0)
        } else {
            slint::Color::from_rgb_u8(255, 255, 255)
        });
    }
    let ss = ui.global::<SettingsState>();
    ss.set_allow_http(s.allow_http);
    ss.set_allow_unsigned(s.allow_unsigned);
    ss.set_use_gpu(s.renderer == settings::Renderer::OpenGl);
    ui.set_sort_index(settings::SortBy::ALL.iter().position(|x| *x == s.sort).unwrap_or(0) as i32);
    ui.set_sort_descending(s.descending);
    ui.set_installed_first(s.installed_first);
    ui.set_grid_view(s.view_mode == settings::ViewMode::Grid);
    ui.set_sidebar_open(s.sidebar_open);
    ui.set_selected_source(s.selected_source.into());
    let has_servers = s.sidebar_sources.iter().any(|it| it.kind == "server");
    let has_local = s
        .sidebar_sources
        .iter()
        .any(|it| matches!(it.kind, "github" | "local" | "other"));
    let sidebar_items: Vec<SidebarSourceItem> = s
        .sidebar_sources
        .into_iter()
        .map(|it| SidebarSourceItem {
            key: it.key.into(),
            name: it.name.into(),
            kind: it.kind.into(),
            initial: it.initial.into(),
            count: it.count as i32,
            updates: it.updates as i32,
            status_tone: it.status_tone.into(),
            selected: it.selected,
        })
        .collect();
    ui.set_sidebar_has_servers(has_servers);
    ui.set_sidebar_has_local(has_local);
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
    let expanded_before = ui.get_expanded_key().to_string();
    let items: Vec<ListItem> = build_list_items(s.items, s.view_mode, grid_columns, signing_in, &expanded_before);
    if ui.get_show_readme() {
        let open_key = ui.get_readme_dialog_key().to_string();
        let blocks = items.iter().find_map(|it| {
            if it.kind == "addon" && format!("{}|{}", it.addon.source_url, it.addon.id) == open_key {
                Some(it.addon.readme_blocks.clone())
            } else if it.kind == "addon-grid-row" {
                use slint::Model;
                (0..it.grid_cards.row_count()).find_map(|i| {
                    let card = it.grid_cards.row_data(i)?;
                    (format!("{}|{}", card.source_url, card.id) == open_key).then_some(card.readme_blocks)
                })
            } else {
                None
            }
        });
        if let Some(blocks) = blocks {
            ui.set_readme_dialog_blocks(blocks);
        }
    }
    if !expanded_before.is_empty() && !items_contain_expanded(&items, &expanded_before) {
        ui.set_expanded_key("".into());
        ui.set_expanded_row_y(-1.0);
        ui.set_expanded_base_viewport_h(0.0);
    }
    sync_list_items(ui, items);
    let mut total_pending_reviews: usize = 0;
    let sources: Vec<SourceItem> = s
        .sources
        .iter()
        .map(|src| {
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
            SourceItem {
                name: src.name.clone().into(),
                url: src.url.clone().into(),
                key: src.key.clone().unwrap_or_default().into(),
                kind: src.kind.key().into(),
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

fn items_contain_expanded(items: &[ListItem], expanded_key: &str) -> bool {
    use slint::Model;
    items.iter().any(|it| {
        if it.kind == "addon" {
            format!("{}|{}", it.addon.source_url, it.addon.id) == expanded_key
        } else if it.kind == "addon-grid-row" {
            (0..it.grid_cards.row_count()).any(|i| {
                it.grid_cards
                    .row_data(i)
                    .is_some_and(|c| format!("{}|{}", c.source_url, c.id) == expanded_key)
            })
        } else {
            false
        }
    })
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
        && a.long_description == b.long_description
        && a.release_notes == b.release_notes
        && a.readme_loading == b.readme_loading
        && a.readme_source == b.readme_source
        && a.readme_repo == b.readme_repo
        && a.readme_branch == b.readme_branch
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
        && a.dependents_warning == b.dependents_warning
        && a.metrics == b.metrics
        && a.note == b.note
        && a.action == b.action
        && a.installed == b.installed
        && a.folder_path == b.folder_path
        && model_eq(&a.tags, &b.tags, |x, y| x == y)
        && model_eq(&a.facts, &b.facts, |x, y| x == y)
        && model_eq(&a.files, &b.files, |x, y| x == y)
        && model_eq(&a.release_notes_blocks, &b.release_notes_blocks, |x, y| x == y)
        && model_eq(&a.readme_blocks, &b.readme_blocks, |x, y| x == y)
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
        && a.initial == b.initial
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
        initial: "".into(),
        section_has_body: false,
        section_first: false,
        section_last: false,
        grid_cols: 0,
        addon: AddonRow::default(),
        grid_cards: ModelRc::default(),
    }
}

fn build_list_items(
    items: Vec<app::Item>,
    view_mode: settings::ViewMode,
    grid_columns: usize,
    signing_in: &HashSet<String>,
    expanded_key: &str,
) -> Vec<ListItem> {
    let cols = grid_columns.clamp(1, 4);
    let mut out = Vec::with_capacity(items.len());
    let mut iter = items.into_iter().peekable();
    while let Some(item) = iter.next() {
        match item {
            app::Item::Addon(first) if view_mode == settings::ViewMode::Grid => {
                let mut cards = Vec::with_capacity(cols);
                cards.push(addon_row(*first, expanded_key));
                while cards.len() < cols && matches!(iter.peek(), Some(app::Item::Addon(_))) {
                    if let Some(app::Item::Addon(next)) = iter.next() {
                        cards.push(addon_row(*next, expanded_key));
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
                let needs_signin_card =
                    !h.collapsed && h.auth_enabled && h.auth_required && h.auth_user.is_empty() && h.count == 0;
                let heading_item = source_heading_item(h, signing_in);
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
            other => out.push(list_item(other, signing_in, expanded_key)),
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
        (Some(pct), true) => format!("★ {pct}% · {}", compact_count(downloads)),
        (Some(pct), false) => format!("★ {pct}%"),
        (None, true) => compact_count(downloads),
        (None, false) => String::new(),
    }
}

/// Converts one [`app::Row`] into a Slint [`AddonRow`].
fn addon_row(r: app::Row, expanded_key: &str) -> AddonRow {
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
    let release_notes_blocks = if is_expanded {
        markdown_text_blocks(&r.details.release_notes)
    } else {
        ModelRc::default()
    };
    AddonRow {
        source_url: r.source_url.into(),
        id: r.id.into(),
        name: r.name.into(),
        alias: r.alias.into(),
        author: r.author.into(),
        description: r.description.into(),
        long_description: r.details.long_description.into(),
        release_notes_blocks,
        release_notes: r.details.release_notes.into(),
        readme_blocks: if r.details.readme_blocks.is_empty() {
            ModelRc::default()
        } else {
            ModelRc::from(Rc::new(VecModel::from(
                r.details
                    .readme_blocks
                    .into_iter()
                    .map(|b| {
                        let (image, has_image, image_width, image_height) = match &b.image {
                            Some(img) => (cached_slint_image(img), true, img.width as i32, img.height as i32),
                            None => (slint::Image::default(), false, 0, 0),
                        };
                        MarkdownBlock {
                            kind: b.kind.into(),
                            text: b.text.into(),
                            prefix: b.prefix.into(),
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
        },
        readme_loading: r.details.readme_loading,
        readme_source: r.details.readme_source.into(),
        readme_repo: r.details.readme_repo.into(),
        readme_branch: r.details.readme_branch.into(),
        facts: if r.details.facts.is_empty() {
            ModelRc::default()
        } else {
            ModelRc::from(Rc::new(VecModel::from(
                r.details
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
        files: if r.details.files.is_empty() {
            ModelRc::default()
        } else {
            ModelRc::from(Rc::new(VecModel::from(
                r.details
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
        tags: if r.tags.is_empty() {
            ModelRc::default()
        } else {
            ModelRc::from(Rc::new(VecModel::from(
                r.tags.into_iter().map(SharedString::from).collect::<Vec<_>>(),
            )))
        },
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
        dependents_warning: dependents_warning.into(),
        metrics: metrics.into(),
        note: r.note.into(),
        action: r.action.into(),
        installed: r.installed,
        folder_path: r.folder_path.into(),
    }
}

fn source_heading_item(h: app::SourceHeading, signing_in: &HashSet<String>) -> ListItem {
    let is_signing_in = signing_in.contains(&h.key);
    ListItem {
        kind: "source".into(),
        section: match h.key.as_str() {
            app::LOCAL_SECTION | app::DETECTED_SECTION => "local",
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
        key: h.key.into(),
        ..empty_list_item()
    }
}

/// One entry of the window's list model.
fn list_item(item: app::Item, signing_in: &HashSet<String>, expanded_key: &str) -> ListItem {
    let empty = empty_list_item();
    match item {
        app::Item::Source(h) => source_heading_item(h, signing_in),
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
            addon: addon_row(*r, expanded_key),
            ..empty
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_compact_metrics() {
        assert_eq!(format_compact_metrics(Some(96), 1_200), "★ 96% · 1.2k");
        assert_eq!(format_compact_metrics(Some(100), 3_400_000), "★ 100% · 3.4M");
        assert_eq!(format_compact_metrics(Some(88), 0), "★ 88%");
        assert_eq!(format_compact_metrics(None, 420), "420");
        assert_eq!(format_compact_metrics(None, 0), "");
    }

    #[test]
    fn computes_responsive_grid_columns() {
        assert_eq!(grid_columns_for_width(860.0, true), 2);
        assert_eq!(grid_columns_for_width(860.0, false), 2);
        assert_eq!(grid_columns_for_width(640.0, true), 1);
        assert_eq!(grid_columns_for_width(640.0, false), 2);
        assert_eq!(grid_columns_for_width(1100.0, true), 3);
        assert_eq!(grid_columns_for_width(900.0, false), 3);
        assert_eq!(grid_columns_for_width(1420.0, true), 4);
        assert_eq!(grid_columns_for_width(1220.0, false), 4);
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
                release_notes: "## Changes\n- Added feature\n- Fixed bug".into(),
                release_notes_blocks: markdown_text_blocks("## Changes\n- Added feature\n- Fixed bug"),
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
