//! Building the window's addon list, filter counts, sorting, search, and details.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::Arc,
};

use addon_shared::{is_valid_github_repo, parse_public_key, AddonInfo};

use crate::{
    api::RemoteAddon,
    detected::{CamAddon, DetectedAddon, DetectedOrigin},
    markdown::{self, AllowedOrigin, ImageSource},
    self_update::CURRENT_VERSION,
    settings::{ManagedAddon, SortBy, Source, SourceKind},
};

use super::ops::readme_cache_key;
use super::*;

/// Precomputed lookup maps per snapshot pass to keep rendering O(N + D + M).
struct RowIndex<'a> {
    managed_by_id: HashMap<&'a str, &'a ManagedAddon>,
    detected_by_folder_lower: HashMap<String, Vec<&'a DetectedAddon>>,
    unmanaged_detected: Vec<&'a DetectedAddon>,
    unmanaged_by_folder_lower: HashMap<String, &'a DetectedAddon>,
    /// dependency key (lowercased) -> list of `(owner_id_lower, owner_path_lower, display_name)`.
    dependents_by_key_lower: HashMap<String, Vec<(String, String, String)>>,
    offered_folders_lower: HashSet<String>,
    allowed_hosts: Vec<AllowedOrigin>,
    allow_http_images: bool,
}

struct SectionBuildState<'a> {
    items: &'a mut Vec<Item>,
    query_tokens: &'a [String],
    filtering: bool,
    force_expanded: bool,
    counts: &'a mut FilterCounts,
    seen_for_counts: &'a mut HashSet<(String, String)>,
    seen_installed_ids: &'a mut HashSet<String>,
    seen_disabled_ids: &'a mut HashSet<String>,
    seen_shown: &'a mut HashSet<(String, String)>,
}

struct IconLookup<'a> {
    icon: Option<&'a str>,
    source_base: Option<&'a str>,
    repo: &'a str,
    branch: &'a str,
    local_dir: Option<&'a Path>,
    allowed_hosts: &'a [AllowedOrigin],
    allow_http: bool,
}

struct ReadmeLookup<'a> {
    repo: &'a str,
    branch: &'a str,
    local_readme: Option<&'a str>,
    local_dir: Option<&'a Path>,
    card_key: Option<&'a str>,
    allowed_hosts: &'a [AllowedOrigin],
    allow_http: bool,
}

impl<'a> RowIndex<'a> {
    fn build(app: &'a App) -> Self {
        let managed_by_id: HashMap<&'a str, &'a ManagedAddon> =
            app.settings.addons.iter().map(|m| (m.id.as_str(), m)).collect();

        let mut detected_by_folder_lower: HashMap<String, Vec<&'a DetectedAddon>> =
            HashMap::with_capacity(app.detected.len());
        for d in &app.detected {
            detected_by_folder_lower
                .entry(d.folder.to_ascii_lowercase())
                .or_default()
                .push(d);
        }

        // Index managed addons by lowercased folder/id for O(1) unmanaged filtering.
        let mut managed_folders_lower: HashMap<String, Vec<&'a ManagedAddon>> =
            HashMap::with_capacity(app.settings.addons.len() * 2);
        for m in &app.settings.addons {
            if !m.path.is_empty() {
                managed_folders_lower
                    .entry(m.path.to_ascii_lowercase())
                    .or_default()
                    .push(m);
            }
            managed_folders_lower
                .entry(m.id.to_ascii_lowercase())
                .or_default()
                .push(m);
        }

        let mut unmanaged_detected = Vec::new();
        let mut unmanaged_by_folder_lower: HashMap<String, &'a DetectedAddon> = HashMap::new();
        for d in &app.detected {
            let folder_lower = d.folder.to_ascii_lowercase();
            let is_managed = managed_folders_lower
                .get(&folder_lower)
                .is_some_and(|list| list.iter().any(|m| app.same_dir_cached(&m.install_dir, &d.install_dir)));
            if !is_managed {
                unmanaged_detected.push(d);
                unmanaged_by_folder_lower.entry(folder_lower).or_insert(d);
            }
        }

        let mut dependents_by_key_lower: HashMap<String, Vec<(String, String, String)>> = HashMap::new();
        for other in &app.settings.addons {
            if other.dependencies.is_empty() {
                continue;
            }
            let owner_id = other.id.to_ascii_lowercase();
            let owner_path = other.path.to_ascii_lowercase();
            for dep in &other.dependencies {
                dependents_by_key_lower
                    .entry(dep.to_ascii_lowercase())
                    .or_default()
                    .push((owner_id.clone(), owner_path.clone(), other.name.clone()));
            }
        }
        for d in &unmanaged_detected {
            if let DetectedOrigin::ClassicManager(cam) = &d.origin {
                if cam.dependencies.is_empty() {
                    continue;
                }
                let display = if !cam.alias.trim().is_empty() {
                    cam.alias.trim().to_string()
                } else {
                    d.folder.replace('_', " ")
                };
                let owner_folder = d.folder.to_ascii_lowercase();
                for dep in &cam.dependencies {
                    dependents_by_key_lower
                        .entry(dep.to_ascii_lowercase())
                        .or_default()
                        .push((owner_folder.clone(), owner_folder.clone(), display.clone()));
                }
            }
        }

        let mut offered_folders_lower = HashSet::new();
        for s in &app.settings.sources {
            if let Some(Ok(list)) = app.remote.get(&s.url) {
                for r in list {
                    if !r.info.path.is_empty() {
                        offered_folders_lower.insert(r.info.path.to_ascii_lowercase());
                    }
                    if !r.info.id.is_empty() {
                        offered_folders_lower.insert(r.info.id.to_ascii_lowercase());
                    }
                }
            }
        }

        let allowed_hosts = app.allowed_image_origins();
        let allow_http_images = app.allow_http_images();

        RowIndex {
            managed_by_id,
            detected_by_folder_lower,
            unmanaged_detected,
            unmanaged_by_folder_lower,
            dependents_by_key_lower,
            offered_folders_lower,
            allowed_hosts,
            allow_http_images,
        }
    }

    fn detected_for_managed(&self, app: &App, m: &ManagedAddon) -> Option<&'a DetectedAddon> {
        if !m.path.is_empty() {
            if let Some(list) = self.detected_by_folder_lower.get(&m.path.to_ascii_lowercase()) {
                if let Some(&d) = list
                    .iter()
                    .find(|d| app.same_dir_cached(&m.install_dir, &d.install_dir))
                {
                    return Some(d);
                }
            }
        }
        if let Some(list) = self.detected_by_folder_lower.get(&m.id.to_ascii_lowercase()) {
            if let Some(&d) = list
                .iter()
                .find(|d| app.same_dir_cached(&m.install_dir, &d.install_dir))
            {
                return Some(d);
            }
        }
        None
    }

    fn find_detected_unmanaged(&self, id_or_path: &str) -> Option<&'a DetectedAddon> {
        if id_or_path.is_empty() {
            return None;
        }
        self.unmanaged_by_folder_lower
            .get(&id_or_path.to_ascii_lowercase())
            .copied()
    }

    fn dependents_for(&self, id: &str, folder: &str) -> Vec<String> {
        if self.dependents_by_key_lower.is_empty() {
            return Vec::new();
        }
        let id_low = id.to_ascii_lowercase();
        let folder_low = folder.to_ascii_lowercase();
        let mut names = Vec::new();
        let mut collect_from = |key: &str| {
            if key.is_empty() {
                return;
            }
            if let Some(entries) = self.dependents_by_key_lower.get(key) {
                for (owner_id, owner_path, display) in entries {
                    let is_self = (!id_low.is_empty() && *owner_id == id_low)
                        || (!folder_low.is_empty() && !owner_path.is_empty() && *owner_path == folder_low);
                    if !is_self {
                        names.push(display.clone());
                    }
                }
            }
        };
        collect_from(&id_low);
        if folder_low != id_low {
            collect_from(&folder_low);
        }
        if names.len() > 1 {
            names.sort_by_key(|n| n.to_lowercase());
            names.dedup();
        }
        names
    }
}

struct ItemsSummary {
    items: Vec<Item>,
    filter_counts: FilterCounts,
    shown_addon_count: usize,
    total_addon_count: usize,
    pending_update_count: usize,
    selected_source: String,
    sidebar_sources: Vec<SidebarSource>,
}

impl App {
    /// `None` in headless tests populates all cards; `Some` populates only the expanded GUI card.
    fn is_card_expanded(&self, source_url: &str, id: &str) -> bool {
        match self.expanded_key.as_deref() {
            None => true,
            Some(active) => {
                active.len() == source_url.len() + 1 + id.len()
                    && active.starts_with(source_url)
                    && active.as_bytes().get(source_url.len()) == Some(&b'|')
                    && active[source_url.len() + 1..] == *id
            }
        }
    }

    #[cfg(test)]
    pub fn items(&self) -> Vec<Item> {
        self.items_with_counts().items
    }

    fn items_with_counts(&self) -> ItemsSummary {
        self.items_with_counts_inner(false)
    }

    fn items_with_counts_inner(&self, expand_all: bool) -> ItemsSummary {
        let idx = RowIndex::build(self);
        let mut items = Vec::new();
        let mut counts = FilterCounts::default();
        let mut seen_for_counts: HashSet<(String, String)> = HashSet::new();
        let mut seen_installed_ids: HashSet<String> = HashSet::new();
        let mut seen_disabled_ids: HashSet<String> = HashSet::new();
        let mut seen_shown: HashSet<(String, String)> = HashSet::new();
        let mut seen_total_addons: HashSet<(String, String)> = HashSet::new();
        let mut seen_total_updates: HashSet<(String, String)> = HashSet::new();
        let mut total_updates = 0usize;
        let query_tokens: Vec<String> = self
            .query
            .split_whitespace()
            .map(|w| w.trim_start_matches('#').to_lowercase())
            .filter(|w| !w.is_empty())
            .collect();
        let filtering = !query_tokens.is_empty() || self.filter != FilterBy::All;

        struct SectionEntry {
            heading: SourceHeading,
            rows: Vec<Row>,
            /// Total addons in this section (equals `rows.len()`, or full count when `rows` only built installed items).
            total_count: usize,
            sidebar_kind: &'static str,
            status_tone: &'static str,
        }
        let mut sections: Vec<SectionEntry> = Vec::new();
        let selected_hint = if expand_all {
            None
        } else {
            self.settings.selected_source.as_deref()
        };
        let is_narrow_selection = matches!(selected_hint, Some(k) if k != ALL_SOURCES_KEY);

        // Addon sources come first (with ArcheAge Classic catalogs ahead of custom servers).
        let ordered_sources = self
            .settings
            .sources
            .iter()
            .filter(|s| s.kind == SourceKind::Classic)
            .chain(self.settings.sources.iter().filter(|s| s.kind != SourceKind::Classic));
        for source in ordered_sources {
            let auth = self.source_auth.get(&source.url);
            let auth_status = auth
                .and_then(|a| a.status.as_deref())
                .unwrap_or_else(|| {
                    if auth.is_some_and(|a| a.user.is_some()) {
                        "ok"
                    } else {
                        ""
                    }
                })
                .to_string();
            let auth_message = auth.and_then(|a| a.message.clone()).unwrap_or_default();
            let auth_enabled = auth.is_some_and(|a| a.enabled);
            let auth_required = auth.is_some_and(|a| a.required);
            let auth_user = auth
                .and_then(|a| a.user.as_ref())
                .map(|u| u.username.clone())
                .unwrap_or_default();
            let is_classic = source.kind == SourceKind::Classic;
            let (icon, icon_source) = if is_classic {
                (None, None)
            } else {
                let icon_ref = auth.and_then(|a| a.server_icon.as_deref());
                self.resolve_server_icon(source.url.as_str(), icon_ref, &idx.allowed_hosts, idx.allow_http_images)
            };
            let mut heading = SourceHeading {
                address: source.url.clone(),
                insecure: !source.url.to_ascii_lowercase().starts_with("https://"),
                auth_enabled,
                auth_required,
                auth_user: auth_user.clone(),
                auth_status: auth_status.clone(),
                auth_message: auth_message.clone(),
                is_classic,
                icon,
                icon_source,
                ..SourceHeading::new(&source.url, &source.name)
            };
            let installed_only = is_narrow_selection && selected_hint != Some(source.url.as_str());
            let (rows, total_count) = match self.remote.get(&source.url) {
                Some(Ok(list)) => {
                    if source.kind == SourceKind::Signed && source.key.is_some() {
                        heading.key_mismatch_count = list
                            .iter()
                            .filter(|a| {
                                matches!(
                                    self.trust(source, &a.info),
                                    Trust::Rejected(ref why) if why.contains("does not match the publisher's key")
                                )
                            })
                            .count();
                    }
                    if heading.note.is_empty() && matches!(auth_status.as_str(), "forbidden" | "unavailable") {
                        heading.note = if !auth_message.is_empty() {
                            format!("Discord: {auth_message}")
                        } else if auth_status == "unavailable" {
                            "Discord is temporarily unreachable; retrying on next refresh.".into()
                        } else {
                            "Your Discord account is missing a required role on this server.".into()
                        };
                    }
                    self.source_rows(source, list, &idx, installed_only)
                }
                Some(Err(why)) => {
                    if auth_enabled && auth_required && auth_user.is_empty() && why.contains("Sign in with Discord") {
                        heading.note = "Sign in with Discord to browse addons on this server.".into();
                        heading.error = false;
                    } else {
                        heading.note = why.clone();
                        heading.error = true;
                    }
                    let rows = self.record_rows(|m| m.source.url == source.url, "Installed", &idx);
                    let len = rows.len();
                    (rows, len)
                }
                None => {
                    heading.note = "Not checked yet".into();
                    let rows = self.record_rows(|m| m.source.url == source.url, "Installed", &idx);
                    let len = rows.len();
                    (rows, len)
                }
            };
            let status_tone = if heading.error || heading.auth_status == "forbidden" || heading.key_mismatch_count > 0 {
                "error"
            } else if heading.auth_enabled && heading.auth_required && heading.auth_user.is_empty() {
                "auth"
            } else if heading.auth_status == "unavailable" || heading.insecure {
                "attention"
            } else if self.remote.get(&source.url).is_some_and(Result::is_ok) {
                "ok"
            } else {
                ""
            };
            sections.push(SectionEntry {
                heading,
                total_count,
                rows,
                sidebar_kind: "server",
                status_tone,
            });
        }
        let github_direct: Vec<Row> = self
            .record_rows(
                |m| m.source.is_github_direct() && self.source_by_url(&m.source.url).is_none(),
                "Installed",
                &idx,
            )
            .into_iter()
            .map(|mut r| {
                r.tone = Tone::Ok;
                r.action = "Reinstall".into();
                r
            })
            .collect();
        if !github_direct.is_empty() {
            sections.push(SectionEntry {
                heading: SourceHeading {
                    note: "Installed directly from GitHub URLs. Press Reinstall to pull the latest archive.".into(),
                    ..SourceHeading::new(GITHUB_SECTION, "GitHub")
                },
                total_count: github_direct.len(),
                rows: github_direct,
                sidebar_kind: "github",
                status_tone: "",
            });
        }
        let others = self.record_rows(
            |m| {
                m.source.local_path().is_none()
                    && !m.source.is_github_direct()
                    && self.source_by_url(&m.source.url).is_none()
            },
            "",
            &idx,
        );
        if !others.is_empty() {
            sections.push(SectionEntry {
                heading: SourceHeading {
                    note: "Their source was removed from Settings.".into(),
                    ..SourceHeading::new(OTHER_SECTION, "Other installed addons")
                },
                total_count: others.len(),
                rows: others,
                sidebar_kind: "other",
                status_tone: "",
            });
        }
        // Local zip installs and unmanaged addon-folder detections come last, after addon sources.
        let locals = self.local_rows(&idx);
        if !locals.is_empty() {
            sections.push(SectionEntry {
                heading: SourceHeading {
                    note: "Installed from zip files. When a zip changes, it shows up as an update.".into(),
                    ..SourceHeading::new(LOCAL_SECTION, "This computer")
                },
                total_count: locals.len(),
                rows: locals,
                sidebar_kind: "local",
                status_tone: "",
            });
        }
        let detected_rows = self.unmatched_detected_rows(&idx);
        if !detected_rows.is_empty() {
            sections.push(SectionEntry {
                heading: SourceHeading {
                    note: "Detected in your addon folder (manual installs or Classic Addon Manager).".into(),
                    ..SourceHeading::new(DETECTED_SECTION, "Installed in addon folder")
                },
                total_count: detected_rows.len(),
                rows: detected_rows,
                sidebar_kind: "local",
                status_tone: "",
            });
        }

        // Compute global totals, deduplicated installed rows for Dashboard, and sidebar entries
        // (ordered: Dashboard -> All -> Servers -> GitHub -> Other -> Local).
        let effective_selected = match self.settings.selected_source.as_deref() {
            Some(DASHBOARD_KEY) => DASHBOARD_KEY.to_string(),
            Some(ALL_SOURCES_KEY) => ALL_SOURCES_KEY.to_string(),
            Some(k) if sections.iter().any(|s| s.heading.key == k) => k.to_string(),
            _ => ALL_SOURCES_KEY.to_string(),
        };
        // If `selected_hint` pointed to a removed source, fall back and rebuild full rows for All sources.
        if is_narrow_selection && effective_selected == ALL_SOURCES_KEY {
            for s in &mut sections {
                if s.sidebar_kind == "server" && s.rows.len() != s.total_count {
                    if let Some(source) = self.source_by_url(&s.heading.key) {
                        if let Some(Ok(list)) = self.remote.get(&source.url) {
                            let (rows, total_count) = self.source_rows(source, list, &idx, false);
                            s.rows = rows;
                            s.total_count = total_count;
                        }
                    }
                }
            }
        }
        let mut dashboard_by_id: HashMap<String, (u8, usize)> = HashMap::new();
        let mut dashboard_count_updates: HashSet<String> = HashSet::new();
        let mut all_total_count = 0usize;
        let dashboard_rank = |r: &Row| -> u8 {
            if FilterBy::Updates.matches(r) {
                3
            } else if !r.status.starts_with("From ") {
                2
            } else {
                1
            }
        };
        for s in &sections {
            all_total_count += s.total_count;
            for r in &s.rows {
                seen_total_addons.insert((r.source_url.clone(), r.id.clone()));
                if FilterBy::Updates.matches(r) && seen_total_updates.insert((r.source_url.clone(), r.id.clone())) {
                    total_updates += 1;
                }
                if r.installed {
                    let key = r.id.to_ascii_lowercase();
                    let rank = dashboard_rank(r);
                    match dashboard_by_id.get(&key).copied() {
                        Some((prev_rank, slot)) if rank > prev_rank => {
                            dashboard_by_id.insert(key.clone(), (rank, slot));
                        }
                        Some(_) => {}
                        None => {
                            let slot = dashboard_by_id.len();
                            dashboard_by_id.insert(key.clone(), (rank, slot));
                        }
                    }
                    if FilterBy::Updates.matches(r) {
                        dashboard_count_updates.insert(key);
                    }
                }
            }
        }
        let dashboard_total = dashboard_by_id.len();
        let dashboard_updates = dashboard_count_updates.len();
        let all_sources_count = if is_narrow_selection && effective_selected != ALL_SOURCES_KEY {
            all_total_count
        } else {
            seen_total_addons.len()
        };

        let mut sidebar_sources: Vec<SidebarSource> = Vec::with_capacity(sections.len() + 2);
        sidebar_sources.push(SidebarSource {
            key: DASHBOARD_KEY.into(),
            name: "Dashboard".into(),
            kind: "dashboard",
            initial: "D".into(),
            count: dashboard_total,
            updates: dashboard_updates,
            status_tone: "",
            selected: false,
            is_classic: false,
            icon: None,
            icon_source: None,
        });
        sidebar_sources.push(SidebarSource {
            key: ALL_SOURCES_KEY.into(),
            name: "All sources".into(),
            kind: "all",
            initial: "*".into(),
            count: all_sources_count,
            updates: total_updates,
            status_tone: "",
            selected: false,
            is_classic: false,
            icon: None,
            icon_source: None,
        });
        let make_sidebar_entry = |s: &SectionEntry| {
            let updates = s.rows.iter().filter(|r| FilterBy::Updates.matches(r)).count();
            let initial = s
                .heading
                .name
                .chars()
                .find(|c| c.is_alphanumeric())
                .unwrap_or('?')
                .to_uppercase()
                .collect::<String>();
            let display_name = if s.heading.key == DETECTED_SECTION {
                "Addon folder".to_string()
            } else if s.heading.key == OTHER_SECTION {
                "Other installed".to_string()
            } else {
                s.heading.name.clone()
            };
            SidebarSource {
                key: s.heading.key.clone(),
                name: display_name,
                kind: s.sidebar_kind,
                initial,
                count: s.total_count,
                updates,
                status_tone: s.status_tone,
                selected: false,
                is_classic: s.heading.is_classic,
                icon: s.heading.icon.clone(),
                icon_source: s.heading.icon_source.clone(),
            }
        };
        for group_kind in ["server", "github", "other", "local"] {
            for s in sections.iter().filter(|s| s.sidebar_kind == group_kind) {
                sidebar_sources.push(make_sidebar_entry(s));
            }
        }

        for s in &mut sidebar_sources {
            s.selected = s.key == effective_selected;
        }
        let total_addon_count = sidebar_sources
            .iter()
            .find(|s| s.selected)
            .map_or(all_sources_count, |s| s.count);
        let single_source = effective_selected != ALL_SOURCES_KEY;

        let mut state = SectionBuildState {
            items: &mut items,
            query_tokens: &query_tokens,
            filtering,
            force_expanded: single_source || expand_all,
            counts: &mut counts,
            seen_for_counts: &mut seen_for_counts,
            seen_installed_ids: &mut seen_installed_ids,
            seen_disabled_ids: &mut seen_disabled_ids,
            seen_shown: &mut seen_shown,
        };
        if effective_selected == DASHBOARD_KEY {
            // Move winning installed rows directly without cloning.
            let mut winners: HashMap<String, (u8, usize)> = HashMap::with_capacity(dashboard_total);
            let mut dashboard_candidates: Vec<Row> = Vec::with_capacity(dashboard_total);
            for s in sections {
                for r in s.rows {
                    if !r.installed {
                        continue;
                    }
                    let key = r.id.to_ascii_lowercase();
                    let rank = dashboard_rank(&r);
                    match winners.get(&key).copied() {
                        Some((prev_rank, slot)) if rank > prev_rank => {
                            dashboard_candidates[slot] = r;
                            winners.insert(key, (rank, slot));
                        }
                        Some(_) => {}
                        None => {
                            let slot = dashboard_candidates.len();
                            dashboard_candidates.push(r);
                            winners.insert(key, (rank, slot));
                        }
                    }
                }
            }
            if !dashboard_candidates.is_empty() {
                let heading = SourceHeading {
                    note: "Installed addons across all configured servers and your addon folder.".into(),
                    ..SourceHeading::new(DASHBOARD_KEY, "Dashboard")
                };
                self.push_section(heading, dashboard_candidates, &mut state);
            }
        } else {
            for s in sections {
                if single_source && s.heading.key != effective_selected {
                    continue;
                }
                self.push_section(s.heading, s.rows, &mut state);
            }
        }

        ItemsSummary {
            items,
            filter_counts: counts,
            shown_addon_count: seen_shown.len(),
            total_addon_count,
            pending_update_count: total_updates,
            selected_source: effective_selected,
            sidebar_sources,
        }
    }

    /// Lightweight `"id@version"` update keys for tray notifications without building UI rows.
    pub fn pending_update_keys(&self) -> Vec<String> {
        let mut pending = Vec::new();
        for m in &self.settings.addons {
            if m.source.local_path().is_some() {
                if let Some(Ok(info)) = self.local.get(&m.id) {
                    if local_change(m, info).is_some() {
                        pending.push(format!("{}@{}", m.id, m.version));
                    }
                }
            }
        }
        let unmanaged = self.detected_unmanaged();
        for source in &self.settings.sources {
            let Some(Ok(list)) = self.remote.get(&source.url) else {
                continue;
            };
            for remote in list {
                if !remote.has_release {
                    continue;
                }
                let info = &remote.info;
                if matches!(self.trust(source, info), Trust::Rejected(_)) {
                    continue;
                }
                if let Some(m) = self.settings.addon(&info.id) {
                    if m.source.url == source.url && compare_remote(source, m, remote) == Change::Newer {
                        let ver = if m.version == info.version {
                            m.version.clone()
                        } else {
                            format!("{} → {}", m.version, info.version)
                        };
                        pending.push(format!("{}@{ver}", info.id));
                    }
                } else if source.kind == SourceKind::Classic {
                    let detected = unmanaged.iter().copied().find(|d| {
                        (!info.path.is_empty() && d.folder.eq_ignore_ascii_case(&info.path))
                            || (!info.id.is_empty() && d.folder.eq_ignore_ascii_case(&info.id))
                    });
                    if let Some(d) = detected {
                        if let DetectedOrigin::ClassicManager(cam) = &d.origin {
                            if cam_has_update(cam, remote) {
                                let ver = if cam.version.is_empty() || cam.version == info.version {
                                    info.version.clone()
                                } else {
                                    format!("{} → {}", cam.version, info.version)
                                };
                                pending.push(format!("{}@{ver}", info.id));
                            }
                        }
                    }
                }
            }
        }
        pending.sort();
        pending.dedup();
        pending
    }

    fn collect_card_readme_targets(
        &self,
        long_description: &str,
        icon_lookup: &IconLookup<'_>,
        readme_lookup: &ReadmeLookup<'_>,
    ) -> (String, String, Option<ImageSource>, Vec<ImageSource>) {
        let icon_source = self.resolve_icon_with(icon_lookup).1;
        let mut details = Details {
            long_description: long_description.to_string(),
            ..Details::default()
        };
        self.populate_readme_with(&mut details, readme_lookup);
        (
            details.readme_repo,
            details.readme_branch,
            icon_source,
            details.readme_images,
        )
    }

    pub(crate) fn single_card_readme_targets(
        &self,
        source_url: &str,
        id: &str,
    ) -> (String, String, Option<ImageSource>, Vec<ImageSource>) {
        let allowed_hosts = self.allowed_image_origins();
        let allow_http = self.allow_http_images();

        // 1. Remote source card (the common case).
        if let Some(source) = self.source_by_url(source_url) {
            if let Some(Ok(list)) = self.remote.get(&source.url) {
                if let Some(remote) = list.iter().find(|r| r.info.id == id) {
                    let info = &remote.info;
                    let installed = self.settings.addon(&info.id);
                    let detected = if installed.is_none() {
                        self.find_detected_unmanaged(&info.path)
                            .or_else(|| self.find_detected_unmanaged(&info.id))
                    } else {
                        None
                    };
                    let on_disk = installed.and_then(|m| self.detected_for_managed(m)).or(detected);
                    let local_dir = installed
                        .and_then(|m| (!m.path.is_empty()).then(|| m.install_dir.join(&m.path)))
                        .or_else(|| detected.map(|d| d.install_dir.join(&d.folder)));
                    let icon_ref = info
                        .icon
                        .as_deref()
                        .or_else(|| installed.and_then(|m| crate::detected::local_icon_rel(&m.files, &m.path)))
                        .or_else(|| on_disk.and_then(|d| d.icon_file.as_deref()));
                    let (repo, branch, long_desc) = match (installed, detected) {
                        (Some(m), _) if m.source.url == source.url => {
                            let (r, b) = if !info.repo.is_empty() {
                                (info.repo.as_str(), info.branch.as_str())
                            } else {
                                (m.repo.as_str(), m.branch.as_str())
                            };
                            let ld = if !info.long_description.is_empty() {
                                &info.long_description
                            } else {
                                &m.long_description
                            };
                            (r, b, ld.as_str())
                        }
                        (Some(m), _) => {
                            let (r, b) = if !m.repo.is_empty() {
                                (m.repo.as_str(), m.branch.as_str())
                            } else {
                                (info.repo.as_str(), info.branch.as_str())
                            };
                            (r, b, m.long_description.as_str())
                        }
                        (None, Some(d)) => {
                            let (r, b) = if !info.repo.is_empty() {
                                (info.repo.as_str(), info.branch.as_str())
                            } else if let DetectedOrigin::ClassicManager(cam) = &d.origin {
                                (cam.repo.as_str(), cam.branch.as_str())
                            } else {
                                ("", "")
                            };
                            (r, b, info.long_description.as_str())
                        }
                        (None, None) => (info.repo.as_str(), info.branch.as_str(), info.long_description.as_str()),
                    };
                    let local_readme = on_disk.and_then(|d| d.read_readme());
                    return self.collect_card_readme_targets(
                        long_desc,
                        &IconLookup {
                            icon: icon_ref,
                            source_base: Some(source.url.as_str()),
                            repo: &info.repo,
                            branch: &info.branch,
                            local_dir: local_dir.as_deref(),
                            allowed_hosts: &allowed_hosts,
                            allow_http,
                        },
                        &ReadmeLookup {
                            repo,
                            branch,
                            local_readme: local_readme.as_deref(),
                            local_dir: local_dir.as_deref(),
                            card_key: None,
                            allowed_hosts: &allowed_hosts,
                            allow_http,
                        },
                    );
                }
            }
        }

        // 2. Managed addon (local zip, GitHub direct, removed source, or offline source).
        if let Some(m) = self.settings.addon(id).filter(|m| m.source.url == source_url) {
            let detected = self.detected_for_managed(m);
            let local_dir = (!m.path.is_empty()).then(|| m.install_dir.join(&m.path));
            let icon_ref = m
                .icon
                .as_deref()
                .or_else(|| crate::detected::local_icon_rel(&m.files, &m.path))
                .or_else(|| detected.and_then(|d| d.icon_file.as_deref()));
            let local_readme = detected.and_then(|d| d.read_readme());
            return self.collect_card_readme_targets(
                &m.long_description,
                &IconLookup {
                    icon: icon_ref,
                    source_base: Some(m.source.url.as_str()),
                    repo: &m.repo,
                    branch: &m.branch,
                    local_dir: local_dir.as_deref(),
                    allowed_hosts: &allowed_hosts,
                    allow_http,
                },
                &ReadmeLookup {
                    repo: &m.repo,
                    branch: &m.branch,
                    local_readme: local_readme.as_deref(),
                    local_dir: local_dir.as_deref(),
                    card_key: None,
                    allowed_hosts: &allowed_hosts,
                    allow_http,
                },
            );
        }

        // 3. Unmatched detected addon (`source_url == ""`).
        if source_url.is_empty() {
            if let Some(d) = self.find_detected_unmanaged(id) {
                let local_dir = d.install_dir.join(&d.folder);
                let (cam_icon, cam_repo, cam_branch) = match &d.origin {
                    DetectedOrigin::ClassicManager(cam) => {
                        (cam.icon.as_deref(), cam.repo.as_str(), cam.branch.as_str())
                    }
                    DetectedOrigin::Manual => (None, "", ""),
                };
                let icon_ref = cam_icon.or(d.icon_file.as_deref());
                let local_readme = d.read_readme();
                return self.collect_card_readme_targets(
                    "",
                    &IconLookup {
                        icon: icon_ref,
                        source_base: None,
                        repo: cam_repo,
                        branch: cam_branch,
                        local_dir: Some(&local_dir),
                        allowed_hosts: &allowed_hosts,
                        allow_http,
                    },
                    &ReadmeLookup {
                        repo: cam_repo,
                        branch: cam_branch,
                        local_readme: local_readme.as_deref(),
                        local_dir: Some(&local_dir),
                        card_key: None,
                        allowed_hosts: &allowed_hosts,
                        allow_http,
                    },
                );
            }
        }

        (String::new(), String::new(), None, Vec::new())
    }

    /// Just the addon rows of [`App::items`], in order (expanding all sections for test inspection).
    #[cfg(test)]
    pub fn rows(&self) -> Vec<Row> {
        self.items_with_counts_inner(true)
            .items
            .into_iter()
            .filter_map(|i| match i {
                Item::Addon(r) => Some(*r),
                _ => None,
            })
            .collect()
    }

    fn push_section(&self, mut heading: SourceHeading, rows: Vec<Row>, state: &mut SectionBuildState<'_>) {
        let query_matched: Vec<Row> = rows
            .into_iter()
            .filter(|r| matches_query_tokens(r, state.query_tokens))
            .collect();
        for r in &query_matched {
            if state.seen_for_counts.insert((r.source_url.clone(), r.id.clone())) {
                state.counts.all += 1;
                if FilterBy::Installed.matches(r) && state.seen_installed_ids.insert(r.id.to_ascii_lowercase()) {
                    state.counts.installed += 1;
                }
                if FilterBy::Updates.matches(r) {
                    state.counts.updates += 1;
                }
                if FilterBy::Disabled.matches(r) && state.seen_disabled_ids.insert(r.id.to_ascii_lowercase()) {
                    state.counts.disabled += 1;
                }
                if FilterBy::Warnings.matches(r) {
                    state.counts.warnings += 1;
                }
            }
        }
        let mut rows: Vec<Row> = query_matched.into_iter().filter(|r| self.filter.matches(r)).collect();
        if state.filtering && rows.is_empty() {
            return; // hide sections with no matches while searching or filtering
        }
        for r in &rows {
            state.seen_shown.insert((r.source_url.clone(), r.id.clone()));
        }
        heading.collapsed = !state.force_expanded && !state.filtering && !self.expanded_sections.contains(&heading.key);
        heading.count = rows.len();
        heading.installed = rows.iter().filter(|r| r.installed).count();
        heading.updates = rows.iter().filter(|r| FilterBy::Updates.matches(r)).count();
        let collapsed = heading.collapsed;
        state.items.push(Item::Source(Box::new(heading)));
        if collapsed {
            return;
        }
        let (sort, descending, installed_first) = (
            self.settings.sort,
            self.settings.descending,
            self.settings.installed_first,
        );
        if sort != SortBy::Tag {
            sort_rows(&mut rows, sort, descending, installed_first);
            state.items.extend(rows.into_iter().map(Box::new).map(Item::Addon));
            return;
        }
        // Group by tag in one pass (avoiding repeated to_lowercase() across nested loops).
        let mut by_tag: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut untagged_indices: Vec<usize> = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            if r.tags.is_empty() {
                untagged_indices.push(i);
                continue;
            }
            let mut row_tags: Vec<String> = r.tags.iter().map(|t| t.to_lowercase()).collect();
            row_tags.sort();
            row_tags.dedup();
            for tag in row_tags {
                by_tag.entry(tag).or_default().push(i);
            }
        }
        let tag_groups: Vec<(String, Vec<usize>)> = if descending {
            by_tag.into_iter().rev().collect()
        } else {
            by_tag.into_iter().collect()
        };
        for (tag, indices) in tag_groups {
            let mut group: Vec<Row> = indices.into_iter().map(|i| rows[i].clone()).collect();
            sort_rows(&mut group, SortBy::Name, false, installed_first);
            state.items.push(Item::Tag {
                name: tag,
                count: group.len(),
            });
            state.items.extend(group.into_iter().map(Box::new).map(Item::Addon));
        }
        if !untagged_indices.is_empty() {
            let mut untagged: Vec<Row> = untagged_indices.into_iter().map(|i| rows[i].clone()).collect();
            sort_rows(&mut untagged, SortBy::Name, false, installed_first);
            state.items.push(Item::Tag {
                name: String::new(),
                count: untagged.len(),
            });
            state.items.extend(untagged.into_iter().map(Box::new).map(Item::Addon));
        }
    }

    /// Rows for installed addons chosen by `which`, from the settings only
    /// (their source's list isn't available). `status` is shown on each.
    fn record_rows(&self, which: impl Fn(&ManagedAddon) -> bool, status: &str, idx: &RowIndex<'_>) -> Vec<Row> {
        self.settings
            .addons
            .iter()
            .filter(|m| which(m))
            .map(|m| Row {
                status: if status.is_empty() {
                    format!("From {}", m.source.name)
                } else {
                    status.to_string()
                },
                ..self.record_row(m, idx)
            })
            .collect()
    }

    /// Rows for addons installed from local zips, compared with what each
    /// zip holds now (as of the last refresh).
    fn local_rows(&self, idx: &RowIndex<'_>) -> Vec<Row> {
        self.settings
            .addons
            .iter()
            .filter(|m| m.source.local_path().is_some())
            .map(|m| {
                let mut row = self.record_row(m, idx);
                match self.local.get(&m.id) {
                    None => row.status = "Installed".into(),
                    Some(Err(why)) => {
                        row.status = "Zip not readable".into();
                        row.tone = Tone::Attention;
                        row.note = why.clone();
                    }
                    Some(Ok(info)) => match local_change(m, info) {
                        None => {
                            row.status = "Up to date".into();
                            row.tone = Tone::Ok;
                            row.action = "Reinstall".into();
                        }
                        Some(why) => {
                            row.status = "Update available".into();
                            row.tone = Tone::Attention;
                            row.note = why.into();
                            row.action = "Update".into();
                            row.size = info.size;
                        }
                    },
                }
                row
            })
            .collect()
    }

    /// On-disk scan matching a managed addon, if present in `self.detected`.
    fn detected_for_managed(&self, m: &ManagedAddon) -> Option<&DetectedAddon> {
        self.detected.iter().find(|d| {
            self.same_dir_cached(&m.install_dir, &d.install_dir)
                && (!m.path.is_empty() && m.path.eq_ignore_ascii_case(&d.folder)
                    || m.id.eq_ignore_ascii_case(&d.folder))
        })
    }

    /// Addons detected on disk that aren't tracked in `settings.kdl`.
    pub(crate) fn detected_unmanaged(&self) -> Vec<&DetectedAddon> {
        self.detected
            .iter()
            .filter(|d| {
                !self.settings.addons.iter().any(|m| {
                    self.same_dir_cached(&m.install_dir, &d.install_dir)
                        && (!m.path.is_empty() && m.path.eq_ignore_ascii_case(&d.folder)
                            || m.id.eq_ignore_ascii_case(&d.folder))
                })
            })
            .collect()
    }

    pub(crate) fn find_detected_unmanaged(&self, id_or_path: &str) -> Option<&DetectedAddon> {
        if id_or_path.is_empty() {
            return None;
        }
        self.detected_unmanaged()
            .into_iter()
            .find(|d| d.folder.eq_ignore_ascii_case(id_or_path))
    }

    /// Strictly resolves `AuthInfo.server_icon` (must be `/api/icon` or `/api/icon?…` on `source_url`).
    fn resolve_server_icon(
        &self,
        source_url: &str,
        raw_icon: Option<&str>,
        allowed_origins: &[AllowedOrigin],
        allow_http: bool,
    ) -> (Option<Arc<DecodedImage>>, Option<ImageSource>) {
        let Some(raw) = raw_icon.map(str::trim).filter(|s| !s.is_empty()) else {
            return (None, None);
        };
        let Some(rest) = raw.strip_prefix(addon_shared::SERVER_ICON_PATH) else {
            return (None, None);
        };
        if !rest.is_empty() && !rest.starts_with('?') {
            return (None, None);
        }
        if raw.contains("..")
            || raw.contains('\\')
            || raw.contains(':')
            || raw.contains('#')
            || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return (None, None);
        }
        let base = source_url.trim();
        let Ok(base_u) = reqwest::Url::parse(base) else {
            return (None, None);
        };
        let Some(base_origin) = AllowedOrigin::from_url(base) else {
            return (None, None);
        };
        let base_path = base_u.path().trim_end_matches('/');
        let with_slash = format!("{}/", base.trim_end_matches('/'));
        let Ok(joined) = reqwest::Url::parse(&with_slash).and_then(|u| u.join(raw.trim_start_matches('/'))) else {
            return (None, None);
        };
        if !base_origin.matches(&joined)
            || joined.path() != format!("{base_path}{}", addon_shared::SERVER_ICON_PATH)
            || !markdown::is_safe_image_url(&joined, allowed_origins, allow_http)
        {
            return (None, None);
        }
        let src = ImageSource::Remote(joined.into());
        let img = match self.media.read_or_recover().images.get(&src) {
            Some(ImageState::Loaded(img)) => img.clone(),
            _ => None,
        };
        (img, Some(src))
    }

    fn resolve_icon_with(&self, q: &IconLookup<'_>) -> (Option<Arc<DecodedImage>>, Option<ImageSource>) {
        let Some(raw) = q.icon.map(str::trim).filter(|s| !s.is_empty()) else {
            return (None, None);
        };
        // Server-relative icon path (e.g. `/api/addons/{id}/icon` from addon-server).
        if raw.starts_with('/') {
            if raw.starts_with("//")
                || raw.contains('\\')
                || raw.contains("..")
                || raw.split(['?', '#']).next().is_some_and(|p| p.contains(':'))
            {
                return (None, None);
            }
            if let Some(base) = q.source_base.map(str::trim).filter(|b| {
                b.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"))
                    || b.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            }) {
                let Ok(base_u) = reqwest::Url::parse(base) else {
                    return (None, None);
                };
                let Some(base_origin) = AllowedOrigin::from_url(base) else {
                    return (None, None);
                };
                let base_path = base_u.path().trim_end_matches('/');
                let with_slash = format!("{}/", base.trim_end_matches('/'));
                let Ok(joined) = reqwest::Url::parse(&with_slash).and_then(|u| u.join(raw.trim_start_matches('/')))
                else {
                    return (None, None);
                };
                let expected_prefix = format!("{base_path}/");
                if !base_origin.matches(&joined)
                    || !joined.path().starts_with(&expected_prefix)
                    || !markdown::is_safe_image_url(&joined, q.allowed_hosts, q.allow_http)
                {
                    return (None, None);
                }
                let addon_icon_prefix = format!("{base_path}/api/addons/");
                let is_source_addon_icon = joined
                    .path()
                    .strip_prefix(&addon_icon_prefix)
                    .and_then(|rest| rest.strip_suffix("/icon"))
                    .is_some_and(|id| !id.contains('/') && addon_shared::is_valid_id(id));
                let src = if is_source_addon_icon {
                    ImageSource::SourceIcon {
                        source_url: base.to_string(),
                        url: joined.into(),
                    }
                } else {
                    ImageSource::Remote(joined.into())
                };
                let img = match self.media.read_or_recover().images.get(&src) {
                    Some(ImageState::Loaded(img)) => img.clone(),
                    _ => None,
                };
                return (img, Some(src));
            }
        }
        let src = markdown::resolve_image_source_with_origins(
            raw,
            &self.github_raw_url,
            q.repo,
            q.branch,
            q.local_dir,
            q.allowed_hosts,
            q.allow_http,
        );
        let Some(src) = src else {
            return (None, None);
        };
        let img = match self.media.read_or_recover().images.get(&src) {
            Some(ImageState::Loaded(img)) => img.clone(),
            _ => None,
        };
        (img, Some(src))
    }

    fn detected_details(
        &self,
        d: &DetectedAddon,
        remote: Option<&RemoteAddon>,
        card_source_url: &str,
        idx: &RowIndex<'_>,
    ) -> Details {
        let card_id = remote.map(|r| r.info.id.as_str()).unwrap_or(&d.folder);
        if !self.is_card_expanded(card_source_url, card_id) {
            return Details::default();
        }
        let folder = d.install_dir.join(&d.folder);
        let source = match &d.origin {
            DetectedOrigin::ClassicManager(_) => "Classic Addon Manager (managed_addons.json)".to_string(),
            DetectedOrigin::Manual => "Manual install in addon folder".to_string(),
        };
        let mut facts = vec![
            FactItem::plain("Folder", folder.display().to_string()),
            FactItem::plain("Source", source),
            FactItem::plain("addons.txt", if d.in_addons_txt { "Listed" } else { "Not listed" }),
        ];
        if let Some(problem) = d.main_lua_problem() {
            let label = if problem.starts_with("Invalid Lua in ") {
                "Lua"
            } else {
                "main.lua"
            };
            facts.push(FactItem::plain(label, problem));
        } else if let Some(warnings) = d.lua_warnings(remote.is_some_and(|r| r.info.library)) {
            facts.push(FactItem::plain("Lua check", warnings));
        }
        let lua = d.lua_meta();
        if let Some(r) = remote {
            push_metadata_facts(&mut facts, MetadataView::from_info(&r.info));
            if r.info.author.trim().is_empty() {
                if let Some(author) = lua.and_then(|l| l.author.as_deref()) {
                    facts.push(FactItem::plain("Author", author));
                }
            }
            if matches!(d.origin, DetectedOrigin::Manual) {
                if let Some(ver) = lua.and_then(|l| l.version.as_deref()) {
                    facts.push(FactItem::plain("Installed version", format!("{ver} (from main.lua)")));
                }
            }
        } else if let DetectedOrigin::ClassicManager(cam) = &d.origin {
            let author = if !cam.author.trim().is_empty() {
                cam.author.as_str()
            } else {
                lua.and_then(|l| l.author.as_deref()).unwrap_or("")
            };
            push_metadata_facts(
                &mut facts,
                MetadataView {
                    author,
                    repo: &cam.repo,
                    branch: &cam.branch,
                    dependencies: &cam.dependencies,
                    keywords: &[],
                    library: false,
                    kofi: None,
                    added_at: None,
                    published_at: cam.published_at.as_deref(),
                    commit: cam.commit.as_deref(),
                    downloads: None,
                    like_percentage: None,
                    votes: None,
                },
            );
            if cam.version.trim().is_empty() {
                if let Some(ver) = lua.and_then(|l| l.version.as_deref()) {
                    facts.push(FactItem::plain("Version", format!("{ver} (from main.lua)")));
                }
            }
        } else {
            if let Some(author) = lua.and_then(|l| l.author.as_deref()) {
                facts.push(FactItem::plain("Author", author));
            }
            if let Some(ver) = lua.and_then(|l| l.version.as_deref()) {
                facts.push(FactItem::plain("Version", format!("{ver} (from main.lua)")));
            }
        }
        facts.push(FactItem::plain("Id", d.folder.clone()));

        let long_description = remote.map(|r| r.info.long_description.clone()).unwrap_or_default();
        let release_notes = remote.and_then(|r| r.info.release_notes.clone()).unwrap_or_default();

        let mut files: Vec<DetailFile> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let remote_sync: HashMap<&str, bool> = remote
            .map(|r| r.info.sync.iter().map(|s| (s.target.as_str(), s.live)).collect())
            .unwrap_or_default();
        let remote_id = remote.map(|r| r.info.id.as_str()).unwrap_or("");
        for f in d.list_files() {
            if seen.insert(f.clone()) {
                if let Some(&live) = remote_sync.get(f.as_str()) {
                    files.push(DetailFile::syncable(
                        f.clone(),
                        !self.is_pre_sync_disabled(remote_id, &f),
                        live,
                    ));
                } else {
                    files.push(DetailFile::plain(f));
                }
            }
        }
        if let Some(r) = remote {
            for s in &r.info.sync {
                if seen.insert(s.target.clone()) {
                    files.push(DetailFile::syncable(
                        s.target.clone(),
                        !self.is_pre_sync_disabled(&r.info.id, &s.target),
                        s.live,
                    ));
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));

        let mut details = Details {
            long_description,
            release_notes,
            facts,
            files,
            ..Details::default()
        };
        let (repo, branch) = match (remote, &d.origin) {
            (Some(r), _) if !r.info.repo.is_empty() => (r.info.repo.as_str(), r.info.branch.as_str()),
            (_, DetectedOrigin::ClassicManager(cam)) if !cam.repo.is_empty() => {
                (cam.repo.as_str(), cam.branch.as_str())
            }
            _ => ("", ""),
        };
        let local_dir = d.install_dir.join(&d.folder);
        let card_key = format!("{card_source_url}|{card_id}");
        let local_readme = d.read_readme();
        self.populate_readme_with(
            &mut details,
            &ReadmeLookup {
                repo,
                branch,
                local_readme: local_readme.as_deref(),
                local_dir: Some(&local_dir),
                card_key: Some(&card_key),
                allowed_hosts: &idx.allowed_hosts,
                allow_http: idx.allow_http_images,
            },
        );
        details
    }

    fn populate_readme_with(&self, details: &mut Details, q: &ReadmeLookup<'_>) {
        let media = self.media.read_or_recover();
        let repo = q.repo.trim().trim_matches('/');
        let branch = q.branch.trim();
        let has_repo = !repo.is_empty() && is_valid_github_repo(repo);
        let mut chosen_md: Option<(&str, bool)> = None;
        if has_repo {
            details.readme_repo = repo.to_string();
            details.readme_branch = branch.to_string();
            let key = readme_cache_key(repo, branch);
            match media.readmes.get(&key) {
                Some(ReadmeState::Loading) => {
                    details.readme_loading = true;
                }
                Some(ReadmeState::Loaded(Some(md))) => {
                    details.readme_source = format!("README.md · {repo}");
                    chosen_md = Some((md.as_str(), true));
                }
                None | Some(ReadmeState::Loaded(None)) => {}
            }
        }
        if chosen_md.is_none() {
            if let Some(md) = q.local_readme.filter(|s| !s.trim().is_empty()) {
                if has_repo || details.long_description.is_empty() {
                    details.readme_source = "Local README.md".into();
                    chosen_md = Some((md, false));
                }
            }
        }
        if chosen_md.is_none() && !details.long_description.trim().is_empty() {
            chosen_md = Some((details.long_description.as_str(), has_repo));
        }

        if let (Some(active), Some(ck)) = (self.expanded_key.as_deref(), q.card_key) {
            if active != ck {
                return;
            }
        }

        let Some((md, use_repo)) = chosen_md else {
            return;
        };
        let img_repo = if use_repo { repo } else { "" };
        let img_branch = if use_repo { branch } else { "" };
        let img_dir = if use_repo { None } else { q.local_dir };

        let parsed = self.cached_markdown_blocks(md);
        details.readme_blocks.clear();
        details.readme_images.clear();
        for b in parsed.iter() {
            if b.kind == "image" {
                let resolved = markdown::resolve_image_source_with_origins(
                    &b.image_url,
                    &self.github_raw_url,
                    img_repo,
                    img_branch,
                    img_dir,
                    q.allowed_hosts,
                    q.allow_http,
                );
                let (image, image_loading) = match resolved {
                    Some(src) => {
                        if !details.readme_images.contains(&src) {
                            details.readme_images.push(src.clone());
                        }
                        match media.images.get(&src) {
                            Some(ImageState::Loading) => (None, true),
                            Some(ImageState::Loaded(img)) => (img.clone(), false),
                            None => (None, false),
                        }
                    }
                    None => (None, false),
                };
                details.readme_blocks.push(ReadmeBlock {
                    kind: b.kind,
                    text: b.text.clone(),
                    prefix: b.prefix.clone(),
                    indent: b.indent,
                    image,
                    image_loading,
                });
            } else {
                details.readme_blocks.push(ReadmeBlock {
                    kind: b.kind,
                    text: b.text.clone(),
                    prefix: b.prefix.clone(),
                    indent: b.indent,
                    image: None,
                    image_loading: false,
                });
            }
        }
    }

    fn unmatched_detected_rows(&self, idx: &RowIndex<'_>) -> Vec<Row> {
        idx.unmanaged_detected
            .iter()
            .copied()
            .filter(|d| !idx.offered_folders_lower.contains(&d.folder.to_ascii_lowercase()))
            .map(|d| {
                let lua = d.lua_meta();
                let main_lua_problem = d.main_lua_problem();
                let (name, alias, description, version, status, mut tone, note) = match &d.origin {
                    DetectedOrigin::ClassicManager(cam) => {
                        let name = if !cam.alias.trim().is_empty() {
                            cam.alias.trim().to_string()
                        } else if let Some(lua_name) = lua.and_then(|l| l.name.as_deref()) {
                            lua_name.to_string()
                        } else {
                            d.folder.replace('_', " ")
                        };
                        let alias = if name != d.folder {
                            d.folder.clone()
                        } else {
                            String::new()
                        };
                        let description = if !cam.description.trim().is_empty() {
                            cam.description.clone()
                        } else {
                            lua.and_then(|l| l.description.clone()).unwrap_or_default()
                        };
                        let version = if !cam.version.trim().is_empty() {
                            cam.version.clone()
                        } else {
                            lua.and_then(|l| l.version.clone()).unwrap_or_default()
                        };
                        let note = join_note([
                            Some(format!("{} files", d.file_count)),
                            (!d.in_addons_txt).then(|| "not in addons.txt".into()),
                        ]);
                        (
                            name,
                            alias,
                            description,
                            version,
                            "Classic Addon Manager".to_string(),
                            if d.in_addons_txt { Tone::Ok } else { Tone::Attention },
                            note,
                        )
                    }
                    DetectedOrigin::Manual => {
                        let name = lua
                            .and_then(|l| l.name.clone())
                            .unwrap_or_else(|| d.folder.replace('_', " "));
                        let alias = if name != d.folder {
                            d.folder.clone()
                        } else {
                            String::new()
                        };
                        let description = lua.and_then(|l| l.description.clone()).unwrap_or_default();
                        let version = lua.and_then(|l| l.version.clone()).unwrap_or_default();
                        let (status, tone) = if d.in_addons_txt {
                            ("Installed manually".to_string(), Tone::Ok)
                        } else {
                            ("Not in addons.txt".to_string(), Tone::Attention)
                        };
                        (
                            name,
                            alias,
                            description,
                            version,
                            status,
                            tone,
                            format!("{} file{}", d.file_count, if d.file_count == 1 { "" } else { "s" }),
                        )
                    }
                };
                if main_lua_problem.is_some() {
                    tone = if d.in_addons_txt { Tone::Error } else { Tone::Attention };
                }
                let author = match &d.origin {
                    DetectedOrigin::ClassicManager(cam) if !cam.author.trim().is_empty() => {
                        cam.author.trim().to_string()
                    }
                    _ => lua.and_then(|l| l.author.clone()).unwrap_or_default(),
                };
                let dependents = idx.dependents_for(&d.folder, &d.folder);
                let local_dir = d.install_dir.join(&d.folder);
                let (cam_icon, cam_repo, cam_branch) = match &d.origin {
                    DetectedOrigin::ClassicManager(cam) => {
                        (cam.icon.as_deref(), cam.repo.as_str(), cam.branch.as_str())
                    }
                    DetectedOrigin::Manual => (None, "", ""),
                };
                let icon_ref = cam_icon.or(d.icon_file.as_deref());
                let (icon, icon_source) = self.resolve_icon_with(&IconLookup {
                    icon: icon_ref,
                    source_base: None,
                    repo: cam_repo,
                    branch: cam_branch,
                    local_dir: Some(&local_dir),
                    allowed_hosts: &idx.allowed_hosts,
                    allow_http: idx.allow_http_images,
                });
                Row {
                    source_url: String::new(),
                    id: d.folder.clone(),
                    name,
                    alias,
                    author,
                    description,
                    tags: Vec::new(),
                    keywords: Vec::new(),
                    warning: main_lua_problem.or_else(|| d.lua_warnings(false)).unwrap_or_default(),
                    library: false,
                    icon,
                    icon_source,
                    version,
                    status,
                    tone,
                    unsigned: false,
                    restricted: false,
                    disabled: !d.in_addons_txt,
                    has_live_sync: false,
                    dependents,
                    note,
                    action: String::new(),
                    installed: true,
                    folder_path: local_dir.display().to_string(),
                    size: 0,
                    downloads: 0,
                    like_percentage: None,
                    votes: 0,
                    added_at: None,
                    details: self.detected_details(d, None, "", idx),
                }
            })
            .collect()
    }

    /// What an installed addon's card shows when opened.
    fn installed_details(
        &self,
        m: &ManagedAddon,
        remote_meta: Option<&AddonInfo>,
        card_source_url: &str,
        detected: Option<&DetectedAddon>,
        idx: &RowIndex<'_>,
    ) -> Details {
        if !self.is_card_expanded(card_source_url, &m.id) {
            return Details::default();
        }
        let mut syncable_map: HashMap<&str, bool> = m.synced.iter().map(|s| (s.target.as_str(), false)).collect();
        for t in &m.sync_disabled {
            syncable_map.entry(t.as_str()).or_insert(false);
        }
        if let Some(info) = remote_meta {
            for s in &info.sync {
                syncable_map.insert(s.target.as_str(), s.live);
            }
        }
        let make_file = |path: String| {
            if let Some(&live) = syncable_map.get(path.as_str()) {
                let enabled = !m.is_sync_disabled(&path);
                DetailFile::syncable(path, enabled, live)
            } else {
                DetailFile::plain(path)
            }
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut files: Vec<DetailFile> = Vec::new();
        for f in &m.files {
            if seen.insert(f.clone()) {
                files.push(make_file(f.clone()));
            }
        }
        for s in &m.synced {
            if seen.insert(s.target.clone()) {
                files.push(make_file(s.target.clone()));
            }
        }
        for t in &m.sync_disabled {
            if seen.insert(t.clone()) {
                files.push(make_file(t.clone()));
            }
        }
        if let Some(info) = remote_meta {
            for s in &info.sync {
                if seen.insert(s.target.clone()) {
                    files.push(make_file(s.target.clone()));
                }
            }
        }
        // Also surface any additional files currently present on disk (e.g. `.data/`).
        if let Some(d) = detected {
            for f in d.list_files() {
                if seen.insert(f.clone()) {
                    files.push(make_file(f));
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let folder = if m.path.is_empty() {
            m.install_dir.clone()
        } else {
            m.install_dir.join(&m.path)
        };
        let source_fact = match m.source.local_path() {
            Some(zip) => FactItem::plain("Source", format!("zip file {}", zip.display())),
            None => {
                let text = format!("{} ({})", m.source.name, m.source.url);
                if m.source.url.starts_with("https://") || m.source.url.starts_with("http://") {
                    FactItem::linked("Source", text, m.source.url.clone())
                } else {
                    FactItem::plain("Source", text)
                }
            }
        };
        let mut facts = vec![FactItem::plain("Folder", folder.display().to_string()), source_fact];
        let is_lib = remote_meta.map(|i| i.library).unwrap_or(m.library);
        if let Some(problem) = detected.and_then(|d| d.main_lua_problem()) {
            let label = if problem.starts_with("Invalid Lua in ") {
                "Lua"
            } else {
                "main.lua"
            };
            facts.push(FactItem::plain(label, problem));
        } else if let Some(warnings) = detected.and_then(|d| d.lua_warnings(is_lib)) {
            facts.push(FactItem::plain("Lua check", warnings));
        }
        if let Some(release) = m.release {
            facts.push(FactItem::plain("Release", release.to_string()));
        }
        let has_author = remote_meta
            .map(|i| !i.author.trim().is_empty())
            .unwrap_or_else(|| !m.author.trim().is_empty());
        if let Some(info) = remote_meta {
            push_metadata_facts(&mut facts, MetadataView::from_info(info));
        } else {
            push_metadata_facts(&mut facts, MetadataView::from_managed(m));
        }
        if !has_author {
            if let Some(author) = detected.and_then(|d| d.lua_meta()).and_then(|l| l.author.as_deref()) {
                facts.push(FactItem::plain("Author", author));
            }
        }
        facts.push(FactItem::plain("Id", m.id.clone()));
        let long_description = remote_meta
            .filter(|i| !i.long_description.is_empty())
            .map(|i| i.long_description.clone())
            .unwrap_or_else(|| m.long_description.clone());
        let release_notes = remote_meta.and_then(|i| i.release_notes.clone()).unwrap_or_default();
        let mut details = Details {
            long_description,
            release_notes,
            facts,
            files,
            ..Details::default()
        };
        let (repo, branch) = match remote_meta {
            Some(info) if !info.repo.is_empty() => (info.repo.as_str(), info.branch.as_str()),
            _ => (m.repo.as_str(), m.branch.as_str()),
        };
        let local_dir = (!m.path.is_empty()).then(|| m.install_dir.join(&m.path));
        let card_key = format!("{card_source_url}|{}", m.id);
        let local_readme = detected.and_then(|d| d.read_readme());
        self.populate_readme_with(
            &mut details,
            &ReadmeLookup {
                repo,
                branch,
                local_readme: local_readme.as_deref(),
                local_dir: local_dir.as_deref(),
                card_key: Some(&card_key),
                allowed_hosts: &idx.allowed_hosts,
                allow_http: idx.allow_http_images,
            },
        );
        details
    }

    fn record_row(&self, m: &ManagedAddon, idx: &RowIndex<'_>) -> Row {
        let local_dir = (!m.path.is_empty()).then(|| m.install_dir.join(&m.path));
        let detected = idx.detected_for_managed(self, m);
        let icon_ref = m
            .icon
            .as_deref()
            .or_else(|| crate::detected::local_icon_rel(&m.files, &m.path))
            .or_else(|| detected.and_then(|d| d.icon_file.as_deref()));
        let (icon, icon_source) = self.resolve_icon_with(&IconLookup {
            icon: icon_ref,
            source_base: Some(m.source.url.as_str()),
            repo: &m.repo,
            branch: &m.branch,
            local_dir: local_dir.as_deref(),
            allowed_hosts: &idx.allowed_hosts,
            allow_http: idx.allow_http_images,
        });
        let lua = detected.and_then(|d| d.lua_meta());
        let disabled = m.disabled || detected.is_some_and(|d| !d.in_addons_txt);
        let dependents = idx.dependents_for(&m.id, &m.path);
        let author = if !m.author.trim().is_empty() {
            m.author.clone()
        } else {
            lua.and_then(|l| l.author.clone()).unwrap_or_default()
        };
        let description = if !m.description.trim().is_empty() {
            m.description.clone()
        } else {
            lua.and_then(|l| l.description.clone()).unwrap_or_default()
        };
        let version = if !m.version.trim().is_empty() {
            m.version.clone()
        } else {
            lua.and_then(|l| l.version.clone()).unwrap_or_default()
        };
        let lua_note = detected.and_then(|d| d.main_lua_problem().or_else(|| d.lua_warnings(m.library)));
        let warning = combine_warnings(m.warning.as_deref(), lua_note.as_deref());
        let has_live_sync = m.data_release.is_some() && m.synced.iter().any(|s| !m.is_sync_disabled(&s.target));
        Row {
            source_url: m.source.url.clone(),
            id: m.id.clone(),
            name: m.name.clone(),
            alias: m.alias.clone(),
            author,
            description,
            details: self.installed_details(m, None, &m.source.url, detected, idx),
            tags: m.tags.clone(),
            keywords: m.keywords.clone(),
            warning,
            library: m.library,
            icon,
            icon_source,
            version,
            status: String::new(),
            tone: Tone::Muted,
            unsigned: false,
            restricted: false,
            disabled,
            has_live_sync,
            dependents,
            note: join_note([self.place(m)]),
            action: String::new(),
            installed: true,
            folder_path: if m.path.is_empty() {
                m.install_dir.display().to_string()
            } else {
                m.install_dir.join(&m.path).display().to_string()
            },
            size: 0,
            downloads: m.downloads.unwrap_or(0),
            like_percentage: m.like_percentage,
            votes: m.votes.unwrap_or(0),
            added_at: m.added_at.clone(),
        }
    }

    /// Where an addon lives, mentioned only when it isn't the usual folder.
    fn place(&self, m: &ManagedAddon) -> Option<String> {
        match self.settings.default_install_dir.as_deref() {
            Some(d) if self.same_dir_cached(d, &m.install_dir) => None,
            _ => Some(format!("in {}", m.install_dir.display())),
        }
    }

    /// Rows for what `source` lists, plus its installed addons it no longer lists.
    /// When `installed_only` is true, non-installed remote rows are skipped while returning the full section count.
    fn source_rows(
        &self,
        source: &Source,
        list: &[RemoteAddon],
        idx: &RowIndex<'_>,
        installed_only: bool,
    ) -> (Vec<Row>, usize) {
        let place = |m: &ManagedAddon| self.place(m);
        let mut rows = Vec::with_capacity(if installed_only { 16 } else { list.len() });
        let mut listed_ids: HashSet<&str> = HashSet::with_capacity(list.len());
        let mut total_count = 0usize;
        for remote in list {
            let info = &remote.info;
            if listed_ids.insert(info.id.as_str()) {
                total_count += 1;
            }
            let installed = idx.managed_by_id.get(info.id.as_str()).copied();
            let detected = if installed.is_none() {
                idx.find_detected_unmanaged(&info.path)
                    .or_else(|| idx.find_detected_unmanaged(&info.id))
            } else {
                None
            };
            if installed_only && installed.is_none() && detected.is_none() {
                continue;
            }
            let sync = sync_note(info, |t| match installed {
                Some(m) => !m.is_sync_disabled(t),
                None => !self.is_pre_sync_disabled(&info.id, t),
            });
            let trust = self.trust(source, info);
            let unsigned = trust == Trust::Unsigned;
            let on_disk = installed.and_then(|m| idx.detected_for_managed(self, m)).or(detected);
            let local_dir = installed
                .and_then(|m| (!m.path.is_empty()).then(|| m.install_dir.join(&m.path)))
                .or_else(|| detected.map(|d| d.install_dir.join(&d.folder)));
            let icon_ref = info
                .icon
                .as_deref()
                .or_else(|| installed.and_then(|m| crate::detected::local_icon_rel(&m.files, &m.path)))
                .or_else(|| on_disk.and_then(|d| d.icon_file.as_deref()));
            let (icon, icon_source) = self.resolve_icon_with(&IconLookup {
                icon: icon_ref,
                source_base: Some(source.url.as_str()),
                repo: &info.repo,
                branch: &info.branch,
                local_dir: local_dir.as_deref(),
                allowed_hosts: &idx.allowed_hosts,
                allow_http: idx.allow_http_images,
            });
            let disabled = match (installed, detected) {
                (Some(m), _) => m.disabled || on_disk.is_some_and(|d| !d.in_addons_txt),
                (None, Some(d)) => !d.in_addons_txt,
                (None, None) => false,
            };
            let dependents = if installed.is_some() || detected.is_some() {
                let folder = installed
                    .map(|m| m.path.as_str())
                    .filter(|p| !p.is_empty())
                    .or_else(|| detected.map(|d| d.folder.as_str()))
                    .unwrap_or(info.path.as_str());
                idx.dependents_for(&info.id, folder)
            } else {
                Vec::new()
            };
            let on_disk_lua = on_disk.and_then(|d| d.lua_meta());
            let has_live_sync = installed.is_some_and(|m| {
                m.source.url == source.url && info.sync.iter().any(|f| f.live && !m.is_sync_disabled(&f.target))
            });
            let mut row = Row {
                installed: installed.is_some() || detected.is_some(),
                folder_path: local_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .or_else(|| installed.map(|m| m.install_dir.display().to_string()))
                    .unwrap_or_default(),
                unsigned,
                disabled,
                has_live_sync,
                dependents,
                size: info.size,
                source_url: source.url.clone(),
                icon,
                icon_source,
                ..base_row(info)
            };
            if row.author.trim().is_empty() {
                if let Some(a) = installed
                    .map(|m| m.author.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| on_disk_lua.and_then(|l| l.author.as_deref()))
                {
                    row.author = a.to_string();
                }
            }
            if row.description.trim().is_empty() {
                if let Some(desc) = on_disk_lua.and_then(|l| l.description.as_deref()) {
                    row.description = desc.to_string();
                }
            }
            if let Some(note) = on_disk.and_then(|d| d.main_lua_problem().or_else(|| d.lua_warnings(info.library))) {
                row.warning = combine_warnings((!row.warning.is_empty()).then_some(row.warning.as_str()), Some(&note));
            }
            let expanded = self.is_card_expanded(&source.url, &info.id);
            row.details = if !expanded {
                Details::default()
            } else {
                match (installed, detected) {
                    // Installed from here: what is on disk, enriched with live source metadata.
                    (Some(m), _) if m.source.url == source.url => {
                        self.installed_details(m, Some(info), &source.url, on_disk, idx)
                    }
                    // Installed from somewhere else: what is on disk (its "Source" line says where from),
                    // falling back to the listed source's repo for README if needed.
                    (Some(m), _) => {
                        let mut details = self.installed_details(m, None, &source.url, on_disk, idx);
                        if m.repo.is_empty() && !info.repo.is_empty() {
                            details.readme_blocks.clear();
                            details.readme_images.clear();
                            details.readme_source.clear();
                            let local_md = on_disk.and_then(|d| d.read_readme());
                            let local_dir = (!m.path.is_empty()).then(|| m.install_dir.join(&m.path));
                            let card_key = format!("{}|{}", source.url, info.id);
                            self.populate_readme_with(
                                &mut details,
                                &ReadmeLookup {
                                    repo: &info.repo,
                                    branch: &info.branch,
                                    local_readme: local_md.as_deref(),
                                    local_dir: local_dir.as_deref(),
                                    card_key: Some(&card_key),
                                    allowed_hosts: &idx.allowed_hosts,
                                    allow_http: idx.allow_http_images,
                                },
                            );
                        }
                        details
                    }
                    // Already present on disk (manual install or Classic Addon Manager).
                    (None, Some(d)) => self.detected_details(d, Some(remote), &source.url, idx),
                    // Not installed: what this source offers.
                    (None, None) => {
                        let source_text = format!("{} ({})", source.name, source.url);
                        let source_fact = if source.url.starts_with("https://") || source.url.starts_with("http://") {
                            FactItem::linked("Source", source_text, source.url.clone())
                        } else {
                            FactItem::plain("Source", source_text)
                        };
                        let mut facts = vec![
                            FactItem::plain("Folder", format!("{} (inside your addon folder)", info.path)),
                            source_fact,
                        ];
                        if let Some(release) = info.release {
                            facts.push(FactItem::plain("Release", release.to_string()));
                        }
                        push_metadata_facts(&mut facts, MetadataView::from_info(info));
                        facts.push(FactItem::plain("Id", info.id.clone()));
                        let mut details = Details {
                            long_description: info.long_description.clone(),
                            release_notes: info.release_notes.clone().unwrap_or_default(),
                            facts,
                            files: info
                                .sync
                                .iter()
                                .map(|f| {
                                    DetailFile::syncable(
                                        f.target.clone(),
                                        !self.is_pre_sync_disabled(&info.id, &f.target),
                                        f.live,
                                    )
                                })
                                .collect(),
                            ..Details::default()
                        };
                        let card_key = format!("{}|{}", source.url, info.id);
                        self.populate_readme_with(
                            &mut details,
                            &ReadmeLookup {
                                repo: &info.repo,
                                branch: &info.branch,
                                local_readme: None,
                                local_dir: None,
                                card_key: Some(&card_key),
                                allowed_hosts: &idx.allowed_hosts,
                                allow_http: idx.allow_http_images,
                            },
                        );
                        details
                    }
                }
            };
            if let Trust::Rejected(why) = &trust {
                row.version = installed
                    .map(|m| m.version.clone())
                    .or_else(|| match detected.map(|d| &d.origin) {
                        Some(DetectedOrigin::ClassicManager(c)) if !c.version.is_empty() => Some(c.version.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| info.version.clone());
                row.status = "Not trusted".into();
                row.tone = Tone::Error;
                row.note = why.clone();
                rows.push(row);
                continue;
            }
            let deps_note = match info.dependencies.len() {
                0 => None,
                1 => Some(format!("requires {}", info.dependencies[0])),
                n => Some(format!("requires {n} addons")),
            };
            if !remote.has_release {
                match (installed, detected) {
                    (None, None) => {
                        row.status = "No release".into();
                        row.note = join_note([Some("no downloadable release yet".into()), deps_note]);
                    }
                    (None, Some(d)) => match &d.origin {
                        DetectedOrigin::ClassicManager(cam) => {
                            row.version = cam.version.clone();
                            row.status = "Classic Addon Manager".into();
                            row.tone = Tone::Ok;
                            row.note = join_note([
                                Some("installed via Classic Addon Manager".into()),
                                Some("no downloadable release listed".into()),
                            ]);
                        }
                        DetectedOrigin::Manual => {
                            if let Some(ver) = d.lua_meta().and_then(|l| l.version.as_deref()) {
                                row.version = ver.to_string();
                            }
                            row.status = "Installed manually".into();
                            row.tone = if d.main_lua_problem().is_some() && d.in_addons_txt {
                                Tone::Error
                            } else {
                                Tone::Ok
                            };
                            row.note = join_note([
                                Some("found in addon folder".into()),
                                (!d.in_addons_txt).then(|| "not in addons.txt".into()),
                            ]);
                        }
                    },
                    (Some(m), _) => {
                        row.version = m.version.clone();
                        row.status = if m.source.url == source.url {
                            "Up to date".into()
                        } else {
                            format!("From {}", m.source.name)
                        };
                        row.tone = if m.source.url == source.url {
                            Tone::Ok
                        } else {
                            Tone::Muted
                        };
                        row.note = join_note([Some("no downloadable release listed".into()), place(m)]);
                    }
                }
                rows.push(row);
                continue;
            }
            if let (None, Some(d)) = (installed, detected) {
                match &d.origin {
                    DetectedOrigin::ClassicManager(cam) if source.kind == SourceKind::Classic => {
                        if cam_has_update(cam, remote) {
                            row.version = if cam.version.is_empty() || cam.version == info.version {
                                info.version.clone()
                            } else {
                                format!("{} → {}", cam.version, info.version)
                            };
                            row.status = "Update available".into();
                            row.tone = Tone::Attention;
                            row.note = join_note([
                                Some("installed via Classic Addon Manager".into()),
                                Some(human_size(info.size)),
                                deps_note,
                            ]);
                            row.action = "Update".into();
                        } else {
                            row.version = cam.version.clone();
                            row.status = "Up to date".into();
                            row.tone = Tone::Ok;
                            row.note = join_note([Some("installed via Classic Addon Manager".into()), deps_note]);
                            row.action = "Reinstall".into();
                        }
                    }
                    DetectedOrigin::ClassicManager(cam) => {
                        row.version = if cam.version.is_empty() {
                            info.version.clone()
                        } else {
                            cam.version.clone()
                        };
                        row.status = "Classic Addon Manager".into();
                        row.tone = Tone::Ok;
                        row.note = join_note([Some(format!("this source has {}", info.version)), deps_note]);
                        row.action = "Replace".into();
                    }
                    DetectedOrigin::Manual => {
                        let lua_ver = d.lua_meta().and_then(|l| l.version.as_deref()).unwrap_or("");
                        row.version = if lua_ver.is_empty() {
                            info.version.clone()
                        } else if info.version.is_empty() || same_version_label(lua_ver, &info.version) {
                            if info.version.is_empty() {
                                lua_ver.to_string()
                            } else {
                                info.version.clone()
                            }
                        } else {
                            format!("{lua_ver} → {}", info.version)
                        };
                        row.status = if d.in_addons_txt {
                            "Installed manually".into()
                        } else {
                            "Not in addons.txt".into()
                        };
                        row.tone = if d.main_lua_problem().is_some() {
                            if d.in_addons_txt {
                                Tone::Error
                            } else {
                                Tone::Attention
                            }
                        } else if d.in_addons_txt {
                            Tone::Ok
                        } else {
                            Tone::Attention
                        };
                        row.note = join_note([
                            Some("found in addon folder".into()),
                            Some(human_size(info.size)),
                            deps_note,
                        ]);
                        row.action = "Replace".into();
                    }
                }
                rows.push(row);
                continue;
            }
            match installed {
                None => {
                    row.version = info.version.clone();
                    row.note = join_note([Some(human_size(info.size)), deps_note, sync]);
                    row.action = "Install".into();
                }
                Some(m)
                    if m.source.url != source.url
                        && same_publisher(&m.source, source)
                        && compare_remote(source, m, remote) == Change::ChangedWithoutNewRelease =>
                {
                    row.version = m.version.clone();
                    row.status = "Changed without a new release".into();
                    row.tone = Tone::Error;
                    row.note = format!(
                        "differs from release {} installed from {}; not installed",
                        m.release.unwrap_or_default(),
                        m.source.name
                    );
                }
                Some(m)
                    if m.source.url != source.url
                        && same_publisher(&m.source, source)
                        && compare_remote(source, m, remote) == Change::Older =>
                {
                    row.version = m.version.clone();
                    row.status = "Server has an older release".into();
                    row.tone = Tone::Attention;
                    row.note = format!(
                        "installed release {} from {}; this source offers {}; downgrades are not installed",
                        m.release.unwrap_or_default(),
                        m.source.name,
                        info.release.unwrap_or_default()
                    );
                }
                Some(m) if m.source.url != source.url => {
                    row.version = m.version.clone();
                    row.status = format!("From {}", m.source.name);
                    row.note = join_note([Some(format!("this source has {}", info.version)), place(m)]);
                    row.action = "Replace".into();
                }
                Some(m) => match compare_remote(source, m, remote) {
                    Change::Same => {
                        row.version = m.version.clone();
                        row.status = "Up to date".into();
                        row.tone = Tone::Ok;
                        row.note = join_note([deps_note, sync, place(m)]);
                        row.action = "Reinstall".into();
                    }
                    Change::Newer => {
                        row.version = if m.version == info.version {
                            m.version.clone()
                        } else {
                            format!("{} → {}", m.version, info.version)
                        };
                        row.status = "Update available".into();
                        row.tone = Tone::Attention;
                        row.note = join_note([Some(human_size(info.size)), deps_note, sync, place(m)]);
                        row.action = "Update".into();
                    }
                    Change::Older => {
                        row.version = m.version.clone();
                        row.status = "Server has an older release".into();
                        row.tone = Tone::Attention;
                        row.note = format!(
                            "installed release {}, server offers {}; downgrades are not installed",
                            m.release.unwrap_or_default(),
                            info.release.unwrap_or_default()
                        );
                    }
                    Change::ChangedWithoutNewRelease => {
                        row.version = m.version.clone();
                        row.status = "Changed without a new release".into();
                        row.tone = Tone::Error;
                        row.note = "the files changed but the release number didn't; not installed".into();
                    }
                },
            }
            rows.push(row);
        }
        // Installed from this source but no longer listed by it.
        for m in &self.settings.addons {
            if m.source.url == source.url && !listed_ids.contains(m.id.as_str()) {
                total_count += 1;
                rows.push(Row {
                    status: "No longer offered".into(),
                    ..self.record_row(m, idx)
                });
            }
        }
        (rows, total_count)
    }

    pub fn last_refreshed_label(&self) -> String {
        match self.last_refreshed {
            None => String::new(),
            Some(t) => {
                let secs = t.elapsed().as_secs();
                if secs < 60 {
                    "Checked just now".into()
                } else if secs < 3600 {
                    format!("Checked {}m ago", secs / 60)
                } else {
                    format!("Checked {}h ago", secs / 3600)
                }
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let ItemsSummary {
            items,
            filter_counts,
            shown_addon_count,
            total_addon_count,
            pending_update_count,
            selected_source,
            sidebar_sources,
        } = self.items_with_counts();
        let mut icon_targets = Vec::new();
        let mut seen_icons: HashSet<&ImageSource> = HashSet::new();
        let mut source_icons: HashMap<String, Arc<DecodedImage>> = HashMap::new();
        let media = self.media.read_or_recover();
        for s in &sidebar_sources {
            if let Some(img) = s.icon.as_ref() {
                source_icons.insert(s.key.clone(), img.clone());
            }
            if let Some(src) = s.icon_source.as_ref() {
                if !media.images.contains_key(src) && seen_icons.insert(src) {
                    icon_targets.push(src.clone());
                }
            }
        }
        for item in &items {
            if let Item::Addon(r) = item {
                if let Some(src) = r.icon_source.as_ref() {
                    if !media.images.contains_key(src) && seen_icons.insert(src) {
                        icon_targets.push(src.clone());
                    }
                }
            }
        }
        drop(media);
        let autostart_supported = crate::autostart::is_supported();
        let autostart_enabled = autostart_supported && self.autostart_enabled_cached;
        // Autostart prompt must appear only after any bundled config consent modal.
        let show_autostart_prompt =
            autostart_supported && !self.settings.autostart_prompted && self.pending_bundled.is_none();
        let last_refreshed_label = self.last_refreshed_label();
        Snapshot {
            sources: self.settings.sources.clone(),
            source_auth: self.source_auth.clone(),
            source_icons,
            settings_path: self.settings_path.display().to_string(),
            install_dir: self.install_dir_display(),
            auto_detect_install_dir: self.settings.auto_detect_install_dir,
            items,
            busy: self.busy,
            auto_update: self.settings.auto_update,
            update_interval_minutes: self.settings.update_interval_minutes,
            tray_notifications: self.settings.tray_notifications,
            accent: self.settings.accent.clone(),
            theme: self.settings.theme,
            custom_theme: self.settings.custom_theme.clone(),
            theme_export_code: self.export_theme_code(),
            renderer: self.settings.renderer,
            allow_http: self.settings.allow_http,
            allow_unsigned: self.settings.allow_unsigned,
            sort: self.settings.sort,
            descending: self.settings.descending,
            installed_first: self.settings.installed_first,
            view_mode: self.settings.view_mode,
            sidebar_open: self.settings.sidebar_open,
            selected_source,
            sidebar_sources,
            filter: self.filter,
            filter_counts,
            query: self.query.clone(),
            shown_addon_count,
            total_addon_count,
            icon_targets,
            pending_update_count,
            autostart_supported,
            autostart_enabled,
            show_autostart_prompt,
            app_version: CURRENT_VERSION.into(),
            self_update_enabled: self.settings.self_update.enabled,
            self_update_url: self.settings.self_update.url.clone().unwrap_or_default(),
            self_update_key: self.effective_self_update_keys().join(", "),
            app_update_key_locked: self.self_update_key_locked(),
            app_update_status: self.app_update_status.clone(),
            app_update_version: self
                .available_app_update
                .as_ref()
                .map(|u| u.version.trim().trim_start_matches(['v', 'V']).to_string())
                .unwrap_or_default(),
            app_update_notes: self
                .available_app_update
                .as_ref()
                .map(|u| u.notes.clone())
                .unwrap_or_default(),
            app_update_banner: self.available_app_update.is_some() && !self.app_update_dismissed,
            bundled_prompt: self.pending_bundled.as_ref().map(|p| BundledPrompt {
                path: p.path.display().to_string(),
                items: p.items.clone(),
            }),
            last_refreshed_label,
        }
    }
}

fn combine_warnings(existing: Option<&str>, extra: Option<&str>) -> String {
    match (
        existing.map(str::trim).filter(|s| !s.is_empty()),
        extra.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(a), Some(b)) => format!("{a} · {b}"),
        (Some(a), None) => a.to_string(),
        (None, Some(b)) => b.to_string(),
        (None, None) => String::new(),
    }
}

fn same_version_label(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> &str {
        let t = s.trim();
        t.strip_prefix('v').or_else(|| t.strip_prefix('V')).unwrap_or(t)
    }
    norm(a).eq_ignore_ascii_case(norm(b))
}

/// Sorts rows by `sort` (ties by name), precomputing lowercase sort keys in O(N).
pub fn sort_rows(rows: &mut [Row], sort: SortBy, descending: bool, installed_first: bool) {
    let mut keys: Vec<(usize, String)> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (i, r.name.to_lowercase()))
        .collect();
    keys.sort_by(|(ia, na), (ib, nb)| {
        let (a, b) = (&rows[*ia], &rows[*ib]);
        let primary = match sort {
            // (Tag is shown as groups, see App::items; within a group, by name.)
            SortBy::Name | SortBy::Tag => na.cmp(nb),
            SortBy::Status => status_rank(a).cmp(&status_rank(b)),
            SortBy::Size => a.size.cmp(&b.size),
            // Metric sorts put the highest/newest first by default (reversed when descending).
            SortBy::Downloads => b.downloads.cmp(&a.downloads),
            SortBy::Rating => (b.like_percentage.is_some(), b.like_percentage.unwrap_or(0), b.votes).cmp(&(
                a.like_percentage.is_some(),
                a.like_percentage.unwrap_or(0),
                a.votes,
            )),
            SortBy::Added => b
                .added_at
                .as_deref()
                .unwrap_or("")
                .cmp(a.added_at.as_deref().unwrap_or("")),
        };
        let primary = if descending { primary.reverse() } else { primary };
        let ord = primary.then_with(|| na.cmp(nb)).then_with(|| a.id.cmp(&b.id));
        let ord = if installed_first {
            (!a.installed).cmp(&(!b.installed)).then(ord)
        } else {
            ord
        };
        let a_upd = a.status == "Update available";
        let b_upd = b.status == "Update available";
        (!a_upd).cmp(&(!b_upd)).then(ord)
    });
    // Apply the computed permutation in place.
    let mut pos: Vec<usize> = vec![0; rows.len()];
    for (new_idx, (old_idx, _)) in keys.into_iter().enumerate() {
        pos[new_idx] = old_idx;
    }
    let mut visited = vec![false; rows.len()];
    for i in 0..rows.len() {
        if visited[i] || pos[i] == i {
            continue;
        }
        let mut cur = i;
        while !visited[pos[cur]] {
            visited[cur] = true;
            let next = pos[cur];
            if next == i {
                break;
            }
            rows.swap(cur, next);
            cur = next;
        }
        visited[cur] = true;
    }
}

/// Matches `classic-addon-manager`'s `has_update` rule for an addon recorded in
/// `managed_addons.json`.
pub(crate) fn cam_has_update(cam: &CamAddon, remote: &RemoteAddon) -> bool {
    if !remote.has_release || remote.info.version.is_empty() {
        return false;
    }
    if cam.version != remote.info.version {
        return true;
    }
    match (&cam.published_at, &remote.info.published_at) {
        (Some(installed_at), Some(offered_at)) => offered_at > installed_at,
        _ => false,
    }
}

/// Things needing attention first, then installed, then the rest.
fn status_rank(row: &Row) -> u8 {
    match row.status.as_str() {
        "Update available" => 0,
        "Not trusted" | "Changed without a new release" | "Server has an older release" | "Not in addons.txt" => 1,
        "Up to date" | "Installed manually" | "Classic Addon Manager" => 2,
        "" | "No release" => 4,
        _ => 3, // From another source, no longer offered
    }
}

/// True when both sources have the same pinned publisher key.
pub(crate) fn same_publisher(a: &Source, b: &Source) -> bool {
    match (
        a.key.as_deref().and_then(parse_public_key),
        b.key.as_deref().and_then(parse_public_key),
    ) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// Case-insensitive substring check that avoids allocating when both strings are ASCII.
fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Zero-allocation search matcher against pre-lowercased query tokens.
fn matches_query_tokens(row: &Row, tokens: &[String]) -> bool {
    tokens.iter().all(|tok| {
        contains_ci(&row.name, tok)
            || contains_ci(&row.alias, tok)
            || contains_ci(&row.id, tok)
            || contains_ci(&row.author, tok)
            || contains_ci(&row.description, tok)
            || row.tags.iter().any(|t| contains_ci(t, tok))
            || row.keywords.iter().any(|k| contains_ci(k, tok))
    })
}

pub(super) struct MetadataView<'a> {
    pub(super) author: &'a str,
    pub(super) repo: &'a str,
    pub(super) branch: &'a str,
    pub(super) dependencies: &'a [String],
    pub(super) keywords: &'a [String],
    pub(super) library: bool,
    pub(super) kofi: Option<&'a str>,
    pub(super) added_at: Option<&'a str>,
    pub(super) published_at: Option<&'a str>,
    pub(super) commit: Option<&'a str>,
    pub(super) downloads: Option<u64>,
    pub(super) like_percentage: Option<u8>,
    pub(super) votes: Option<u64>,
}

impl<'a> MetadataView<'a> {
    fn from_info(info: &'a AddonInfo) -> Self {
        MetadataView {
            author: &info.author,
            repo: &info.repo,
            branch: &info.branch,
            dependencies: &info.dependencies,
            keywords: &info.keywords,
            library: info.library,
            kofi: info.kofi.as_deref(),
            added_at: info.added_at.as_deref(),
            published_at: info.published_at.as_deref(),
            commit: info.commit.as_deref(),
            downloads: info.downloads,
            like_percentage: info.like_percentage,
            votes: info.votes,
        }
    }

    fn from_managed(m: &'a ManagedAddon) -> Self {
        MetadataView {
            author: &m.author,
            repo: &m.repo,
            branch: &m.branch,
            dependencies: &m.dependencies,
            keywords: &m.keywords,
            library: m.library,
            kofi: m.kofi.as_deref(),
            added_at: m.added_at.as_deref(),
            published_at: m.published_at.as_deref(),
            commit: m.commit.as_deref(),
            downloads: m.downloads,
            like_percentage: m.like_percentage,
            votes: m.votes,
        }
    }
}

/// Validates a Ko-fi handle or URL and normalizes it strictly to `https://ko-fi.com/<handle>`.
pub fn safe_kofi_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let handle = if trimmed.to_ascii_lowercase().starts_with("https://")
        || trimmed.to_ascii_lowercase().starts_with("http://")
    {
        let parsed = reqwest::Url::parse(trimmed).ok()?;
        if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
            return None;
        }
        let host = parsed.host_str()?.to_ascii_lowercase();
        if host != "ko-fi.com" && host != "www.ko-fi.com" {
            return None;
        }
        let mut segs = parsed.path_segments()?.filter(|s| !s.is_empty());
        let first = segs.next()?;
        if segs.next().is_some() {
            return None;
        }
        first.to_string()
    } else {
        trimmed.trim_start_matches('/').to_string()
    };
    if handle.is_empty()
        || handle.len() > 64
        || handle == "."
        || handle == ".."
        || !handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(format!("https://ko-fi.com/{handle}"))
}

pub(super) fn push_metadata_facts(facts: &mut Vec<FactItem>, m: MetadataView<'_>) {
    if !m.author.trim().is_empty() {
        facts.push(FactItem::plain("Author", m.author.trim().to_string()));
    }
    if !m.repo.trim().is_empty() {
        let repo = m.repo.trim().trim_matches('/');
        let branch = m.branch.trim();
        if is_valid_github_repo(repo) {
            let url = format!("https://github.com/{repo}");
            let value = if branch.is_empty() || branch == "main" {
                url.clone()
            } else {
                format!("{url} ({branch})")
            };
            facts.push(FactItem::linked("Repository", value, url));
        } else {
            facts.push(FactItem::plain("Repository", repo.to_string()));
        }
    }
    if let Some(kofi) = m.kofi.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(url) = safe_kofi_url(kofi) {
            facts.push(FactItem::linked("Ko-fi", url.clone(), url));
        } else {
            facts.push(FactItem::plain("Ko-fi", kofi.to_string()));
        }
    }
    if let Some(downloads) = m.downloads {
        facts.push(FactItem::plain("Downloads", format_count(downloads)));
    }
    match (m.like_percentage, m.votes) {
        (Some(pct), Some(v)) => {
            let label = if v == 1 { "vote" } else { "votes" };
            facts.push(FactItem::plain(
                "Rating",
                format!("{pct}% positive ({} {label})", format_count(v)),
            ));
        }
        (Some(pct), None) => {
            facts.push(FactItem::plain("Rating", format!("{pct}% positive")));
        }
        (None, Some(v)) if v > 0 => {
            let label = if v == 1 { "vote" } else { "votes" };
            facts.push(FactItem::plain("Rating", format!("{} {label}", format_count(v))));
        }
        _ => {}
    }
    if !m.dependencies.is_empty() {
        facts.push(FactItem::plain("Dependencies", m.dependencies.join(", ")));
    }
    if !m.keywords.is_empty() {
        facts.push(FactItem::plain("Keywords", m.keywords.join(", ")));
    }
    if m.library {
        facts.push(FactItem::plain("Library", "Yes"));
    }
    if let Some(sha) = m.commit.map(str::trim).filter(|s| !s.is_empty()) {
        let short: String = sha.chars().take(8).collect();
        facts.push(FactItem::plain("Commit", short));
    }
    if let Some(ts) = m.published_at.and_then(format_timestamp) {
        facts.push(FactItem::plain("Updated", ts));
    }
    if let Some(ts) = m.added_at.and_then(format_timestamp) {
        facts.push(FactItem::plain("Added", ts));
    }
}

fn format_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_timestamp(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        if let Some(date) = s.get(..10) {
            return Some(date.to_string());
        }
    }
    Some(s.to_string())
}

fn sync_note(info: &AddonInfo, is_enabled: impl Fn(&str) -> bool) -> Option<String> {
    let total = info.sync.len();
    if total == 0 {
        return None;
    }
    let enabled = info.sync.iter().filter(|f| is_enabled(&f.target)).count();
    match (enabled, total) {
        (0, _) => Some("file sync off".into()),
        (1, 1) => Some("syncs 1 file".into()),
        (e, t) if e == t => Some(format!("syncs {t} files")),
        (e, t) => Some(format!("syncs {e} of {t} files")),
    }
}

fn join_note<const N: usize>(parts: [Option<String>; N]) -> String {
    parts.into_iter().flatten().collect::<Vec<_>>().join(" · ")
}

fn base_row(info: &AddonInfo) -> Row {
    Row {
        source_url: String::new(),
        id: info.id.clone(),
        name: info.name.clone(),
        alias: info.alias.clone(),
        author: info.author.clone(),
        description: info.description.clone(),
        tags: info.tags.clone(),
        keywords: info.keywords.clone(),
        warning: info.warning.clone().unwrap_or_default(),
        library: info.library,
        icon: None,
        icon_source: None,
        version: String::new(),
        status: String::new(),
        tone: Tone::Muted,
        unsigned: false,
        restricted: info.restricted,
        disabled: false,
        has_live_sync: false,
        dependents: Vec::new(),
        note: String::new(),
        action: String::new(),
        installed: false,
        folder_path: String::new(),
        size: 0,
        downloads: info.downloads.unwrap_or(0),
        like_percentage: info.like_percentage,
        votes: info.votes.unwrap_or(0),
        added_at: info.added_at.clone(),
        details: Details::default(),
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

pub(crate) fn same_dir(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(x), Ok(y)) if x == y)
}
