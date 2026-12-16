//! Per-snapshot lookup indices, pending update keys, and README target discovery.

use std::collections::{HashMap, HashSet};

use crate::{
    detected::DetectedAddon,
    markdown::{AllowedOrigin, ImageSource},
    settings::{ManagedAddon, SourceKind},
};

use super::super::*;
use super::format::cam_has_update;

/// Precomputed lookup maps per snapshot pass to keep rendering O(N + D + M).
pub(super) struct RowIndex<'a> {
    pub(super) managed_by_id: HashMap<&'a str, &'a ManagedAddon>,
    pub(super) detected_by_folder_lower: HashMap<String, Vec<&'a DetectedAddon>>,
    pub(super) unmanaged_detected: Vec<&'a DetectedAddon>,
    pub(super) unmanaged_by_folder_lower: HashMap<String, &'a DetectedAddon>,
    /// dependency key (lowercased) -> list of `(owner_id_lower, owner_path_lower, display_name)`.
    pub(super) dependents_by_key_lower: HashMap<String, Vec<(String, String, String)>>,
    pub(super) offered_folders_lower: HashSet<String>,
    pub(super) allowed_hosts: Vec<AllowedOrigin>,
    pub(super) allow_http_images: bool,
}

pub(super) struct SectionBuildState<'a> {
    pub(super) items: &'a mut Vec<Item>,
    pub(super) query_tokens: &'a [String],
    pub(super) filtering: bool,
    pub(super) force_expanded: bool,
    pub(super) dedup_rows: bool,
    pub(super) counts: &'a mut FilterCounts,
    pub(super) seen_for_counts: &'a mut HashSet<(u64, u64)>,
    pub(super) seen_installed_ids: &'a mut HashSet<String>,
    pub(super) seen_disabled_ids: &'a mut HashSet<String>,
    pub(super) shown_count: &'a mut usize,
}

pub(super) struct IconLookup<'a> {
    pub(super) icon: Option<&'a str>,
    pub(super) source_base: Option<&'a str>,
    pub(super) repo: &'a str,
    pub(super) branch: &'a str,
    pub(super) local_dir: Option<&'a Path>,
    pub(super) allowed_hosts: &'a [AllowedOrigin],
    pub(super) allow_http: bool,
}

pub(super) struct ReadmeLookup<'a> {
    pub(super) repo: &'a str,
    pub(super) branch: &'a str,
    pub(super) local_readme: Option<&'a str>,
    pub(super) local_dir: Option<&'a Path>,
    pub(super) card_key: Option<&'a str>,
    pub(super) allowed_hosts: &'a [AllowedOrigin],
    pub(super) allow_http: bool,
}

fn get_ci<'m, V>(map: &'m HashMap<String, V>, key: &str) -> Option<&'m V> {
    if key.bytes().all(|b| !b.is_ascii_uppercase()) {
        map.get(key)
    } else {
        map.get(&key.to_ascii_lowercase())
    }
}

fn contains_ci_key(set: &HashSet<String>, key: &str) -> bool {
    if key.bytes().all(|b| !b.is_ascii_uppercase()) {
        set.contains(key)
    } else {
        set.contains(&key.to_ascii_lowercase())
    }
}

impl<'a> RowIndex<'a> {
    pub(super) fn build(app: &'a App) -> Self {
        let managed_by_id: HashMap<&'a str, &'a ManagedAddon> =
            app.settings.addons.iter().map(|m| (m.id.as_str(), m)).collect();

        let (detected_by_folder_lower, unmanaged_detected, unmanaged_by_folder_lower) = if app.detected.is_empty() {
            (HashMap::new(), Vec::new(), HashMap::new())
        } else {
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
            (detected_by_folder_lower, unmanaged_detected, unmanaged_by_folder_lower)
        };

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
        if !unmanaged_by_folder_lower.is_empty() {
            for s in &app.settings.sources {
                if let Some(Ok(list)) = app.remote.get(&s.url) {
                    for r in list {
                        if !r.info.path.is_empty() {
                            if let Some(d) = get_ci(&unmanaged_by_folder_lower, &r.info.path) {
                                offered_folders_lower.insert(d.folder.to_ascii_lowercase());
                            }
                        }
                        if !r.info.id.is_empty() && !r.info.id.eq_ignore_ascii_case(&r.info.path) {
                            if let Some(d) = get_ci(&unmanaged_by_folder_lower, &r.info.id) {
                                offered_folders_lower.insert(d.folder.to_ascii_lowercase());
                            }
                        }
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

    pub(super) fn is_offered_folder(&self, folder: &str) -> bool {
        !self.offered_folders_lower.is_empty() && contains_ci_key(&self.offered_folders_lower, folder)
    }

    pub(super) fn detected_for_managed(&self, app: &App, m: &ManagedAddon) -> Option<&'a DetectedAddon> {
        if self.detected_by_folder_lower.is_empty() {
            return None;
        }
        if !m.path.is_empty() {
            if let Some(list) = get_ci(&self.detected_by_folder_lower, &m.path) {
                if let Some(&d) = list
                    .iter()
                    .find(|d| app.same_dir_cached(&m.install_dir, &d.install_dir))
                {
                    return Some(d);
                }
            }
        }
        if let Some(list) = get_ci(&self.detected_by_folder_lower, &m.id) {
            if let Some(&d) = list
                .iter()
                .find(|d| app.same_dir_cached(&m.install_dir, &d.install_dir))
            {
                return Some(d);
            }
        }
        None
    }

    pub(super) fn find_detected_unmanaged(&self, id_or_path: &str) -> Option<&'a DetectedAddon> {
        if self.unmanaged_by_folder_lower.is_empty() || id_or_path.is_empty() {
            return None;
        }
        get_ci(&self.unmanaged_by_folder_lower, id_or_path).copied()
    }

    pub(super) fn dependents_for(&self, id: &str, folder: &str) -> Vec<String> {
        if self.dependents_by_key_lower.is_empty() {
            return Vec::new();
        }
        let mut names = Vec::new();
        let mut collect_from = |key: &str| {
            if key.is_empty() {
                return;
            }
            if let Some(entries) = get_ci(&self.dependents_by_key_lower, key) {
                for (owner_id, owner_path, display) in entries {
                    let is_self = (!id.is_empty() && owner_id.eq_ignore_ascii_case(id))
                        || (!folder.is_empty() && !owner_path.is_empty() && owner_path.eq_ignore_ascii_case(folder));
                    if !is_self {
                        names.push(display.clone());
                    }
                }
            }
        };
        collect_from(id);
        if !folder.eq_ignore_ascii_case(id) {
            collect_from(folder);
        }
        if names.len() > 1 {
            names.sort_by_key(|n| n.to_lowercase());
            names.dedup();
        }
        names
    }
}

pub(super) struct ItemsSummary {
    pub(super) items: Vec<Item>,
    pub(super) filter_counts: FilterCounts,
    pub(super) top_tags: Vec<(String, usize)>,
    pub(super) discovery_items: Vec<DiscoveryItem>,
    pub(super) shown_addon_count: usize,
    pub(super) total_addon_count: usize,
    pub(super) pending_update_count: usize,
    pub(super) selected_source: String,
    pub(super) sidebar_sources: Vec<SidebarSource>,
}

impl App {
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
        let managed_by_id: HashMap<&str, &ManagedAddon> =
            self.settings.addons.iter().map(|m| (m.id.as_str(), m)).collect();
        let unmanaged_by_folder: HashMap<String, &DetectedAddon> =
            if self.settings.sources.iter().any(|s| s.kind == SourceKind::Classic) {
                self.detected_unmanaged()
                    .into_iter()
                    .map(|d| (d.folder.to_ascii_lowercase(), d))
                    .collect()
            } else {
                HashMap::new()
            };
        for source in &self.settings.sources {
            let Some(Ok(list)) = self.remote.get(&source.url) else {
                continue;
            };
            for remote in list {
                if !remote.has_release {
                    continue;
                }
                let info = &remote.info;
                if let Some(&m) = managed_by_id.get(info.id.as_str()) {
                    if m.source.url == source.url
                        && !matches!(self.trust(source, info), Trust::Rejected(_))
                        && compare_remote(source, m, remote) == Change::Newer
                    {
                        let ver = if m.version == info.version {
                            m.version.clone()
                        } else {
                            format!("{} → {}", m.version, info.version)
                        };
                        pending.push(format!("{}@{ver}", info.id));
                    }
                } else if source.kind == SourceKind::Classic && !unmanaged_by_folder.is_empty() {
                    let detected = (!info.path.is_empty())
                        .then(|| get_ci(&unmanaged_by_folder, &info.path).copied())
                        .flatten()
                        .or_else(|| {
                            (!info.id.is_empty())
                                .then(|| get_ci(&unmanaged_by_folder, &info.id).copied())
                                .flatten()
                        });
                    if let Some(d) = detected {
                        if let DetectedOrigin::ClassicManager(cam) = &d.origin {
                            if !matches!(self.trust(source, info), Trust::Rejected(_)) && cam_has_update(cam, remote) {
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
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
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
                .map(str::trim)
                .filter(|s| !s.is_empty())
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
}
