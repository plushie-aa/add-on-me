//! Row builders for server catalogs, local installs, and unmatched detected folders.

use std::collections::HashSet;

use crate::{
    api::RemoteAddon,
    detected::{DetectedAddon, DetectedOrigin},
    settings::{ManagedAddon, Source, SourceKind},
};

use super::super::*;
use super::*;

impl App {
    pub(super) fn record_rows(
        &self,
        which: impl Fn(&ManagedAddon) -> bool,
        status: &str,
        idx: &RowIndex<'_>,
    ) -> Vec<Row> {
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
    pub(super) fn local_rows(&self, idx: &RowIndex<'_>) -> Vec<Row> {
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
    pub(super) fn detected_for_managed(&self, m: &ManagedAddon) -> Option<&DetectedAddon> {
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

    pub(super) fn unmatched_detected_rows(&self, idx: &RowIndex<'_>) -> Vec<Row> {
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

    fn record_row(&self, m: &ManagedAddon, idx: &RowIndex<'_>) -> Row {
        let local_dir = (!m.path.is_empty()).then(|| m.install_dir.join(&m.path));
        let detected = idx.detected_for_managed(self, m);
        let icon_ref = m
            .icon
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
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
}

pub(super) struct SourceRowsResult {
    pub(super) rows: Vec<Row>,
    pub(super) total_count: usize,
    pub(super) skipped_count: usize,
    pub(super) skipped_warnings: usize,
    pub(super) key_mismatch_count: usize,
}

impl App {
    /// Rows for what `source` lists, plus its installed addons it no longer lists.
    /// When `installed_only` is true, non-installed remote rows are skipped while returning the full
    /// section count, warning count among skipped rows, and publisher key-mismatch count.
    pub(super) fn source_rows(
        &self,
        source: &Source,
        list: &[RemoteAddon],
        idx: &RowIndex<'_>,
        installed_only: bool,
        query_tokens: &[String],
    ) -> SourceRowsResult {
        let place = |m: &ManagedAddon| self.place(m);
        let trusts = self.trust_for_list(source, list);
        let key_mismatch_count = if source.kind == SourceKind::Signed && source.key.is_some() {
            trusts
                .iter()
                .filter(|t| matches!(t, Trust::Rejected(ref why) if why.contains("does not match the publisher's key")))
                .count()
        } else {
            0
        };
        let parsed_base = details::ParsedSourceBase::parse(&source.url, &idx.allowed_hosts, idx.allow_http_images);
        let mut rows = Vec::with_capacity(if installed_only || !query_tokens.is_empty() {
            16
        } else {
            list.len()
        });
        let mut listed_ids: HashSet<&str> = HashSet::with_capacity(list.len());
        let include_keywords = !query_tokens.is_empty();
        let mut total_count = 0usize;
        let mut skipped_count = 0usize;
        let mut skipped_warnings = 0usize;
        for (remote, trust) in list.iter().zip(trusts.iter()) {
            let info = &remote.info;
            if !listed_ids.insert(info.id.as_str()) {
                continue;
            }
            total_count += 1;
            let installed = idx.managed_by_id.get(info.id.as_str()).copied();
            let detected = if installed.is_none() {
                idx.find_detected_unmanaged(&info.path)
                    .or_else(|| idx.find_detected_unmanaged(&info.id))
            } else {
                None
            };
            if installed.is_none() && detected.is_none() {
                if installed_only {
                    skipped_count += 1;
                    let has_warning = info.warning.as_deref().is_some_and(|w| !w.trim().is_empty())
                        || matches!(trust, Trust::Unsigned | Trust::Rejected(_));
                    if has_warning {
                        skipped_warnings += 1;
                    }
                    continue;
                }
                if !query_tokens.is_empty() && !matches_query_info(info, query_tokens) {
                    continue;
                }
            }
            let sync = sync_note(info, |t| match installed {
                Some(m) => !m.is_sync_disabled(t),
                None => !self.is_pre_sync_disabled(&info.id, t),
            });
            let unsigned = *trust == Trust::Unsigned;
            let on_disk = installed.and_then(|m| idx.detected_for_managed(self, m)).or(detected);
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
            let icon_source = if icon_ref.is_some() {
                self.resolve_icon_source_with(
                    &IconLookup {
                        icon: icon_ref,
                        source_base: Some(source.url.as_str()),
                        repo: &info.repo,
                        branch: &info.branch,
                        local_dir: local_dir.as_deref(),
                        allowed_hosts: &idx.allowed_hosts,
                        allow_http: idx.allow_http_images,
                    },
                    parsed_base.as_ref(),
                )
            } else {
                None
            };
            let icon = None;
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
                ..format::base_row_for_view(info, include_keywords)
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
        // Hydrate cached icon bitmaps under one shared `MediaCache` read lock instead of per-addon locks.
        {
            let media = self.media.read_or_recover();
            if !media.images.is_empty() {
                for row in &mut rows {
                    if let Some(ref src) = row.icon_source {
                        if let Some(ImageState::Loaded(img)) = media.images.get(src) {
                            row.icon = img.clone();
                        }
                    }
                }
            }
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
        SourceRowsResult {
            rows,
            total_count,
            skipped_count,
            skipped_warnings,
            key_mismatch_count,
        }
    }
}
