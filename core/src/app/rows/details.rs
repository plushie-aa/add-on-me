//! Icon resolution, README/markdown hydration, and expanded-card details assembly.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use addon_shared::{is_valid_github_repo, AddonInfo};

use crate::{
    api::RemoteAddon,
    detected::{DetectedAddon, DetectedOrigin},
    markdown::{self, AllowedOrigin, ImageSource},
    settings::ManagedAddon,
};

use super::super::ops::readme_cache_key;
use super::super::*;
use super::*;

/// Pre-parsed source URL metadata shared across all addons in one source during a snapshot.
pub(super) struct ParsedSourceBase {
    base_trimmed: String,
    canonical_base_no_slash: Option<String>,
    base_with_slash: reqwest::Url,
    base_origin: AllowedOrigin,
    expected_prefix: String,
    addon_icon_prefix: String,
    base_is_safe: bool,
}

impl ParsedSourceBase {
    pub(super) fn parse(base_raw: &str, allowed_origins: &[AllowedOrigin], allow_http: bool) -> Option<Self> {
        let base = base_raw.trim();
        if !(base.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"))
            || base.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")))
        {
            return None;
        }
        let base_u = reqwest::Url::parse(base).ok()?;
        let base_origin = AllowedOrigin::from_url(base)?;
        let base_path = base_u.path().trim_end_matches('/');
        let with_slash = format!("{}/", base.trim_end_matches('/'));
        let base_with_slash = reqwest::Url::parse(&with_slash).ok()?;
        let base_is_safe = markdown::is_safe_image_url(&base_with_slash, allowed_origins, allow_http);
        let canonical_base_no_slash = (base_u.query().is_none() && base_u.fragment().is_none())
            .then(|| base_with_slash.as_str().trim_end_matches('/').to_string());
        Some(ParsedSourceBase {
            base_trimmed: base.to_string(),
            canonical_base_no_slash,
            base_with_slash,
            base_origin,
            expected_prefix: format!("{base_path}/"),
            addon_icon_prefix: format!("{base_path}/api/addons/"),
            base_is_safe,
        })
    }

    fn resolve_relative_icon(
        &self,
        raw: &str,
        allowed_hosts: &[AllowedOrigin],
        allow_http: bool,
    ) -> Option<ImageSource> {
        if raw.starts_with("//")
            || raw.contains('\\')
            || raw.contains("..")
            || raw.split(['?', '#']).next().is_some_and(|p| p.contains(':'))
        {
            return None;
        }
        // Fast path for standard `/api/addons/{id}/icon` paths (avoids per-addon URL parsing).
        if self.base_is_safe {
            if let Some(prefix) = self.canonical_base_no_slash.as_deref() {
                if let Some(id) = raw.strip_prefix("/api/addons/").and_then(|r| r.strip_suffix("/icon")) {
                    if !id.contains('/') && addon_shared::is_valid_id(id) {
                        return Some(ImageSource::SourceIcon {
                            source_url: self.base_trimmed.clone(),
                            url: format!("{prefix}{raw}"),
                        });
                    }
                }
            }
        }
        let joined = self.base_with_slash.join(raw.trim_start_matches('/')).ok()?;
        if !self.base_origin.matches(&joined)
            || !joined.path().starts_with(&self.expected_prefix)
            || !markdown::is_safe_image_url(&joined, allowed_hosts, allow_http)
        {
            return None;
        }
        let is_source_addon_icon = joined
            .path()
            .strip_prefix(&self.addon_icon_prefix)
            .and_then(|rest| rest.strip_suffix("/icon"))
            .is_some_and(|id| !id.contains('/') && addon_shared::is_valid_id(id));
        Some(if is_source_addon_icon {
            ImageSource::SourceIcon {
                source_url: self.base_trimmed.clone(),
                url: joined.into(),
            }
        } else {
            ImageSource::Remote(joined.into())
        })
    }
}

impl App {
    pub(super) fn resolve_server_icon(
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

    pub(super) fn resolve_icon_source_with(
        &self,
        q: &IconLookup<'_>,
        parsed_base: Option<&ParsedSourceBase>,
    ) -> Option<ImageSource> {
        let raw = q.icon.map(str::trim).filter(|s| !s.is_empty())?;
        // Server-relative icon path (e.g. `/api/addons/{id}/icon` from addon-server).
        if raw.starts_with('/') {
            if let Some(base) = parsed_base {
                return base.resolve_relative_icon(raw, q.allowed_hosts, q.allow_http);
            }
            if let Some(base_raw) = q.source_base {
                if let Some(base) = ParsedSourceBase::parse(base_raw, q.allowed_hosts, q.allow_http) {
                    return base.resolve_relative_icon(raw, q.allowed_hosts, q.allow_http);
                }
            }
        }
        markdown::resolve_image_source_with_origins(
            raw,
            &self.github_raw_url,
            q.repo,
            q.branch,
            q.local_dir,
            q.allowed_hosts,
            q.allow_http,
        )
    }

    pub(super) fn resolve_icon_with(&self, q: &IconLookup<'_>) -> (Option<Arc<DecodedImage>>, Option<ImageSource>) {
        let Some(src) = self.resolve_icon_source_with(q, None) else {
            return (None, None);
        };
        let img = match self.media.read_or_recover().images.get(&src) {
            Some(ImageState::Loaded(img)) => img.clone(),
            _ => None,
        };
        (img, Some(src))
    }

    pub(super) fn detected_details(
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
        if let Some(api_text) = self.check_dir_against_aac_api(&folder) {
            facts.push(FactItem::plain("API notes (advisory)", api_text));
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

    pub(super) fn populate_readme_with(&self, details: &mut Details, q: &ReadmeLookup<'_>) {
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

    /// What an installed addon's card shows when opened.
    pub(super) fn installed_details(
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
        if let Some(api_text) = self.check_dir_against_aac_api(&folder) {
            facts.push(FactItem::plain("API notes (advisory)", api_text));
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
}
