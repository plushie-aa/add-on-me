//! Operator-shipped `add-on-me.kdl` bundled config parsing and consent application.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use kdl::KdlDocument;

use super::kdl_codec::{
    describe_kdl_error, parse_accent, parse_bool_arg, parse_bool_prop, parse_interval_minutes, parse_order,
    parse_renderer, parse_sort, parse_source, parse_view,
};
use super::*;

pub const BUNDLED_CONFIG_FILE: &str = "add-on-me.kdl";

pub const MAX_BUNDLED_CONFIG_BYTES: u64 = 64 * 1024;

/// `$ADD_ON_ME_BUNDLED_CONFIG` if set, else `<exe_dir>/add-on-me.kdl`.
pub fn bundled_config_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ADD_ON_ME_BUNDLED_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|dir| dir.join(BUNDLED_CONFIG_FILE))
}

pub const MAX_BUNDLED_WELCOME_CHARS: usize = 240;

/// Optional `add-on-me.kdl` defaults restricted to signed HTTPS sources and benign UI preferences.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BundledConfig {
    pub sources: Vec<Source>,
    /// Source URLs that explicitly opted into guided Discord onboarding via `require-discord=#true`.
    pub require_discord_urls: Vec<String>,
    /// Optional short plain-text welcome note shown in the bundled setup modal.
    pub welcome: Option<String>,
    pub include_classic_catalog: Option<bool>,
    pub auto_update: Option<bool>,
    pub update_interval_minutes: Option<u32>,
    pub accent: Option<String>,
    pub renderer: Option<Renderer>,
    pub sort: Option<SortBy>,
    pub descending: Option<bool>,
    pub installed_first: Option<bool>,
    pub view_mode: Option<ViewMode>,
}

impl BundledConfig {
    /// Parses and validates a bundled `add-on-me.kdl` document.
    pub fn parse(text: &str) -> Result<Self> {
        let doc: KdlDocument = text
            .parse()
            .map_err(|e: kdl::KdlError| anyhow!("{}", describe_kdl_error(&e)))?;
        let mut cfg = BundledConfig::default();
        for node in doc.nodes() {
            match node.name().value() {
                "source" => {
                    let mut src = parse_source(node)?;
                    src.url = src.url.trim().trim_end_matches('/').to_string();
                    if src.kind != SourceKind::Signed {
                        bail!(
                            "source {:?}: kind=\"classic\" is not allowed in a bundled config",
                            src.name
                        );
                    }
                    let parsed_url = reqwest::Url::parse(&src.url)
                        .with_context(|| format!("source {:?} has an invalid url {:?}", src.name, src.url))?;
                    if parsed_url.scheme() != "https" || parsed_url.host_str().is_none() {
                        bail!(
                            "source {:?}: bundled sources must use an https:// url (got {:?})",
                            src.name,
                            src.url
                        );
                    }
                    if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
                        bail!("source {:?}: bundled source urls may not include credentials", src.name);
                    }
                    if src.key.is_none() {
                        bail!(
                            "source {:?}: bundled sources must include a pinned key=\"ed25519:…\"",
                            src.name
                        );
                    }
                    src.url = parsed_url.as_str().trim_end_matches('/').to_string();
                    if parse_bool_prop(node, "require-discord")?.unwrap_or(false)
                        && !cfg
                            .require_discord_urls
                            .iter()
                            .any(|u| u.eq_ignore_ascii_case(&src.url))
                    {
                        cfg.require_discord_urls.push(src.url.clone());
                    }
                    cfg.sources.push(src);
                }
                "welcome" => {
                    let raw = node
                        .get(0)
                        .and_then(|v| v.as_string())
                        .context("welcome needs a quoted string")?;
                    if raw.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
                        bail!("welcome cannot contain control characters");
                    }
                    let clean: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
                    if clean.is_empty() {
                        bail!("welcome cannot be empty");
                    }
                    if clean.chars().count() > MAX_BUNDLED_WELCOME_CHARS {
                        bail!("welcome is longer than {MAX_BUNDLED_WELCOME_CHARS} characters");
                    }
                    cfg.welcome = Some(clean);
                }
                "include-classic-catalog" => {
                    cfg.include_classic_catalog = Some(parse_bool_arg(node, "include-classic-catalog")?);
                }
                "auto-update" => {
                    if node.get(0).is_some() {
                        cfg.auto_update = Some(parse_bool_arg(node, "auto-update")?);
                    }
                    if let Some(m) = parse_interval_minutes(node)? {
                        cfg.update_interval_minutes = Some(m);
                    }
                }
                "appearance" => {
                    if let Some(c) = parse_accent(node)? {
                        cfg.accent = Some(c);
                    }
                    if let Some(r) = parse_renderer(node)? {
                        cfg.renderer = Some(r);
                    }
                }
                "list" => {
                    if let Some(s) = parse_sort(node)? {
                        cfg.sort = Some(s);
                    }
                    if let Some(d) = parse_order(node)? {
                        cfg.descending = Some(d);
                    }
                    if let Some(v) = parse_bool_prop(node, "installed-first")? {
                        cfg.installed_first = Some(v);
                    }
                    if let Some(vm) = parse_view(node)? {
                        cfg.view_mode = Some(vm);
                    }
                }
                "self-update" => bail!(
                    "self-update is not allowed in a bundled config (bake ADDON_MANAGER_UPDATE_URL/KEY at build time or configure it in Settings)"
                ),
                "trusted-certificate" => bail!("trusted-certificate is not allowed in a bundled config"),
                "development" => bail!("development flags are not allowed in a bundled config"),
                "default-install-dir" | "auto-detect-install-dir" => {
                    bail!("install directory overrides are not allowed in a bundled config")
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    /// Reads `path` without following symlinks (capped at `MAX_BUNDLED_CONFIG_BYTES`).
    pub fn load(path: &Path) -> Result<Option<(Self, String)>> {
        use sha2::{Digest, Sha256};
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        };
        if meta.file_type().is_symlink() {
            bail!(
                "{} is a symbolic link; bundled configs cannot be symlinks",
                path.display()
            );
        }
        if meta.len() > MAX_BUNDLED_CONFIG_BYTES {
            bail!(
                "{} is larger than {} KiB",
                path.display(),
                MAX_BUNDLED_CONFIG_BYTES / 1024
            );
        }
        let bytes = addon_shared::read_bounded_no_symlink(path, MAX_BUNDLED_CONFIG_BYTES, "bundled config")
            .with_context(|| format!("reading {}", path.display()))?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let text = String::from_utf8(bytes).with_context(|| format!("{} is not valid UTF-8", path.display()))?;
        let parsed = Self::parse(&text).with_context(|| format!("reading {}", path.display()))?;
        Ok(Some((parsed, sha256)))
    }

    /// Splits the bundled config's planned changes into `(new_servers, preference_lines)`.
    pub fn planned_changes(&self, settings: &Settings, is_first_run: bool) -> (Vec<(&Source, bool)>, Vec<String>) {
        let mut servers = Vec::new();
        let mut seen_urls = std::collections::HashSet::new();
        for src in &self.sources {
            let norm = src.url.trim().trim_end_matches('/');
            if !seen_urls.insert(norm.to_ascii_lowercase()) {
                continue;
            }
            let already_present = settings
                .sources
                .iter()
                .any(|s| s.url.trim().trim_end_matches('/').eq_ignore_ascii_case(norm));
            let already_seeded = settings.seeded_sources.iter().any(|u| u.eq_ignore_ascii_case(norm));
            if !already_present && !already_seeded {
                let req_discord = self.require_discord_urls.iter().any(|u| u.eq_ignore_ascii_case(norm));
                servers.push((src, req_discord));
            }
        }
        let mut prefs = Vec::new();
        if is_first_run {
            if self.include_classic_catalog == Some(false)
                && settings
                    .sources
                    .iter()
                    .any(|s| s.url.eq_ignore_ascii_case(crate::api::CLASSIC_CATALOG_URL))
            {
                prefs.push("Omit the default ArcheAge Classic catalog on first run".into());
            }
            if let Some(accent) = &self.accent {
                prefs.push(format!("Default accent colour: {accent}"));
            }
            if let Some(renderer) = self.renderer {
                prefs.push(format!("Default renderer: {}", renderer.key()));
            }
            if let Some(on) = self.auto_update {
                let state = if on { "on" } else { "off" };
                prefs.push(format!("Default automatic updates: {state}"));
            }
            if let Some(mins) = self.update_interval_minutes {
                prefs.push(format!("Default update interval: {mins} minutes"));
            }
            if let Some(view) = self.view_mode {
                prefs.push(format!("Default view: {}", view.key()));
            }
            if let Some(sort) = self.sort {
                prefs.push(format!("Default sort: {}", sort.label()));
            }
            if let Some(desc) = self.descending {
                if desc != settings.descending {
                    let order = if desc { "descending" } else { "ascending" };
                    prefs.push(format!("Default sort order: {order}"));
                }
            }
            if let Some(first) = self.installed_first {
                if first != settings.installed_first {
                    let state = if first { "on" } else { "off" };
                    prefs.push(format!("Default installed first: {state}"));
                }
            }
        }
        (servers, prefs)
    }

    pub fn summary_lines(&self, settings: &Settings, is_first_run: bool) -> Vec<String> {
        let (servers, prefs) = self.planned_changes(settings, is_first_run);
        let mut lines = Vec::with_capacity(servers.len() + prefs.len());
        for (src, req_discord) in servers {
            let key = src.key.as_deref().unwrap_or("(no key)");
            let auto = if src.auto_update { ", auto-update on" } else { "" };
            let discord = if req_discord { ", Discord sign-in required" } else { "" };
            lines.push(format!(
                "Add server: {} · {} (pinned key: {}{auto}{discord})",
                src.name, src.url, key
            ));
        }
        lines.extend(prefs);
        lines
    }
}

impl Settings {
    pub fn is_bundled_reviewed(&self, sha256: &str) -> bool {
        self.reviewed_bundled_configs
            .iter()
            .any(|h| h.eq_ignore_ascii_case(sha256))
    }

    pub fn mark_bundled_reviewed(&mut self, sha256: &str) {
        let lower = sha256.trim().to_ascii_lowercase();
        if !lower.is_empty() && !self.is_bundled_reviewed(&lower) {
            self.reviewed_bundled_configs.push(lower);
            self.reviewed_bundled_configs.sort();
        }
    }

    /// Merges an approved `BundledConfig`; UI defaults apply only on first run, new sources seed once.
    pub fn apply_bundled(&mut self, bundled: &BundledConfig, is_first_run: bool) -> bool {
        let before = self.clone();

        if is_first_run {
            if bundled.include_classic_catalog == Some(false) {
                self.sources
                    .retain(|s| !s.url.eq_ignore_ascii_case(crate::api::CLASSIC_CATALOG_URL));
            }
            if let Some(on) = bundled.auto_update {
                self.auto_update = on;
            }
            if let Some(mins) = bundled.update_interval_minutes {
                self.update_interval_minutes = mins;
            }
            if let Some(accent) = &bundled.accent {
                self.accent = accent.clone();
            }
            if let Some(renderer) = bundled.renderer {
                self.renderer = renderer;
            }
            if let Some(sort) = bundled.sort {
                self.sort = sort;
            }
            if let Some(desc) = bundled.descending {
                self.descending = desc;
            }
            if let Some(first) = bundled.installed_first {
                self.installed_first = first;
            }
            if let Some(view) = bundled.view_mode {
                self.view_mode = view;
            }
        }

        // Seed bundled sources once (deduplicated by URL). If a user removes a
        // previously seeded source later, `seeded_sources` prevents re-adding it.
        let mut inserted_new = Vec::new();
        for src in &bundled.sources {
            let norm = src.url.trim().trim_end_matches('/').to_string();
            let already_present = self
                .sources
                .iter()
                .any(|s| s.url.trim().trim_end_matches('/').eq_ignore_ascii_case(&norm));
            let already_seeded = self.seeded_sources.iter().any(|u| u.eq_ignore_ascii_case(&norm));
            if !already_present && !already_seeded {
                inserted_new.push(src.clone());
            }
            if !already_seeded {
                self.seeded_sources.push(norm);
            }
        }
        if !inserted_new.is_empty() {
            if is_first_run && self.selected_source.is_none() {
                self.selected_source = Some(inserted_new[0].url.clone());
            }
            // Keep ArcheAge Classic first; append newly seeded bundled sources after it.
            self.sources.extend(inserted_new);
        }
        self.seeded_sources.sort();
        self.seeded_sources.dedup();

        *self != before
    }
}
