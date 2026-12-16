//! Source management, settings mutators, theme helpers, and AAC API specification checks for [`App`].

use std::{path::Path, sync::Arc};

use addon_shared::parse_public_key;
use anyhow::{anyhow, bail, Result};

use crate::{
    api::normalize_url,
    settings::{
        detect_aac_addon_dir, normalize_color, suggested_install_dir, CustomThemeColors, Renderer, SortBy, Source,
        SourceKind, ThemePreset, ViewMode, MAX_INTERVAL_MINUTES, MIN_INTERVAL_MINUTES,
    },
    MutexExt,
};

use super::{cache::CachedCustomApiSpec, local::expand_tilde, App, FilterBy, DASHBOARD_KEY};

impl App {
    /// Adds a source, pinning the publisher key for signed sources (Classic catalogs use HTTPS + SHA-256).
    pub fn add_source_with_kind(
        &mut self,
        name: &str,
        url: &str,
        kind: SourceKind,
        key: Option<String>,
    ) -> Result<String> {
        let url = normalize_url(url)?;
        self.check_url_allowed(&url)?;
        let name = match name.trim() {
            "" => reqwest::Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_else(|| url.clone()),
            n => n.to_string(),
        };
        if let Some(s) = self.settings.sources.iter().find(|s| s.url == url || s.name == name) {
            bail!("there is already a source called {:?} ({})", s.name, s.url);
        }
        if kind == SourceKind::Signed && key.is_none() && !self.settings.allow_unsigned {
            bail!("{url} has no publisher key; addons from it can't be checked");
        }
        let message = match (kind, &key) {
            (SourceKind::Classic, _) => format!("Added {name} (Classic Addon Manager catalog)."),
            (SourceKind::Signed, Some(k)) => {
                format!("Added {name}. Its publisher key is {k} (check it matches what the publisher gave you).")
            }
            (SourceKind::Signed, None) => format!("Added {name} without a publisher key (development only)."),
        };
        let saved_url = url.clone();
        let new_source = Source {
            name,
            url,
            key,
            kind,
            auto_update: false,
        };
        if kind == SourceKind::Classic {
            self.settings.sources.insert(0, new_source);
        } else {
            self.settings.sources.push(new_source);
        }
        let res = self.save_msg(message);
        if res.is_ok() && kind == SourceKind::Signed {
            self.queue_discord_onboarding_check(&saved_url);
        }
        res
    }

    pub fn set_source_auto_update(&mut self, index: usize, enabled: bool) -> Result<String> {
        if index >= self.settings.sources.len() {
            bail!("no source at index {index}");
        }
        let url = self.settings.sources[index].url.clone();
        let name = self.settings.sources[index].name.clone();
        self.settings.sources[index].auto_update = enabled;
        for addon in &mut self.settings.addons {
            if addon.source.url == url {
                addon.source.auto_update = enabled;
            }
        }
        self.save_msg(if enabled {
            format!("Automatic addon updates enabled for {name:?}.")
        } else {
            format!("Automatic addon updates disabled for {name:?} (synced files still update automatically).")
        })
    }

    /// Removes a source without uninstalling its addons.
    pub fn remove_source(&mut self, index: usize) -> Result<String> {
        if let Some(msg) = &self.save_blocked {
            bail!("{msg}");
        }
        if index >= self.settings.sources.len() {
            bail!("no source selected");
        }
        let removed = self.settings.sources.remove(index);
        self.remote.remove(&removed.url);
        self.source_last_fetched.remove(&removed.url);
        self.expanded_sections.remove(&removed.url);
        let expanded_prefix = format!("{}|", removed.url);
        if self
            .expanded_key
            .as_deref()
            .is_some_and(|k| k.starts_with(&expanded_prefix))
        {
            self.expanded_key = None;
        }
        self.trust_cache.lock_or_recover().remove(&removed.url);
        self.source_trust_cache.lock_or_recover().remove(&removed.url);
        self.remote_tag_cache.lock_or_recover().remove(&removed.url);
        self.source_auth.remove(&removed.url);
        self.publish_status.remove(&removed.url);
        self.bundled_auth_check_urls.retain(|u| u != &removed.url);
        self.bundled_discord_queue.retain(|u| u != &removed.url);
        self.bundled_discord_hinted.remove(&removed.url);
        if self.bundled_install_banner_url.as_deref() == Some(removed.url.as_str()) {
            self.bundled_install_banner_url = None;
        }
        if self.bundled_discord_queue.is_empty() {
            self.bundled_discord_total = 0;
        }
        let _ = self.credentials.delete(&removed.url);
        if self.settings.selected_source.as_deref() == Some(removed.url.as_str()) {
            self.settings.selected_source = None;
        }
        self.save_msg(format!("Removed the source {:?}.", removed.name))
    }

    pub fn move_source(&mut self, index: usize, delta: isize) -> Result<String> {
        let len = self.settings.sources.len();
        if index >= len {
            bail!("no source at index {index}");
        }
        let target = index as isize + delta;
        if target < 0 || (target as usize) >= len {
            return Ok(String::new());
        }
        let target = target as usize;
        self.settings.sources.swap(index, target);
        let name = self.settings.sources[target].name.clone();
        self.save_msg(format!("Moved {name} {}.", if delta < 0 { "up" } else { "down" }))
    }

    pub fn rename_source(&mut self, index: usize, new_name: &str) -> Result<String> {
        if index >= self.settings.sources.len() {
            bail!("no source at index {index}");
        }
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            bail!("Source name cannot be empty.");
        }
        if self
            .settings
            .sources
            .iter()
            .enumerate()
            .any(|(i, s)| i != index && s.name.eq_ignore_ascii_case(trimmed))
        {
            bail!("There is already a source called {trimmed:?}.");
        }
        let url = self.settings.sources[index].url.clone();
        let old = std::mem::replace(&mut self.settings.sources[index].name, trimmed.to_string());
        for addon in &mut self.settings.addons {
            if addon.source.url == url {
                addon.source.name = trimmed.to_string();
            }
        }
        self.save_msg(format!("Renamed {old:?} to {trimmed:?}."))
    }

    pub fn set_sidebar_open(&mut self, open: bool) -> Result<()> {
        self.settings.sidebar_open = open;
        self.save()
    }

    /// Defaults the active sidebar view to Dashboard on launch when addons are installed
    /// and no explicit source was previously saved (without overriding pending bundled configs).
    pub fn apply_default_landing_source(&mut self) {
        if self.settings.selected_source.is_none()
            && self.pending_bundled.is_none()
            && (!self.settings.addons.is_empty() || !self.detected.is_empty())
        {
            self.settings.selected_source = Some(DASHBOARD_KEY.to_string());
        }
    }

    pub fn set_selected_source(&mut self, key: &str) -> Result<()> {
        if key == DASHBOARD_KEY && self.filter == FilterBy::Installed {
            self.filter = FilterBy::All;
        }
        let next = Some(key.to_string());
        if self.settings.selected_source == next {
            return Ok(());
        }
        self.settings.selected_source = next;
        self.save()
    }

    pub fn sign_out_source(&mut self, source_url: &str) -> Result<String> {
        self.credentials.delete(source_url)?;
        self.publish_status.remove(source_url);
        if let Some(info) = self.source_auth.get_mut(source_url) {
            info.user = None;
            info.is_reviewer = false;
            info.pending_reviews = 0;
            info.status = None;
            info.message = None;
        }
        let label = self
            .source_by_url(source_url)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| source_url.to_string());
        Ok(format!("Signed out of Discord for {label}."))
    }

    pub fn set_install_dir(&mut self, text: &str) -> Result<String> {
        let text = text.trim();
        let (dir, auto_detect) = if text.is_empty() {
            // An empty box re-enables auto-detection and puts back the suggested folder.
            (suggested_install_dir(), true)
        } else {
            let expanded = expand_tilde(text)?;
            if !expanded.is_absolute() {
                bail!("the addon folder must be a full path, like /home/you/Games/AddOns");
            }
            (Some(expanded), false)
        };
        self.settings.default_install_dir = dir;
        self.settings.auto_detect_install_dir = auto_detect;
        self.save()?;
        self.rescan_detected();
        Ok(match &self.settings.default_install_dir {
            Some(d) => format!("New addons will be installed into {}.", d.display()),
            None => "Addon folder cleared.".into(),
        })
    }

    pub fn set_auto_detect_install_dir(&mut self, on: bool) -> Result<String> {
        self.settings.auto_detect_install_dir = on;
        let detected = if on { detect_aac_addon_dir() } else { None };
        if let Some(dir) = &detected {
            self.settings.default_install_dir = Some(dir.clone());
        } else if on && self.settings.default_install_dir.is_none() {
            self.settings.default_install_dir = suggested_install_dir();
        }
        self.save()?;
        self.rescan_detected();
        Ok(match (on, detected, &self.settings.default_install_dir) {
            (false, _, _) => "Automatic addon folder detection is off.".into(),
            (true, Some(dir), _) => format!("Detected ArcheAge Classic addon folder: {}.", dir.display()),
            (true, None, Some(dir)) => format!(
                "Auto-detection is on, but no ArcheAge Classic installation was found; using {}.",
                dir.display()
            ),
            (true, None, None) => "Auto-detection is on, but no ArcheAge Classic installation was found.".into(),
        })
    }

    pub fn set_auto_update(&mut self, on: bool, minutes: u32) -> Result<String> {
        let minutes = minutes.clamp(MIN_INTERVAL_MINUTES, MAX_INTERVAL_MINUTES);
        self.update_setting(
            |s| {
                s.auto_update = on;
                s.update_interval_minutes = minutes;
            },
            if on {
                format!("Background update checks and file syncing will run every {minutes} minutes.")
            } else {
                "Scheduled background checks are off.".into()
            },
        )
    }

    pub fn set_tray_notifications(&mut self, on: bool) -> Result<String> {
        self.update_setting(
            |s| s.tray_notifications = on,
            if on {
                "Desktop update notifications are on."
            } else {
                "Desktop update notifications are off."
            },
        )
    }

    pub fn saved_window_size(&self) -> (u32, u32) {
        use crate::settings::{
            DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, MAX_WINDOW_HEIGHT, MAX_WINDOW_WIDTH, MIN_WINDOW_HEIGHT,
            MIN_WINDOW_WIDTH,
        };
        let w = self
            .settings
            .window_width
            .unwrap_or(DEFAULT_WINDOW_WIDTH)
            .clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
        let h = self
            .settings
            .window_height
            .unwrap_or(DEFAULT_WINDOW_HEIGHT)
            .clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
        (w, h)
    }

    pub fn set_window_size(&mut self, width: u32, height: u32) -> Result<()> {
        use crate::settings::{MAX_WINDOW_HEIGHT, MAX_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH};
        let w = width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
        let h = height.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
        if self.settings.window_width == Some(w) && self.settings.window_height == Some(h) {
            return Ok(());
        }
        self.settings.window_width = Some(w);
        self.settings.window_height = Some(h);
        self.save()
    }

    pub fn set_accent(&mut self, text: &str) -> Result<String> {
        let color =
            normalize_color(text).ok_or_else(|| anyhow!("{:?} is not a colour; use the form #ff7eb6", text.trim()))?;
        self.update_setting(|s| s.accent = color.clone(), format!("Accent colour set to {color}."))
    }

    pub fn set_theme(&mut self, key: &str) -> Result<String> {
        let preset = ThemePreset::from_key(key).ok_or_else(|| {
            anyhow!("unknown theme {key:?}; use dark, midnight, light, high-contrast, nord, catppuccin, rose or custom")
        })?;
        self.update_setting(
            |s| {
                s.theme = preset;
                if preset != ThemePreset::Custom {
                    s.custom_theme = CustomThemeColors::default();
                }
            },
            format!("Theme set to {}.", preset.label()),
        )
    }

    /// Exports the currently active palette and accent colour as a compact shareable code.
    pub fn export_theme_code(&self) -> String {
        let (bw, bb, bc, bt) = self.settings.theme.base_hexes();
        let ct = &self.settings.custom_theme;
        fn slot<'a>(is_custom: bool, custom: &'a Option<String>, base: &'static str) -> &'a str {
            if is_custom {
                custom.as_deref().unwrap_or(base)
            } else {
                base
            }
        }
        let is_custom = self.settings.theme == ThemePreset::Custom;
        format!(
            "add-on-me-theme:{},{},{},{},{}",
            slot(is_custom, &ct.window, bw),
            slot(is_custom, &ct.bar, bb),
            slot(is_custom, &ct.card, bc),
            slot(is_custom, &ct.text, bt),
            self.settings.accent
        )
    }

    /// Parses and applies a shareable theme code (`add-on-me-theme:#window,#bar,#card,#text[,#accent]`).
    pub fn import_theme_code(&mut self, raw: &str) -> Result<String> {
        let trimmed = raw.trim();
        let body = if trimmed
            .get(..16)
            .is_some_and(|p| p.eq_ignore_ascii_case("add-on-me-theme:"))
        {
            &trimmed[16..]
        } else {
            trimmed
        }
        .trim();
        let parts: Vec<&str> = if body.contains(',') {
            body.split(',').map(str::trim).filter(|s| !s.is_empty()).collect()
        } else {
            body.split_whitespace().collect()
        };
        if parts.len() != 4 && parts.len() != 5 {
            bail!("Theme code must contain 4 or 5 hex colours (add-on-me-theme:#window,#bar,#card,#text,#accent).");
        }
        let mut parsed = Vec::with_capacity(parts.len());
        for part in &parts {
            let color = normalize_color(part)
                .ok_or_else(|| anyhow!("{part:?} is not a valid #rrggbb colour in the theme code"))?;
            parsed.push(color);
        }
        self.settings.theme = ThemePreset::Custom;
        self.settings.custom_theme = CustomThemeColors {
            window: Some(parsed[0].clone()),
            bar: Some(parsed[1].clone()),
            card: Some(parsed[2].clone()),
            text: Some(parsed[3].clone()),
        };
        if let Some(accent) = parsed.get(4) {
            self.settings.accent = accent.clone();
        }
        self.save_msg("Applied shared theme.")
    }

    pub fn set_custom_theme_color(&mut self, slot: &str, text: &str) -> Result<String> {
        let trimmed = text.trim();
        let value = if trimmed.is_empty() {
            None
        } else {
            Some(normalize_color(trimmed).ok_or_else(|| anyhow!("{trimmed:?} is not a colour; use the form #17171a"))?)
        };
        if !matches!(slot, "window" | "bar" | "card" | "text") {
            bail!("unknown theme color slot {slot:?}");
        }
        // Preserve the currently active preset's other colours when customizing from a built-in palette.
        if value.is_some() && self.settings.theme != ThemePreset::Custom {
            let (bw, bb, bc, bt) = self.settings.theme.base_hexes();
            self.settings.custom_theme = CustomThemeColors {
                window: Some(bw.into()),
                bar: Some(bb.into()),
                card: Some(bc.into()),
                text: Some(bt.into()),
            };
        }
        match slot {
            "window" => self.settings.custom_theme.window = value.clone(),
            "bar" => self.settings.custom_theme.bar = value.clone(),
            "card" => self.settings.custom_theme.card = value.clone(),
            "text" => self.settings.custom_theme.text = value.clone(),
            _ => unreachable!(),
        }
        if !self.settings.custom_theme.is_empty() {
            self.settings.theme = ThemePreset::Custom;
        } else if self.settings.theme == ThemePreset::Custom {
            self.settings.theme = ThemePreset::Dark;
        }
        self.save_msg(match value {
            Some(c) => format!("Updated custom {slot} colour to {c}."),
            None => format!("Reset custom {slot} colour."),
        })
    }

    pub fn update_source_key(&mut self, url: &str, new_key: &str) -> Result<String> {
        let trimmed = new_key.trim();
        if parse_public_key(trimmed).is_none() {
            bail!("{trimmed:?} is not a valid publisher key; it should look like ed25519:…");
        }
        let Some(src) = self.settings.sources.iter_mut().find(|s| s.url == url) else {
            bail!("Source {url:?} not found.");
        };
        if src.kind != SourceKind::Signed {
            bail!("{} is not a signed addon server.", src.name);
        }
        let name = src.name.clone();
        src.key = Some(trimmed.to_string());
        for addon in &mut self.settings.addons {
            if addon.source.url == url {
                addon.source.key = Some(trimmed.to_string());
            }
        }
        self.trust_cache.lock_or_recover().remove(url);
        self.source_trust_cache.lock_or_recover().remove(url);
        self.save_msg(format!("Updated pinned publisher key for {name}."))
    }

    /// Chooses how the window is drawn. The choice is read at start-up.
    pub fn set_renderer(&mut self, renderer: Renderer) -> Result<String> {
        self.update_setting(
            |s| s.renderer = renderer,
            match renderer {
                Renderer::Software => "The window will be drawn by the CPU the next time the app starts.",
                Renderer::OpenGl => "The window will be drawn with the graphics card the next time the app starts.",
            },
        )
    }

    pub fn set_development(&mut self, allow_http: bool, allow_unsigned: bool) -> Result<String> {
        self.source_trust_cache.lock_or_recover().clear();
        self.update_setting(
            |s| {
                s.allow_http = allow_http;
                s.allow_unsigned = allow_unsigned;
            },
            match (allow_http, allow_unsigned) {
                (false, false) => "Development mode is off: https and signed addons are required.",
                (true, false) => "Plain http is allowed (development only).",
                (false, true) => "Unsigned addons are allowed (development only).",
                (true, true) => "Plain http and unsigned addons are allowed (development only).",
            },
        )
    }

    pub fn set_check_aac_api(&mut self, enabled: bool) -> Result<String> {
        self.aac_api_cache.lock_or_recover().dir_results.clear();
        self.update_setting(
            |s| s.check_aac_api = enabled,
            if enabled {
                "AAC api.lua check enabled (advisory notes only)."
            } else {
                "AAC api.lua check disabled."
            },
        )
    }

    pub fn set_aac_api_spec_path(&mut self, raw: &str) -> Result<String> {
        let trimmed = raw.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            self.settings.aac_api_spec_path = None;
            let mut cache = self.aac_api_cache.lock_or_recover();
            cache.custom_spec = None;
            cache.dir_results.clear();
            return self.save_msg("Using the bundled AAC api.lua specification.");
        }
        let path = expand_tilde(trimmed)?;
        let spec = addon_shared::api_check::ApiSpec::load_file(&path)
            .map_err(|e| anyhow!("could not load {}: {e}", path.display()))?;
        let summary = spec.summary();
        let meta = std::fs::symlink_metadata(&path).ok();
        let mtime = meta.as_ref().and_then(|m| m.modified().ok());
        let len = meta.as_ref().map_or(0, |m| m.len());
        self.settings.aac_api_spec_path = Some(path.clone());
        {
            let mut cache = self.aac_api_cache.lock_or_recover();
            cache.custom_spec = Some(CachedCustomApiSpec {
                path: path.clone(),
                modified: mtime,
                len,
                result: Ok(Arc::new(spec)),
            });
            cache.dir_results.clear();
        }
        self.save_msg(format!("Loaded custom api.lua ({summary})."))
    }

    /// Resolves the active `ApiSpec` (custom path if configured, otherwise bundled default).
    pub fn resolve_aac_api_spec(&self) -> std::result::Result<Arc<addon_shared::api_check::ApiSpec>, String> {
        let Some(ref path) = self.settings.aac_api_spec_path else {
            static BUNDLED_ARC: std::sync::OnceLock<Arc<addon_shared::api_check::ApiSpec>> = std::sync::OnceLock::new();
            return Ok(Arc::clone(BUNDLED_ARC.get_or_init(|| {
                Arc::new(addon_shared::api_check::ApiSpec::default_bundled().clone())
            })));
        };
        let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mtime = meta.modified().ok();
        let len = meta.len();
        {
            let cache = self.aac_api_cache.lock_or_recover();
            if let Some(ref cached) = cache.custom_spec {
                if cached.path == *path && cached.modified == mtime && cached.len == len {
                    return cached.result.clone();
                }
            }
        }
        let loaded = addon_shared::api_check::ApiSpec::load_file(path).map(Arc::new);
        {
            let mut cache = self.aac_api_cache.lock_or_recover();
            cache.custom_spec = Some(CachedCustomApiSpec {
                path: path.clone(),
                modified: mtime,
                len,
                result: loaded.clone(),
            });
            cache.dir_results.clear();
        }
        loaded
    }

    /// Short human-readable status of the active `api.lua` specification for Settings / Publish Studio.
    pub fn aac_api_spec_status(&self) -> String {
        match &self.settings.aac_api_spec_path {
            None => {
                if self.settings.check_aac_api {
                    let s = addon_shared::api_check::ApiSpec::default_bundled();
                    format!("Bundled api.lua ({})", s.summary())
                } else {
                    "Bundled api.lua (ArcheAge Classic)".into()
                }
            }
            Some(path) => {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("api.lua");
                match self.resolve_aac_api_spec() {
                    Ok(spec) => format!("Custom {name} ({})", spec.summary()),
                    Err(e) => format!("Custom {name} error: {e}"),
                }
            }
        }
    }

    /// Runs the optional advisory `api.lua` check on `dir` (cached until rescan or spec change).
    pub(crate) fn check_dir_against_aac_api(&self, dir: &Path) -> Option<String> {
        if !self.settings.check_aac_api || !dir.is_dir() {
            return None;
        }
        let spec = match self.resolve_aac_api_spec() {
            Ok(s) => s,
            Err(e) => return Some(format!("Could not load custom api.lua: {e}")),
        };
        {
            let cache = self.aac_api_cache.lock_or_recover();
            if let Some(hit) = cache.dir_results.get(dir) {
                return Some(hit.clone());
            }
        }
        let findings = addon_shared::api_check::check_addon_dir(dir, &spec);
        let text = if findings.is_empty() {
            "No advisory notes (api.lua)".to_string()
        } else {
            findings.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n")
        };
        {
            let mut cache = self.aac_api_cache.lock_or_recover();
            if cache.dir_results.len() >= 128 {
                cache.dir_results.clear();
            }
            cache.dir_results.insert(dir.to_path_buf(), text.clone());
        }
        Some(text)
    }

    pub fn set_self_update_enabled(&mut self, enabled: bool) -> Result<String> {
        self.update_setting(
            |s| s.self_update.enabled = enabled,
            if enabled {
                "Automatic app update checks are on."
            } else {
                "Automatic app update checks are off."
            },
        )
    }

    pub fn dismiss_app_update(&mut self) {
        self.app_update_dismissed = true;
    }

    pub fn set_list_order(&mut self, sort: SortBy, descending: bool, installed_first: bool) -> Result<()> {
        self.settings.sort = sort;
        self.settings.descending = descending;
        self.settings.installed_first = installed_first;
        self.save()
    }

    pub fn set_view_mode(&mut self, view_mode: ViewMode) -> Result<()> {
        self.settings.view_mode = view_mode;
        self.save()
    }

    pub fn toggle_section(&mut self, key: &str) {
        if !self.expanded_sections.remove(key) {
            self.expanded_sections.insert(key.to_string());
        }
    }

    pub fn set_expanded_key(&mut self, key: String) {
        self.expanded_key = Some(key);
    }
}
