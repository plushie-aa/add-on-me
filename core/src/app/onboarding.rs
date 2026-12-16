//! Bundled configuration consent, guided Discord sign-in onboarding, and autostart prompt flows.

use std::collections::HashSet;

use anyhow::{bail, Context, Result};

use crate::settings::Source;

use super::{
    first_alnum_upper, App, BundledDiscordPrompt, BundledInstallBanner, BundledPrompt, BundledServerEntry, Item, Tone,
};

/// Shortens a long `ed25519:...` public key for compact UI display (e.g. `ed25519:krQan5OU…QwKg=`).
fn shorten_key(key: &str) -> String {
    let trimmed = key.trim();
    if trimmed.len() <= 24 {
        return trimmed.to_string();
    }
    let body = trimmed.strip_prefix("ed25519:").unwrap_or(trimmed);
    if body.len() <= 16 || !body.is_ascii() {
        return trimmed.to_string();
    }
    let prefix = if trimmed.starts_with("ed25519:") {
        "ed25519:"
    } else {
        ""
    };
    format!("{prefix}{}…{}", &body[..8], &body[body.len() - 6..])
}

impl App {
    /// Applies `pending_bundled`, records its SHA-256 so the prompt won't repeat, and queues
    /// any newly applied bundled servers for immediate Discord sign-in detection/onboarding.
    pub fn accept_bundled_config(&mut self) -> Result<String> {
        self.accept_bundled_config_with_autostart(None)
    }

    /// Like [`App::accept_bundled_config`], optionally recording the user's inline start-at-login choice
    /// so `AutostartDialog` does not need to open as a separate modal afterwards.
    pub fn accept_bundled_config_with_autostart(&mut self, autostart: Option<bool>) -> Result<String> {
        let Some(pending) = self.pending_bundled.as_ref() else {
            return Ok(String::new());
        };
        if let Some(msg) = &self.save_blocked {
            bail!("{msg}");
        }
        let added = pending.items.len();
        let pre_existing: HashSet<String> = self
            .settings
            .sources
            .iter()
            .map(|s| s.url.trim().trim_end_matches('/').to_ascii_lowercase())
            .collect();
        let hinted_urls: HashSet<String> = pending
            .config
            .require_discord_urls
            .iter()
            .map(|u| u.trim().trim_end_matches('/').to_ascii_lowercase())
            .collect();
        let mut next_settings = self.settings.clone();
        next_settings.apply_bundled(&pending.config, pending.is_first_run);
        next_settings.mark_bundled_reviewed(&pending.sha256);
        if autostart.is_some() {
            next_settings.autostart_prompted = true;
        }
        let newly_added_urls: Vec<String> = next_settings
            .sources
            .iter()
            .filter(|s| !pre_existing.contains(&s.url.trim().trim_end_matches('/').to_ascii_lowercase()))
            .map(|s| s.url.clone())
            .collect();
        if let Some(enable) = autostart {
            if enable && crate::autostart::is_supported() {
                crate::autostart::set_enabled(true)?;
                self.autostart_enabled_cached = true;
            }
        }
        next_settings
            .save(&self.settings_path)
            .context("could not save the settings")?;
        self.settings = next_settings;
        self.pending_bundled = None;
        self.bundled_auth_check_urls.clear();
        self.bundled_discord_queue.clear();
        self.bundled_discord_hinted.clear();
        self.bundled_discord_total = 0;
        self.bundled_install_banner_url = None;
        let mut primary_bundled: Option<String> = None;
        for live_url in newly_added_urls {
            if primary_bundled.is_none() {
                primary_bundled = Some(live_url.clone());
            }
            if hinted_urls.contains(&live_url.trim().trim_end_matches('/').to_ascii_lowercase()) {
                let already_signed_in = self
                    .source_auth
                    .get(&live_url)
                    .is_some_and(|a| a.user.is_some() && a.status.as_deref() != Some("forbidden"));
                if !already_signed_in {
                    self.bundled_discord_hinted.insert(live_url.clone());
                    if !self.bundled_discord_queue.contains(&live_url) {
                        self.bundled_discord_queue.push(live_url);
                    }
                }
            } else {
                self.queue_discord_onboarding_check(&live_url);
            }
        }
        self.bundled_discord_total = self.bundled_discord_queue.len();
        self.bundled_install_banner_url = primary_bundled;
        Ok(format!(
            "Applied bundled config ({added} change{}).",
            if added == 1 { "" } else { "s" }
        ))
    }

    /// Watches a newly added signed source so the guided Discord sign-in modal opens
    /// immediately if `/api/auth/info` reports required Discord authentication.
    pub(super) fn queue_discord_onboarding_check(&mut self, url: &str) {
        let already_signed_in = self
            .source_auth
            .get(url)
            .is_some_and(|a| a.user.is_some() && a.status.as_deref() != Some("forbidden"));
        if already_signed_in {
            return;
        }
        if let Some(ai) = self.source_auth.get(url) {
            if ai.enabled && ai.required && ai.user.is_none() && !self.bundled_discord_queue.iter().any(|u| u == url) {
                self.bundled_discord_queue.push(url.to_string());
                self.bundled_discord_total = self.bundled_discord_total.max(self.bundled_discord_queue.len());
            }
        } else if !self.bundled_auth_check_urls.iter().any(|u| u == url) {
            self.bundled_auth_check_urls.push(url.to_string());
        }
    }

    /// Dismisses the inline "Install all addons" starter banner for a bundled server.
    pub fn dismiss_bundled_install_banner(&mut self) {
        self.bundled_install_banner_url = None;
    }

    /// Skips the current server in the bundled Discord onboarding modal (advancing to the next, if any).
    pub fn skip_bundled_discord_prompt(&mut self) {
        if !self.bundled_discord_queue.is_empty() {
            let removed = self.bundled_discord_queue.remove(0);
            self.bundled_discord_hinted.remove(&removed);
        }
        if self.bundled_discord_queue.is_empty() {
            self.bundled_discord_total = 0;
        }
    }

    /// True while a source URL is queued in the bundled Discord onboarding modal.
    pub fn is_bundled_discord_onboarding(&self, url: &str) -> bool {
        self.bundled_discord_queue.iter().any(|u| u == url)
    }

    /// Updates bundled Discord onboarding state after `/api/auth/info` is applied for `url`.
    pub(super) fn update_bundled_discord_for(&mut self, url: &str) {
        let was_checking = self.bundled_auth_check_urls.iter().any(|u| u == url);
        if was_checking {
            self.bundled_auth_check_urls.retain(|u| u != url);
            let needs_signin = self
                .source_auth
                .get(url)
                .is_some_and(|ai| ai.enabled && ai.required && ai.user.is_none());
            if needs_signin && !self.bundled_discord_queue.iter().any(|u| u == url) {
                self.bundled_discord_queue.push(url.to_string());
                self.bundled_discord_total = self.bundled_discord_total.max(self.bundled_discord_queue.len());
            }
            return;
        }
        if self.bundled_discord_queue.iter().any(|u| u == url) {
            let hinted = self.bundled_discord_hinted.contains(url);
            let (done, signed_in_ok) = match self.source_auth.get(url) {
                Some(ai) if !ai.enabled => (true, false),
                Some(ai) if !ai.required && !hinted => (true, false),
                Some(ai) if ai.user.is_some() && ai.status.as_deref() != Some("forbidden") => (true, true),
                _ => (false, false),
            };
            if done {
                self.bundled_discord_queue.retain(|u| u != url);
                self.bundled_discord_hinted.remove(url);
                if self.bundled_discord_queue.is_empty() {
                    self.bundled_discord_total = 0;
                    if signed_in_ok && self.bundled_auth_check_urls.is_empty() {
                        self.settings.selected_source = Some(url.to_string());
                        self.expanded_sections.insert(url.to_string());
                        self.bundled_install_banner_url = Some(url.to_string());
                    }
                }
            }
        }
    }

    /// Clears pending initial auth-check holds for `sources` after a refresh finishes (even if offline).
    pub(crate) fn finish_bundled_auth_check_for(&mut self, sources: &[Source]) {
        if self.bundled_auth_check_urls.is_empty() {
            return;
        }
        self.bundled_auth_check_urls
            .retain(|url| !sources.iter().any(|s| s.url == *url));
    }

    pub(in crate::app) fn active_bundled_prompt(&self, autostart_supported: bool) -> Option<BundledPrompt> {
        let p = self.pending_bundled.as_ref()?;
        let (planned_servers, preferences) = p.config.planned_changes(&self.settings, p.is_first_run);
        let servers = planned_servers
            .into_iter()
            .map(|(src, require_discord)| {
                let key = src.key.clone().unwrap_or_default();
                let key_short = shorten_key(&key);
                BundledServerEntry {
                    name: src.name.clone(),
                    url: src.url.clone(),
                    key,
                    key_short,
                    auto_update: src.auto_update,
                    require_discord,
                }
            })
            .collect();
        let filename = p
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| crate::settings::BUNDLED_CONFIG_FILE.into());
        let install_dir_detected = self.settings.default_install_dir.as_deref().is_some_and(|dir| {
            dir.is_dir()
                || (dir.file_name().is_some_and(|f| f.eq_ignore_ascii_case("addon"))
                    && dir.parent().is_some_and(|p| p.is_dir()))
        });
        Some(BundledPrompt {
            path: p.path.display().to_string(),
            filename,
            welcome: p.config.welcome.clone().unwrap_or_default(),
            servers,
            preferences,
            items: p.items.clone(),
            install_dir: self.install_dir_display(),
            install_dir_detected,
            show_autostart_option: autostart_supported && !self.settings.autostart_prompted,
        })
    }

    pub(in crate::app) fn active_bundled_discord_prompt(&self) -> Option<BundledDiscordPrompt> {
        if self.pending_bundled.is_some() {
            return None;
        }
        let live_urls: Vec<&str> = self
            .bundled_discord_queue
            .iter()
            .map(String::as_str)
            .filter(|u| self.source_by_url(u).is_some())
            .collect();
        let url = *live_urls.first()?;
        let source = self.source_by_url(url)?;
        let total = self.bundled_discord_total.max(live_urls.len());
        let step = total.saturating_sub(live_urls.len()) + 1;
        let auth = self.source_auth.get(url);
        let auth_user = auth
            .and_then(|a| a.user.as_ref())
            .map(|u| u.username.clone())
            .unwrap_or_default();
        let auth_status = auth.and_then(|a| a.status.as_deref()).unwrap_or("").to_string();
        let auth_message = auth.and_then(|a| a.message.clone()).unwrap_or_default();
        let allowed_hosts = self.allowed_image_origins();
        let (icon, icon_source) = self.resolve_server_icon(
            &source.url,
            auth.and_then(|a| a.server_icon.as_deref()),
            &allowed_hosts,
            self.allow_http_images(),
        );
        Some(BundledDiscordPrompt {
            source_url: source.url.clone(),
            source_name: source.name.clone(),
            step,
            total,
            auth_user,
            auth_status,
            auth_message,
            initial: first_alnum_upper(&source.name),
            icon,
            icon_source,
        })
    }

    pub(in crate::app) fn active_bundled_install_banner(
        &self,
        effective_selected: &str,
        filtering: bool,
        items: &[Item],
    ) -> Option<BundledInstallBanner> {
        if filtering || self.pending_bundled.is_some() || !self.bundled_discord_queue.is_empty() {
            return None;
        }
        let url = self.bundled_install_banner_url.as_deref()?;
        if effective_selected != url {
            return None;
        }
        let source = self.source_by_url(url)?;
        let mut seen_installable: HashSet<&str> = HashSet::new();
        for item in items {
            if let Item::Addon(r) = item {
                if r.source_url == url {
                    if r.installed {
                        return None;
                    }
                    if r.action == "Install" && r.tone != Tone::Error {
                        seen_installable.insert(r.id.as_str());
                    }
                }
            }
        }
        let installable = seen_installable.len();
        (installable > 0).then(|| BundledInstallBanner {
            source_url: source.url.clone(),
            source_name: source.name.clone(),
            count: installable,
        })
    }

    /// Ignores `pending_bundled` and records its SHA-256 until the file changes.
    pub fn ignore_bundled_config(&mut self) -> Result<String> {
        let Some(pending) = self.pending_bundled.take() else {
            return Ok(String::new());
        };
        self.update_setting(|s| s.mark_bundled_reviewed(&pending.sha256), "Ignored bundled config.")
    }

    pub fn respond_autostart_prompt(&mut self, enable: bool) -> Result<String> {
        if enable {
            crate::autostart::set_enabled(true)?;
            self.autostart_enabled_cached = true;
        }
        self.update_setting(
            |s| s.autostart_prompted = true,
            if enable {
                "add on me will start in the system tray at login."
            } else {
                "Start at login left off (you can turn it on anytime in Settings)."
            },
        )
    }

    pub fn set_autostart(&mut self, enable: bool) -> Result<String> {
        crate::autostart::set_enabled(enable)?;
        self.autostart_enabled_cached = enable;
        self.update_setting(
            |s| s.autostart_prompted = true,
            if enable {
                "add on me will start in the system tray at login."
            } else {
                "Start at login turned off."
            },
        )
    }
}
