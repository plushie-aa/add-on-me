//! The manager's state and operations, independent of the window.

mod cache;
mod deps;
mod local;
mod onboarding;
mod ops;
mod profile;
pub mod publish;
mod rows;
mod self_update_ops;
mod settings_ops;
mod trust;
mod types;

#[cfg(test)]
mod tests;

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use addon_shared::{is_loopback_host, parse_public_key, AddonInfo};
use anyhow::{bail, Context, Result};

use cache::{random_poll_jitter, AacApiCache};
pub use cache::{ImageState, MediaCache, ReadmeBlock, ReadmeState};
pub use local::{install_github, install_local};
#[cfg(test)]
pub use ops::icon_targets;
#[cfg(test)]
pub use ops::update_all;
pub use ops::{
    add_classic_source, add_source, background_update_check, begin_discord_login, begin_image_fetches,
    begin_readme_fetch, cancel_image_fetches, cancel_readme_fetch, commit_discord_login, finish_icon_fetch,
    finish_image_fetch, finish_readme_fetch, install, install_all_from_source, poll_discord_login_once,
    poll_discord_login_raw, preview_updates, probe_source, readme_targets_for, refresh, refresh_source, remove,
    rescan_detected_async, set_all_enabled, set_enabled, set_file_sync, sync_all_changed_files, update_selected,
    SourceProbeResult,
};
#[cfg(test)]
pub use profile::import_profile;
pub use profile::{import_reviewed_profile, preview_import_profile, ProfileImportPreview};
pub use rows::{first_alnum_upper, format_compact_metrics, human_size};
pub use self_update_ops::{apply_app_update, check_app_update, configure_self_update};
use trust::{CachedRemoteTags, CachedSourceTrusts, CachedTrust};
pub use types::*;

use crate::{
    api::{Api, RemoteAddon, GITHUB_RAW_URL, GITHUB_WEB_URL},
    detected::{self, DetectedAddon, DetectedOrigin},
    markdown::{self, DecodedImage, ImageSource},
    self_update::{self, AvailableUpdate},
    settings::{detect_aac_addon_dir, suggested_install_dir, ManagedAddon, Settings, Source, SourceKind},
    MutexExt, RwLockExt,
};

#[cfg(test)]
use crate::settings::{SortBy, ThemePreset};
#[cfg(test)]
use cache::{MAX_CACHED_IMAGES, MAX_CACHED_IMAGE_BYTES, MAX_CACHED_READMES, MAX_CACHED_README_BYTES};
#[cfg(test)]
use local::{expand_tilde, read_local_zip};
#[cfg(test)]
use ops::Outcome;
#[cfg(test)]
use rows::safe_kofi_url;

const MAX_PARSED_READMES: usize = 32;

pub type Shared = Arc<RwLock<App>>;

/// Min background poll interval for Classic catalogs (startup/manual refreshes bypass).
pub const CLASSIC_BACKGROUND_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
/// Min background interval for GitHub Releases self-update checks.
pub const GITHUB_APP_UPDATE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
/// Min background interval for self-hosted `addon-server` self-update checks.
pub const SERVER_APP_UPDATE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);

pub struct App {
    pub settings: Settings,
    pub settings_path: PathBuf,
    /// Per-source bearer tokens stored outside `settings.kdl`.
    pub credentials: crate::credentials::CredentialStore,
    pub source_auth: HashMap<String, addon_shared::AuthInfo>,
    pub publish_status: HashMap<String, addon_shared::publish::PublishStatus>,
    pub remote: HashMap<String, Result<Vec<RemoteAddon>, String>>,
    /// Expanded section keys in the unified "All sources" view (all sections start collapsed by default).
    pub expanded_sections: HashSet<String>,
    pub busy: bool,
    /// Non-empty when settings failed to load/back up; refuses saves to prevent data loss.
    pub save_blocked: Option<String>,
    pub last_check: Option<std::time::Instant>,
    pub(crate) source_last_fetched: HashMap<String, std::time::Instant>,
    poll_jitter: std::time::Duration,
    pub query: String,
    pub filter: FilterBy,
    pub local: HashMap<String, Result<AddonInfo, String>>,
    pub detected: Vec<DetectedAddon>,
    /// Read-only path to official Classic Addon Manager's `managed_addons.json` (overridable in tests).
    pub cam_managed_path: Option<PathBuf>,
    pub available_app_update: Option<AvailableUpdate>,
    pub app_update_dismissed: bool,
    pub app_update_status: String,
    pub last_app_update_check: Option<std::time::Instant>,
    pub media: Arc<RwLock<MediaCache>>,
    pub github_raw_url: String,
    pub github_web_url: String,
    /// Pre-install per-file sync opt-outs, keyed by addon id.
    pub pre_sync_disabled: HashMap<String, Vec<String>>,
    /// Unreviewed bundled `add-on-me.kdl` awaiting user consent.
    pub pending_bundled: Option<PendingBundledConfig>,
    /// Newly applied bundled source URLs waiting on their first `/api/auth/info` check.
    bundled_auth_check_urls: Vec<String>,
    /// Bundled source URLs queued for the guided Discord sign-in onboarding modal.
    bundled_discord_queue: Vec<String>,
    /// Subset of bundled URLs that explicitly set `require-discord=#true` in `add-on-me.kdl`.
    bundled_discord_hinted: HashSet<String>,
    /// Initial batch size for the active Discord onboarding flow (`Step X of Y`).
    bundled_discord_total: usize,
    /// Optional bundled server URL eligible for the inline "Install all guild addons" starter banner.
    bundled_install_banner_url: Option<String>,
    /// Compile-time baked self-update keys; when non-empty, locks out settings overrides.
    pub baked_update_keys: Vec<String>,
    pub last_refreshed: Option<std::time::Instant>,
    pub(crate) autostart_enabled_cached: bool,
    /// When `Some("{source_url}|{id}")`, only parse Markdown for that card (`None` parses all).
    pub expanded_key: Option<String>,
    parsed_readmes: Mutex<HashMap<u64, Arc<Vec<markdown::Block>>>>,
    canonical_dirs: Mutex<HashMap<PathBuf, PathBuf>>,
    /// Exact-match Ed25519 cache (`source_url -> addon_id -> CachedTrust`) for UI snapshots.
    trust_cache: Mutex<HashMap<String, HashMap<String, CachedTrust>>>,
    /// Whole-source `Arc<[Trust]>` cache so warm snapshots skip per-addon SipHash checks.
    source_trust_cache: Mutex<HashMap<String, CachedSourceTrusts>>,
    /// Per-source sorted `(tag, count)` cache so warm snapshots skip re-tallying remote tags.
    remote_tag_cache: Mutex<HashMap<String, CachedRemoteTags>>,
    aac_api_cache: Mutex<AacApiCache>,
    pub(crate) detected_cache: Arc<Mutex<detected::ScanCache>>,
    pub(crate) local_zip_cache: Mutex<HashMap<PathBuf, (local::LocalZipStamp, AddonInfo)>>,
}

/// Compares a signed release against the installed copy (`data_release` tracks `live=#true` files independently).
pub fn compare(m: &ManagedAddon, info: &AddonInfo) -> Change {
    let zip_differs = !m.sha256.eq_ignore_ascii_case(&info.sha256);
    let static_diff = ops::static_sync_diff(m, info);
    let live_diff = ops::live_sync_diff(m, info);
    let static_tampered = zip_differs || static_diff == ops::SyncDiffState::HashMismatch;
    let static_missing = static_diff == ops::SyncDiffState::Missing;
    let live_tampered = live_diff == ops::SyncDiffState::HashMismatch;
    let live_missing = live_diff == ops::SyncDiffState::Missing;
    let live_differs = live_tampered || live_missing;
    match (m.release, info.release) {
        (Some(have), Some(offered)) if offered > have => {
            if let (Some(hd), Some(od)) = (m.data_release, info.data_release) {
                if od < hd {
                    return Change::Older;
                }
            }
            Change::Newer
        }
        (Some(have), Some(offered)) if offered < have => Change::Older,
        (Some(_), Some(_)) if static_tampered => Change::ChangedWithoutNewRelease,
        (Some(_), Some(_)) if static_missing => Change::Newer,
        (Some(_), Some(_)) => match (m.data_release, info.data_release) {
            (Some(hd), Some(od)) if od > hd => {
                if live_differs {
                    Change::Newer
                } else {
                    Change::Same
                }
            }
            (Some(hd), Some(od)) if od < hd => Change::Older,
            (Some(_), Some(_)) if live_tampered => Change::ChangedWithoutNewRelease,
            (Some(_), Some(_)) if live_missing => Change::Newer,
            (None, Some(_)) if live_differs => Change::Newer,
            _ if live_tampered && !addon_shared::has_live_sync(info) => Change::ChangedWithoutNewRelease,
            _ if live_differs => Change::Newer,
            _ => Change::Same,
        },
        _ if static_tampered || static_missing || live_differs => Change::Newer,
        _ => Change::Same,
    }
}

/// Compares a listed release from `source` with the installed copy.
pub fn compare_remote(source: &Source, m: &ManagedAddon, remote: &RemoteAddon) -> Change {
    if source.kind == SourceKind::Classic {
        if !remote.has_release {
            return Change::Same;
        }
        if m.version != remote.info.version {
            return Change::Newer;
        }
        if !remote.info.sha256.is_empty() && !m.sha256.eq_ignore_ascii_case(&remote.info.sha256) {
            return Change::Newer;
        }
        if let (Some(installed_at), Some(offered_at)) = (&m.published_at, &remote.info.published_at) {
            if offered_at > installed_at {
                return Change::Newer;
            }
        }
        return Change::Same;
    }
    compare(m, &remote.info)
}

/// Returns why a local-zip addon differs from its installed copy, or `None` if unchanged.
pub fn local_change(m: &ManagedAddon, info: &AddonInfo) -> Option<&'static str> {
    if !m.sha256.eq_ignore_ascii_case(&info.sha256) {
        Some("the zip file has changed")
    } else if !m.metadata_matches(info) {
        Some("its config file has changed")
    } else {
        None
    }
}

impl App {
    /// Loads settings (backing up unreadable files) and returns any startup warning.
    pub fn open(settings_path: PathBuf) -> (App, Option<String>) {
        Self::open_with_bundled(settings_path, None)
    }

    /// Loads settings, queues any unreviewed bundled config in `pending_bundled` for consent, and scans disk.
    pub fn open_with_bundled(settings_path: PathBuf, bundled_path: Option<&Path>) -> (App, Option<String>) {
        Self::open_with_bundled_inner(settings_path, bundled_path, true)
    }

    /// Like [`App::open_with_bundled`], deferring the disk/Lua scan so the GUI opens immediately.
    pub fn open_with_bundled_deferred(settings_path: PathBuf, bundled_path: Option<&Path>) -> (App, Option<String>) {
        Self::open_with_bundled_inner(settings_path, bundled_path, false)
    }

    fn base(settings: Settings, settings_path: PathBuf) -> App {
        let credentials = crate::credentials::CredentialStore::for_settings(&settings_path);
        App {
            settings,
            settings_path,
            credentials,
            source_auth: HashMap::new(),
            publish_status: HashMap::new(),
            remote: HashMap::new(),
            expanded_sections: HashSet::new(),
            busy: false,
            save_blocked: None,
            last_check: None,
            source_last_fetched: HashMap::new(),
            poll_jitter: random_poll_jitter(),
            query: String::new(),
            filter: FilterBy::All,
            local: HashMap::new(),
            detected: Vec::new(),
            cam_managed_path: None,
            available_app_update: None,
            app_update_dismissed: false,
            app_update_status: String::new(),
            last_app_update_check: None,
            media: Arc::default(),
            github_raw_url: GITHUB_RAW_URL.into(),
            github_web_url: GITHUB_WEB_URL.into(),
            pre_sync_disabled: HashMap::new(),
            pending_bundled: None,
            bundled_auth_check_urls: Vec::new(),
            bundled_discord_queue: Vec::new(),
            bundled_discord_hinted: HashSet::new(),
            bundled_discord_total: 0,
            bundled_install_banner_url: None,
            baked_update_keys: self_update::baked_update_keys(),
            last_refreshed: None,
            autostart_enabled_cached: false,
            expanded_key: None,
            parsed_readmes: Mutex::default(),
            canonical_dirs: Mutex::default(),
            trust_cache: Mutex::default(),
            source_trust_cache: Mutex::default(),
            remote_tag_cache: Mutex::default(),
            aac_api_cache: Mutex::default(),
            detected_cache: Arc::default(),
            local_zip_cache: Mutex::default(),
        }
    }

    /// Creates a clean, isolated preview [`App`] inside `preview_dir` with no saved config,
    /// no bundled config, no sources, no addons, and no real-disk detection.
    pub fn open_preview(preview_dir: &Path) -> App {
        let addons_dir = preview_dir.join("AddOns");
        let _ = std::fs::create_dir_all(&addons_dir);
        let settings = Settings {
            default_install_dir: Some(addons_dir),
            auto_detect_install_dir: false,
            autostart_prompted: true,
            auto_update: false,
            tray_notifications: false,
            self_update: crate::settings::SelfUpdateSettings {
                enabled: false,
                ..crate::settings::SelfUpdateSettings::default()
            },
            ..Settings::default()
        };
        App::base(settings, preview_dir.join("settings.kdl"))
    }

    fn open_with_bundled_inner(
        settings_path: PathBuf,
        bundled_path: Option<&Path>,
        scan_now: bool,
    ) -> (App, Option<String>) {
        let existed = settings_path.exists();
        let mut save_blocked = None;
        let (mut settings, mut message, is_first_run) = match Settings::load(&settings_path) {
            Ok(s) => (s, None, !existed),
            Err(e) => {
                let backup = settings_path.with_extension("kdl.broken");
                let backup_result = (|| -> std::io::Result<u64> {
                    if let Ok(m) = std::fs::symlink_metadata(&settings_path) {
                        if m.file_type().is_symlink() {
                            return Err(std::io::Error::other("refusing to copy symlinked settings file"));
                        }
                    }
                    if let Ok(m) = std::fs::symlink_metadata(&backup) {
                        if m.file_type().is_symlink() {
                            return Err(std::io::Error::other("refusing to overwrite symlinked backup file"));
                        }
                    }
                    std::fs::copy(&settings_path, &backup)
                })();
                let msg = match backup_result {
                    Ok(_) => format!(
                        "Could not read the settings ({e:#}). Started fresh; the old file was copied to {}.",
                        backup.display()
                    ),
                    Err(copy_err) => {
                        let msg = format!(
                            "Could not read the settings ({e:#}) or copy them aside ({copy_err}). \
                             Nothing will be saved until {} is fixed.",
                            settings_path.display()
                        );
                        save_blocked = Some(msg.clone());
                        msg
                    }
                };
                (Settings::first_run(), Some(msg), true)
            }
        };
        let mut changed = false;
        let baked_update_keys = self_update::baked_update_keys();
        // Inherit compile-time baked self-update defaults when not yet configured,
        // and lock the update signing key when compiled into the binary.
        if settings.self_update.url.is_none() {
            if let Some(url) = self_update::baked_update_url() {
                settings.self_update.url = Some(url);
                settings.self_update.min_release = settings.self_update.min_release.max(self_update::baked_release());
                changed = true;
            }
        }
        let mut key_tamper_warning: Option<String> = None;
        if let Some(primary_baked) = baked_update_keys.first() {
            if let Some(saved_key) = settings.self_update.key.as_deref() {
                if !baked_update_keys.iter().any(|k| k == saved_key) {
                    key_tamper_warning = Some(
                        "Ignored a different self-update key in settings.kdl; using the key compiled into this binary."
                            .into(),
                    );
                }
            }
            if settings.self_update.key.as_deref() != Some(primary_baked.as_str()) {
                settings.self_update.key = Some(primary_baked.clone());
                changed = true;
            }
        }
        let mut pending_bundled = None;
        let mut bundled_warning: Option<String> = None;
        if let Some(path) = bundled_path {
            match crate::settings::BundledConfig::load(path) {
                Ok(Some((bundled, sha256))) => {
                    if !settings.is_bundled_reviewed(&sha256) {
                        let items = bundled.summary_lines(&settings, is_first_run);
                        if !items.is_empty() {
                            pending_bundled = Some(PendingBundledConfig {
                                path: path.to_path_buf(),
                                sha256,
                                config: bundled,
                                is_first_run,
                                items,
                            });
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    bundled_warning = Some(format!("Ignored bundled config {}: {e:#}.", path.display()));
                }
            }
        }
        let mut app = App::base(settings, settings_path);
        app.save_blocked = save_blocked;
        app.cam_managed_path = detected::cam_managed_addons_path();
        app.pending_bundled = pending_bundled;
        app.baked_update_keys = baked_update_keys;
        app.autostart_enabled_cached = crate::autostart::is_supported() && crate::autostart::is_enabled();
        // Auto-detect ArcheAge Classic's addon folder when enabled, or preselect a default.
        if app.settings.auto_detect_install_dir {
            if let Some(detected) = detect_aac_addon_dir() {
                if app.settings.default_install_dir.as_deref() != Some(detected.as_path()) {
                    app.settings.default_install_dir = Some(detected);
                    changed = true;
                }
            }
        }
        if app.settings.default_install_dir.is_none() {
            app.settings.default_install_dir = suggested_install_dir();
            changed = true;
        }
        if (!existed || changed || message.is_some()) && app.save_blocked.is_none() {
            if let Err(e) = app.save() {
                message = Some(format!("{e:#}"));
            }
        }
        for warn in [bundled_warning, key_tamper_warning].into_iter().flatten() {
            message = Some(match message {
                Some(prev) => format!("{prev} {warn}"),
                None => warn,
            });
        }
        if scan_now {
            app.rescan_detected();
        }
        (app, message)
    }

    pub fn export_profile(&self, path: &Path) -> Result<String> {
        let profile = crate::settings::AddonProfile::from_settings(&self.settings);
        profile.save(path)?;
        Ok(format!(
            "Exported profile ({} source{}, {} addon{}) to {}.",
            profile.sources.len(),
            if profile.sources.len() == 1 { "" } else { "s" },
            profile.addons.len(),
            if profile.addons.len() == 1 { "" } else { "s" },
            path.display()
        ))
    }

    /// Extra remote `(scheme, host, port)` origins allowed for icon and README image fetches.
    pub fn allowed_image_origins(&self) -> Vec<markdown::AllowedOrigin> {
        let mut origins = Vec::new();
        let mut push = |raw: &str| {
            if let Some(origin) = markdown::AllowedOrigin::from_url(raw) {
                if !origins.contains(&origin) {
                    origins.push(origin);
                }
            }
        };
        push(&self.github_raw_url);
        for src in &self.settings.sources {
            push(&src.url);
            if markdown::host_from_url(&src.url).is_some_and(|h| h.eq_ignore_ascii_case("aac.gaijin.dev")) {
                push("https://assets.gaijin.dev");
            }
        }
        origins
    }

    /// True when plain `http://` image fetches are allowed (dev mode or local test raw host).
    pub fn allow_http_images(&self) -> bool {
        self.settings.allow_http || self.github_raw_url.to_ascii_lowercase().starts_with("http://")
    }

    pub fn is_pre_sync_disabled(&self, id: &str, target: &str) -> bool {
        self.pre_sync_disabled
            .get(id)
            .is_some_and(|list| list.iter().any(|t| t.eq_ignore_ascii_case(target)))
    }

    pub fn rescan_detected(&mut self) {
        self.detected = match &self.settings.default_install_dir {
            Some(dir) => {
                let mut cache = self.detected_cache.lock_or_recover();
                detected::scan_cached(dir, self.cam_managed_path.as_deref(), &mut cache)
            }
            None => Vec::new(),
        };
        self.aac_api_cache.lock_or_recover().dir_results.clear();
    }

    pub fn save(&self) -> Result<()> {
        if let Some(msg) = &self.save_blocked {
            bail!("{msg}");
        }
        self.settings
            .save(&self.settings_path)
            .context("could not save the settings")
    }

    pub(super) fn save_msg(&self, msg: impl Into<String>) -> Result<String> {
        self.save()?;
        Ok(msg.into())
    }

    pub(super) fn update_setting(
        &mut self,
        update: impl FnOnce(&mut Settings),
        msg: impl Into<String>,
    ) -> Result<String> {
        update(&mut self.settings);
        self.save_msg(msg)
    }

    pub fn source_by_url(&self, url: &str) -> Option<&Source> {
        self.settings.sources.iter().find(|s| s.url == url)
    }

    /// Requires `https://`, or `http://` when dev mode allows it.
    pub fn check_url_allowed(&self, url: &str) -> Result<()> {
        let scheme = reqwest::Url::parse(url)
            .with_context(|| format!("{url:?} is not a valid address"))?
            .scheme()
            .to_string();
        if scheme == "https" {
            return Ok(());
        }
        if scheme != "http" {
            bail!("{url} is not an https:// address");
        }
        if !self.settings.allow_http {
            bail!("{url} uses plain http:// — use https:// or enable \"Allow plain http\" in Settings → Advanced.");
        }
        Ok(())
    }

    /// Requires `https://`, or loopback `http://` when dev mode allows it.
    pub fn check_self_update_url_allowed(&self, url: &str) -> Result<()> {
        let parsed = reqwest::Url::parse(url).with_context(|| format!("{url:?} is not a valid address"))?;
        match parsed.scheme() {
            "https" => Ok(()),
            "http" => {
                if self.settings.allow_http && parsed.host_str().is_some_and(is_loopback_host) {
                    Ok(())
                } else {
                    bail!(
                        "App self-updates require https:// (got {url}). Plain http:// is only allowed for localhost/127.0.0.1 in development mode."
                    );
                }
            }
            _ => bail!("{url} is not an https:// address"),
        }
    }

    /// True when compile-time baked self-update signing key(s) lock out settings overrides.
    pub fn self_update_key_locked(&self) -> bool {
        !self.baked_update_keys.is_empty()
    }

    /// Effective pinned Ed25519 self-update keys (compiled-in keys override `settings.kdl`).
    pub fn effective_self_update_keys(&self) -> Vec<String> {
        if !self.baked_update_keys.is_empty() {
            return self.baked_update_keys.clone();
        }
        self.settings
            .self_update
            .key
            .as_deref()
            .map(self_update::parse_key_list)
            .unwrap_or_default()
    }

    /// Returns the live settings entry for `recorded` (reflecting key updates), or `recorded` itself.
    pub fn source_for(&self, recorded: &Source) -> Source {
        self.settings
            .sources
            .iter()
            .find(|s| s.url == recorded.url)
            .cloned()
            .unwrap_or_else(|| recorded.clone())
    }

    /// True when automatic updates are on and the interval has passed.
    pub fn auto_update_due(&self) -> bool {
        let interval = std::time::Duration::from_secs(self.settings.update_interval_minutes as u64 * 60);
        self.settings.auto_update && self.last_check.is_none_or(|t| t.elapsed() >= interval)
    }

    pub(crate) fn has_installed_from_classic_source(&self, source_url: &str) -> bool {
        self.settings.addons.iter().any(|m| m.source.url == source_url)
            || self
                .detected
                .iter()
                .any(|d| matches!(d.origin, DetectedOrigin::ClassicManager(_)))
    }

    /// True when `source` is due for background polling (honors backoff, 6h Classic floor, and jitter).
    pub fn source_background_poll_due(&self, source: &Source, api: &Api) -> bool {
        if api.backoff_remaining(&source.url).is_some() {
            return false;
        }
        let user_interval = std::time::Duration::from_secs(self.settings.update_interval_minutes as u64 * 60);
        let min_interval = match source.kind {
            SourceKind::Classic => {
                if self.source_last_fetched.contains_key(&source.url)
                    && !self.has_installed_from_classic_source(&source.url)
                {
                    return false;
                }
                user_interval.max(CLASSIC_BACKGROUND_MIN_INTERVAL) + self.poll_jitter
            }
            SourceKind::Signed => user_interval + self.poll_jitter,
        };
        self.source_last_fetched
            .get(&source.url)
            .is_none_or(|t| t.elapsed() >= min_interval)
    }

    pub fn background_update_due(&self, api: &Api) -> bool {
        if !self.settings.auto_update {
            return false;
        }
        if self.last_check.is_none() {
            return true;
        }
        let user_interval = std::time::Duration::from_secs(self.settings.update_interval_minutes as u64 * 60);
        let has_local = self.settings.addons.iter().any(|m| m.source.local_path().is_some());
        if has_local && self.last_check.is_none_or(|t| t.elapsed() >= user_interval) {
            return true;
        }
        ops::collect_sources(self, true)
            .iter()
            .any(|s| self.source_background_poll_due(s, api))
    }

    /// True when app self-update checks are enabled, configured, not backed off, and due.
    pub fn app_update_check_due_with(&self, api: &Api) -> bool {
        let su = &self.settings.self_update;
        let Some(ref target) = su.url else {
            return false;
        };
        if !su.enabled || self.effective_self_update_keys().is_empty() {
            return false;
        }
        let is_github = crate::api::parse_github_release_repo(target).is_some()
            || addon_shared::is_valid_github_repo(target.trim());
        let backoff_url = if is_github {
            self.github_web_url.as_str()
        } else {
            target.as_str()
        };
        if api.backoff_remaining(backoff_url).is_some() {
            return false;
        }
        let user_interval = std::time::Duration::from_secs(self.settings.update_interval_minutes as u64 * 60);
        let floor = if is_github {
            GITHUB_APP_UPDATE_MIN_INTERVAL
        } else {
            SERVER_APP_UPDATE_MIN_INTERVAL
        };
        let min_interval = user_interval.max(floor) + self.poll_jitter;
        self.last_app_update_check.is_none_or(|t| t.elapsed() >= min_interval)
    }

    pub fn effective_min_release(&self) -> u64 {
        self.settings.self_update.min_release.max(self_update::baked_release())
    }

    pub fn installed_dependents(&self, id: &str, folder: &str) -> Vec<String> {
        let matches = |dep: &str| {
            (!folder.is_empty() && dep.eq_ignore_ascii_case(folder)) || (!id.is_empty() && dep.eq_ignore_ascii_case(id))
        };
        let mut names = Vec::new();
        for other in &self.settings.addons {
            if other.id.eq_ignore_ascii_case(id)
                || (!folder.is_empty() && !other.path.is_empty() && other.path.eq_ignore_ascii_case(folder))
            {
                continue;
            }
            if other.dependencies.iter().any(|d| matches(d)) {
                names.push(other.name.clone());
            }
        }
        for d in self.detected_unmanaged() {
            if d.folder.eq_ignore_ascii_case(folder) || d.folder.eq_ignore_ascii_case(id) {
                continue;
            }
            if let DetectedOrigin::ClassicManager(cam) = &d.origin {
                if cam.dependencies.iter().any(|dep| matches(dep)) {
                    let display = if !cam.alias.trim().is_empty() {
                        cam.alias.trim().to_string()
                    } else {
                        d.folder.replace('_', " ")
                    };
                    names.push(display);
                }
            }
        }
        names.sort_by_key(|n| n.to_lowercase());
        names.dedup();
        names
    }

    pub fn install_dir_display(&self) -> String {
        self.settings
            .default_install_dir
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_default()
    }

    pub(crate) fn other_addon_ownership(
        &self,
        exclude_id: &str,
        dest: &Path,
    ) -> (HashMap<String, String>, HashMap<String, String>) {
        let mut owned_by_others = HashMap::new();
        let mut other_paths = HashMap::new();
        for other in self.settings.addons.iter().filter(|a| a.id != exclude_id) {
            if self.same_dir_cached(&other.install_dir, dest) {
                for f in other.all_files() {
                    owned_by_others.insert(f.clone(), other.name.clone());
                }
                if !other.path.is_empty() {
                    other_paths.insert(other.path.clone(), other.name.clone());
                }
            }
        }
        (owned_by_others, other_paths)
    }

    pub(crate) fn same_dir_cached(&self, a: &Path, b: &Path) -> bool {
        if a == b {
            return true;
        }
        let mut cache = self.canonical_dirs.lock_or_recover();
        if cache.len() > 256 {
            cache.clear();
        }
        let ca = cache
            .entry(a.to_path_buf())
            .or_insert_with(|| a.canonicalize().unwrap_or_else(|_| a.to_path_buf()))
            .clone();
        let cb = cache
            .entry(b.to_path_buf())
            .or_insert_with(|| b.canonicalize().unwrap_or_else(|_| b.to_path_buf()))
            .clone();
        ca == cb
    }

    pub(crate) fn cached_markdown_blocks(&self, md: &str) -> Arc<Vec<markdown::Block>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        md.hash(&mut hasher);
        let key = hasher.finish();
        if let Some(hit) = self.parsed_readmes.lock_or_recover().get(&key) {
            return hit.clone();
        }
        let parsed = Arc::new(markdown::parse(md));
        let mut cache = self.parsed_readmes.lock_or_recover();
        if cache.len() >= MAX_PARSED_READMES {
            cache.clear();
        }
        cache.insert(key, parsed.clone());
        parsed
    }

    /// Drops UI/browsing caches when the window is closed to the system tray.
    pub fn trim_for_idle(&mut self) {
        fn clear_map<K: Eq + std::hash::Hash, V>(m: &Mutex<HashMap<K, V>>) {
            let mut g = m.lock_or_recover();
            g.clear();
            g.shrink_to_fit();
        }
        self.expanded_key = Some(String::new());
        self.media.write_or_recover().clear_for_idle();
        clear_map(&self.parsed_readmes);
        clear_map(&self.trust_cache);
        clear_map(&self.source_trust_cache);
        clear_map(&self.remote_tag_cache);
        clear_map(&self.canonical_dirs);
        clear_map(&self.local_zip_cache);
        self.publish_status.clear();
        self.publish_status.shrink_to_fit();
    }

    /// Keeps a source's addon list (or why it couldn't be had) for display.
    pub(crate) fn store_remote(&mut self, url: &str, result: Result<Vec<RemoteAddon>, String>) {
        self.source_last_fetched
            .insert(url.to_string(), std::time::Instant::now());
        self.trust_cache.lock_or_recover().remove(url);
        self.source_trust_cache.lock_or_recover().remove(url);
        self.remote_tag_cache.lock_or_recover().remove(url);
        if self.source_by_url(url).is_some() {
            self.remote.insert(url.to_string(), result);
        }
    }

    /// Updates Discord auth metadata; drops the bearer token only on explicit rejection (not `forbidden`/`unavailable`).
    pub fn apply_auth_info(&mut self, source: &Source, auth_info: Option<addon_shared::AuthInfo>) {
        if self.source_by_url(&source.url).is_none() {
            return;
        }
        if let Some(ai) = auth_info {
            let should_clear_token = ai.enabled
                && self.credentials.get(&source.url).is_some()
                && match ai.status.as_deref() {
                    Some("unauthorized") => true,
                    Some("ok" | "forbidden" | "unavailable") => false,
                    // Legacy server without `status`: fall back to `user.is_none()`.
                    _ => ai.user.is_none(),
                };
            if should_clear_token {
                let _ = self.credentials.delete(&source.url);
            }
            self.source_auth.insert(source.url.clone(), ai);
        } else if source.kind == SourceKind::Classic {
            self.source_auth.remove(&source.url);
        }
        self.update_bundled_discord_for(&source.url);
    }
}
