//! The manager's state and operations, independent of the window.

mod deps;
mod local;
mod ops;
mod profile;
pub mod publish;
mod rows;
mod self_update_ops;

#[cfg(test)]
mod tests;

use crate::{MutexExt, RwLockExt};
#[cfg(test)]
use local::read_local_zip;
pub use local::{install_github, install_local};
#[cfg(test)]
pub use ops::icon_targets;
#[cfg(test)]
pub use ops::update_all;
#[cfg(test)]
use ops::Outcome;
pub use ops::{
    add_classic_source, add_source, background_update_check, begin_discord_login, begin_image_fetches,
    begin_readme_fetch, cancel_image_fetches, commit_discord_login, finish_icon_fetch, finish_image_fetch,
    finish_readme_fetch, install, poll_discord_login_once, poll_discord_login_raw, preview_updates, probe_source,
    readme_targets_for, refresh, refresh_source, remove, rescan_detected_async, set_all_enabled, set_enabled,
    set_file_sync, sync_all_changed_files, update_selected, SourceProbeResult,
};
#[cfg(test)]
pub use profile::import_profile;
pub use profile::{import_reviewed_profile, preview_import_profile, ProfileImportPreview};
pub use rows::human_size;
#[cfg(test)]
use rows::safe_kofi_url;
pub use self_update_ops::{apply_app_update, check_app_update, configure_self_update};

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

use addon_shared::{is_loopback_host, parse_public_key, verify, AddonInfo, SignatureProblem};
use anyhow::{anyhow, bail, Context, Result};

use crate::{
    api::{normalize_url, Api, RemoteAddon, GITHUB_RAW_URL, GITHUB_WEB_URL},
    detected::{self, DetectedAddon, DetectedOrigin},
    markdown::{self, DecodedImage, ImageSource},
    self_update::{self, AvailableUpdate},
    settings::{
        detect_aac_addon_dir, normalize_color, suggested_install_dir, CustomThemeColors, ManagedAddon, Renderer,
        Settings, SortBy, Source, SourceKind, ThemePreset, ViewMode, MAX_INTERVAL_MINUTES, MIN_INTERVAL_MINUTES,
    },
};

use local::expand_tilde;
const MAX_CACHED_IMAGES: usize = 256;
const MAX_CACHED_IMAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHED_READMES: usize = 16;
const MAX_CACHED_README_BYTES: usize = 2 * 1024 * 1024;
const MAX_PARSED_READMES: usize = 32;

/// Separate cache for fetched READMEs and decoded icons/images so background
/// media completions never need a write lock on [`App`].
#[derive(Default)]
pub struct MediaCache {
    pub readmes: HashMap<(String, String), ReadmeState>,
    pub images: HashMap<ImageSource, ImageState>,
    readme_meta: HashMap<(String, String), (u64, usize)>,
    image_meta: HashMap<ImageSource, (u64, usize, bool)>,
    readme_bytes: usize,
    image_bytes: usize,
    access_seq: u64,
}

impl MediaCache {
    fn next_seq(&mut self) -> u64 {
        self.access_seq = self.access_seq.wrapping_add(1);
        self.access_seq
    }

    pub fn clear_readmes(&mut self) {
        self.readmes.clear();
        self.readme_meta.clear();
        self.readme_bytes = 0;
    }

    /// Clears cached READMEs and evicts failed image entries so a refresh retries them,
    /// while preserving in-flight and successfully decoded icons/images.
    pub fn clear_on_refresh(&mut self) {
        self.clear_readmes();
        self.images
            .retain(|_, state| matches!(state, ImageState::Loading | ImageState::Loaded(Some(_))));
        self.image_meta.retain(|k, _| self.images.contains_key(k));
        self.image_bytes = self.image_meta.values().map(|(_, b, _)| *b).sum();
    }

    /// Evicts failed (`Loaded(None)`) image entries from both `images` and `image_meta` so a refresh retries them.
    pub fn clear_failed_images(&mut self) {
        self.images
            .retain(|_, state| !matches!(state, ImageState::Loaded(None)));
        self.image_meta.retain(|k, _| self.images.contains_key(k));
        self.image_bytes = self.image_meta.values().map(|(_, b, _)| *b).sum();
    }

    /// Removes a pending `Loading` slot (e.g. if an icon fetch is cancelled before completion).
    pub(crate) fn cancel_loading_image(&mut self, key: &ImageSource) {
        if matches!(self.images.get(key), Some(ImageState::Loading)) {
            self.images.remove(key);
            if let Some((_, bytes, _)) = self.image_meta.remove(key) {
                self.image_bytes = self.image_bytes.saturating_sub(bytes);
            }
        }
    }

    /// Releases all cached READMEs and decoded bitmaps when the window hides to the tray.
    pub fn clear_for_idle(&mut self) {
        self.readmes.clear();
        self.readmes.shrink_to_fit();
        self.images.clear();
        self.images.shrink_to_fit();
        self.readme_meta.clear();
        self.readme_meta.shrink_to_fit();
        self.image_meta.clear();
        self.image_meta.shrink_to_fit();
        self.readme_bytes = 0;
        self.image_bytes = 0;
    }

    pub(crate) fn insert_readme(&mut self, key: (String, String), state: ReadmeState) {
        let new_bytes = match &state {
            ReadmeState::Loaded(Some(s)) => s.len(),
            _ => 0,
        };
        if let Some((_, old_bytes)) = self.readme_meta.remove(&key) {
            self.readme_bytes = self.readme_bytes.saturating_sub(old_bytes);
        }
        let seq = self.next_seq();
        self.readme_bytes = self.readme_bytes.saturating_add(new_bytes);
        self.readme_meta.insert(key.clone(), (seq, new_bytes));
        self.readmes.insert(key.clone(), state);
        self.evict_readmes(&key);
    }

    fn evict_readmes(&mut self, keep: &(String, String)) {
        while self.readmes.len() > MAX_CACHED_READMES || self.readme_bytes > MAX_CACHED_README_BYTES {
            let victim = self
                .readme_meta
                .iter()
                .filter(|(k, _)| *k != keep && !matches!(self.readmes.get(*k), Some(ReadmeState::Loading)))
                .min_by_key(|(k, (seq, _))| {
                    let is_miss = matches!(self.readmes.get(*k), Some(ReadmeState::Loaded(None)));
                    (!is_miss, *seq)
                })
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else {
                break;
            };
            self.readmes.remove(&victim);
            if let Some((_, bytes)) = self.readme_meta.remove(&victim) {
                self.readme_bytes = self.readme_bytes.saturating_sub(bytes);
            }
        }
    }

    pub(crate) fn insert_image(&mut self, key: ImageSource, state: ImageState, is_icon: bool) {
        let new_bytes = match &state {
            ImageState::Loaded(Some(img)) => img.byte_len(),
            _ => 0,
        };
        if let Some((_, old_bytes, _)) = self.image_meta.remove(&key) {
            self.image_bytes = self.image_bytes.saturating_sub(old_bytes);
        }
        let seq = self.next_seq();
        self.image_bytes = self.image_bytes.saturating_add(new_bytes);
        self.image_meta.insert(key.clone(), (seq, new_bytes, is_icon));
        self.images.insert(key.clone(), state);
        self.evict_images(Some(&key), is_icon, MAX_CACHED_IMAGES);
    }

    pub(crate) fn evict_images(&mut self, keep: Option<&ImageSource>, prefer_drop_non_icon: bool, max_entries: usize) {
        while self.images.len() > max_entries || self.image_bytes > MAX_CACHED_IMAGE_BYTES {
            let victim = self
                .image_meta
                .iter()
                .filter(|(k, _)| keep != Some(*k) && !matches!(self.images.get(*k), Some(ImageState::Loading)))
                .min_by_key(|(k, (seq, _, is_icon))| {
                    let is_miss = matches!(self.images.get(*k), Some(ImageState::Loaded(None)));
                    let protect_icon = prefer_drop_non_icon && *is_icon;
                    (!is_miss, protect_icon, *seq)
                })
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else {
                break;
            };
            self.images.remove(&victim);
            if let Some((_, bytes, _)) = self.image_meta.remove(&victim) {
                self.image_bytes = self.image_bytes.saturating_sub(bytes);
            }
        }
    }

    pub(crate) fn begin_image_slot(&mut self, key: ImageSource) -> bool {
        if self.images.contains_key(&key) {
            return false;
        }
        if self.images.len() >= MAX_CACHED_IMAGES {
            self.evict_images(None, true, MAX_CACHED_IMAGES.saturating_sub(1));
        }
        if self.images.len() >= MAX_CACHED_IMAGES {
            return false;
        }
        let seq = self.next_seq();
        self.image_meta.insert(key.clone(), (seq, 0, true));
        self.images.insert(key, ImageState::Loading);
        true
    }

    #[cfg(test)]
    pub fn image_bytes(&self) -> usize {
        self.image_bytes
    }

    #[cfg(test)]
    pub fn readme_bytes(&self) -> usize {
        self.readme_bytes
    }
}

pub type Shared = Arc<RwLock<App>>;

/// Min background poll interval for Classic catalogs (startup/manual refreshes bypass).
pub const CLASSIC_BACKGROUND_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
/// Min background interval for GitHub Releases self-update checks.
pub const GITHUB_APP_UPDATE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
/// Min background interval for self-hosted `addon-server` self-update checks.
pub const SERVER_APP_UPDATE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
const POLL_JITTER_MAX_SECS: u64 = 5 * 60;

fn random_poll_jitter() -> std::time::Duration {
    let mut buf = [0u8; 4];
    if getrandom::fill(&mut buf).is_ok() {
        let secs = (u32::from_le_bytes(buf) as u64) % (POLL_JITTER_MAX_SECS + 1);
        std::time::Duration::from_secs(secs)
    } else {
        std::time::Duration::ZERO
    }
}

/// Cached state of a GitHub `README.md` lookup for `(repo, branch)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadmeState {
    Loading,
    Loaded(Option<String>),
}

/// Cached state of a decoded README image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageState {
    Loading,
    Loaded(Option<Arc<DecodedImage>>),
}

/// One rendered Markdown block inside [`Details`], with any resolved/decoded image attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadmeBlock {
    pub kind: &'static str,
    pub text: String,
    pub prefix: String,
    pub indent: i32,
    pub image: Option<Arc<DecodedImage>>,
    pub image_loading: bool,
}

struct CachedCustomApiSpec {
    path: PathBuf,
    modified: Option<std::time::SystemTime>,
    len: u64,
    result: std::result::Result<Arc<addon_shared::api_check::ApiSpec>, String>,
}

/// Cached custom AAC `api.lua` spec and per-folder advisory check results (populated lazily when enabled).
#[derive(Default)]
struct AacApiCache {
    custom_spec: Option<CachedCustomApiSpec>,
    dir_results: HashMap<PathBuf, String>,
}

const MAX_TRUST_CACHE_PER_SOURCE: usize = 16_384;

/// Whole-source cached trust slice so warm `App::snapshot()` calls resolve all addons in O(1)
/// without re-hashing every `AddonInfo` or allocating a `Vec<Trust>`.
struct CachedSourceTrusts {
    list_ptr: usize,
    list_len: usize,
    first_fp: (u64, u64),
    mid_fp: (u64, u64),
    last_fp: (u64, u64),
    source_name: String,
    source_key: Option<String>,
    source_kind: SourceKind,
    allow_unsigned: bool,
    earliest_expiry: Option<i64>,
    trusts: Arc<[Trust]>,
}

/// Exact-match cached result of [`App::trust_uncached`] for one signed source addon.
/// Stores a 128-bit per-process randomly keyed SipHash fingerprint instead of cloning `AddonInfo`.
/// (Install and update paths always bypass this cache and call [`App::trust_uncached`] directly.)
struct CachedTrust {
    fingerprint: (u64, u64),
    trust: Trust,
}

fn trust_cache_fingerprint(source_name: &str, source_key: &str, info: &AddonInfo) -> (u64, u64) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::sync::OnceLock;

    static SEEDS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (s1, s2) = SEEDS.get_or_init(|| (RandomState::new(), RandomState::new()));

    let mut h1 = s1.build_hasher();
    source_name.hash(&mut h1);
    source_key.hash(&mut h1);
    info.hash(&mut h1);

    let mut h2 = s2.build_hasher();
    source_name.hash(&mut h2);
    source_key.hash(&mut h2);
    info.hash(&mut h2);

    (h1.finish(), h2.finish())
}

/// Quick filter pill selection on the Addons page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FilterBy {
    #[default]
    All,
    Installed,
    Updates,
    Disabled,
    Warnings,
}

impl FilterBy {
    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => FilterBy::Installed,
            2 => FilterBy::Updates,
            3 => FilterBy::Disabled,
            4 => FilterBy::Warnings,
            _ => FilterBy::All,
        }
    }

    pub fn index(self) -> i32 {
        match self {
            FilterBy::All => 0,
            FilterBy::Installed => 1,
            FilterBy::Updates => 2,
            FilterBy::Disabled => 3,
            FilterBy::Warnings => 4,
        }
    }

    pub fn matches(self, row: &Row) -> bool {
        match self {
            FilterBy::All => true,
            FilterBy::Installed => row.installed,
            FilterBy::Updates => row.status == "Update available",
            FilterBy::Disabled => row.installed && row.disabled,
            FilterBy::Warnings => !row.warning.is_empty() || row.unsigned || row.tone == Tone::Error,
        }
    }
}

/// Counts of distinct addons matching each quick filter pill (before applying the active pill).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FilterCounts {
    pub all: usize,
    pub installed: usize,
    pub updates: usize,
    pub disabled: usize,
    pub warnings: usize,
}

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
    aac_api_cache: Mutex<AacApiCache>,
    pub(crate) detected_cache: Arc<Mutex<detected::ScanCache>>,
    pub(crate) local_zip_cache: Mutex<HashMap<PathBuf, (local::LocalZipStamp, AddonInfo)>>,
}

/// A validated bundled `add-on-me.kdl` held until the user clicks Apply or Ignore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBundledConfig {
    pub path: PathBuf,
    pub sha256: String,
    pub config: crate::settings::BundledConfig,
    pub is_first_run: bool,
    pub items: Vec<String>,
}

fn trust_with_parsed_key(
    source: &Source,
    info: &AddonInfo,
    key: Option<&ed25519_dalek::VerifyingKey>,
    now_unix: i64,
) -> Trust {
    let Some(key) = key else {
        return Trust::Rejected(format!("the publisher key saved for {} is unreadable", source.name));
    };
    match verify(info, key) {
        Ok(()) if info.path.is_empty() => Trust::Rejected("not trusted: it has no folder (path)".into()),
        Ok(()) => {
            if addon_shared::has_live_sync(info) {
                let Some(dk_text) = info.data_key.as_deref() else {
                    return Trust::Rejected("not trusted: live synced data has no publisher-approved data key".into());
                };
                let Some(dk) = parse_public_key(dk_text) else {
                    return Trust::Rejected("not trusted: live data key is unreadable".into());
                };
                if let Err(problem) = addon_shared::verify_data_at(info, &dk, now_unix) {
                    return Trust::Rejected(format!("not trusted: live data ({problem})"));
                }
            }
            Trust::Signed
        }
        Err(SignatureProblem::Missing) => Trust::Rejected(format!(
            "not trusted: {} (and {} has a publisher key)",
            SignatureProblem::Missing,
            source.name
        )),
        Err(problem) => Trust::Rejected(format!("not trusted: {problem}")),
    }
}

/// UI-facing summary of [`PendingBundledConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledPrompt {
    pub path: String,
    pub items: Vec<String>,
}

/// One label/value fact inside [`Details`], with an optional clickable URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactItem {
    pub label: String,
    pub value: String,
    pub link: Option<String>,
}

impl FactItem {
    pub fn plain(label: impl Into<String>, value: impl Into<String>) -> Self {
        FactItem {
            label: label.into(),
            value: value.into(),
            link: None,
        }
    }

    pub fn linked(label: impl Into<String>, value: impl Into<String>, link: impl Into<String>) -> Self {
        FactItem {
            label: label.into(),
            value: value.into(),
            link: Some(link.into()),
        }
    }
}

/// One addon that would be updated by "Update all" (for the Update Preview dialog).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUpdate {
    pub id: String,
    pub name: String,
    pub source_name: String,
    pub old_version: String,
    pub new_version: String,
    pub size: u64,
    pub summary: String,
    pub release_notes: String,
    pub sync_only: bool,
}

/// One line of the addon list, ready to display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub source_url: String,
    pub id: String,
    pub name: String,
    pub alias: String,
    pub author: String,
    pub description: String,
    pub tags: Vec<String>,
    pub keywords: Vec<String>,
    pub warning: String,
    pub library: bool,
    pub icon: Option<Arc<DecodedImage>>,
    pub icon_source: Option<ImageSource>,
    pub version: String,
    pub status: String,
    pub tone: Tone,
    pub unsigned: bool,
    pub restricted: bool,
    pub disabled: bool,
    pub has_live_sync: bool,
    pub dependents: Vec<String>,
    pub note: String,
    pub action: String,
    pub installed: bool,
    pub folder_path: String,
    pub size: u64,
    pub downloads: u64,
    pub like_percentage: Option<u8>,
    pub votes: u64,
    pub added_at: Option<String>,
    pub details: Details,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailFile {
    pub path: String,
    pub syncable: bool,
    pub sync_enabled: bool,
    pub live: bool,
}

impl DetailFile {
    pub fn plain(path: impl Into<String>) -> Self {
        DetailFile {
            path: path.into(),
            syncable: false,
            sync_enabled: false,
            live: false,
        }
    }

    pub fn syncable(path: impl Into<String>, enabled: bool, live: bool) -> Self {
        DetailFile {
            path: path.into(),
            syncable: true,
            sync_enabled: enabled,
            live,
        }
    }
}

/// Expanded addon card details.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Details {
    pub long_description: String,
    pub release_notes: String,
    pub readme_blocks: Vec<ReadmeBlock>,
    pub readme_images: Vec<ImageSource>,
    pub readme_loading: bool,
    pub readme_source: String,
    pub readme_repo: String,
    pub readme_branch: String,
    pub facts: Vec<FactItem>,
    pub files: Vec<DetailFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Source(Box<SourceHeading>),
    Tag { name: String, count: usize },
    Addon(Arc<Row>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceHeading {
    /// Source URL, [`LOCAL_SECTION`], or [`OTHER_SECTION`].
    pub key: String,
    pub name: String,
    pub address: String,
    pub note: String,
    pub error: bool,
    pub insecure: bool,
    pub collapsed: bool,
    pub count: usize,
    pub installed: usize,
    pub updates: usize,
    pub auth_enabled: bool,
    pub auth_required: bool,
    pub auth_user: String,
    /// `""`, `"ok"`, `"forbidden"`, or `"unavailable"`.
    pub auth_status: String,
    pub auth_message: String,
    /// Number of addons on this source rejected due to a publisher key / signature mismatch.
    pub key_mismatch_count: usize,
    pub is_classic: bool,
    pub icon: Option<Arc<DecodedImage>>,
    pub icon_source: Option<ImageSource>,
}

impl SourceHeading {
    pub(crate) fn new(key: &str, name: &str) -> SourceHeading {
        SourceHeading {
            key: key.into(),
            name: name.into(),
            address: String::new(),
            note: String::new(),
            error: false,
            insecure: false,
            collapsed: false,
            count: 0,
            installed: 0,
            updates: 0,
            auth_enabled: false,
            auth_required: false,
            auth_user: String::new(),
            auth_status: String::new(),
            auth_message: String::new(),
            key_mismatch_count: 0,
            is_classic: false,
            icon: None,
            icon_source: None,
        }
    }
}

pub const DASHBOARD_KEY: &str = "__dashboard__";
pub const ALL_SOURCES_KEY: &str = "__all__";
pub const OTHER_SECTION: &str = "";
pub const LOCAL_SECTION: &str = "local";
pub const GITHUB_SECTION: &str = "github";
pub const DETECTED_SECTION: &str = "detected";

/// One entry in the Addons page's left Sources sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidebarSource {
    pub key: String,
    pub name: String,
    /// `"dashboard"`, `"all"`, `"server"`, `"github"`, `"local"`, or `"other"`.
    pub kind: &'static str,
    pub initial: String,
    pub count: usize,
    pub updates: usize,
    /// Status dot tone: `""`, `"ok"`, `"auth"`, `"attention"`, or `"error"`.
    pub status_tone: &'static str,
    pub selected: bool,
    pub is_classic: bool,
    pub icon: Option<Arc<DecodedImage>>,
    pub icon_source: Option<ImageSource>,
}

/// How a row's status should be coloured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Muted,
    Ok,
    Attention,
    Error,
}

/// Everything the window shows, captured at one moment.
pub struct Snapshot {
    pub sources: Vec<Source>,
    pub source_auth: HashMap<String, addon_shared::AuthInfo>,
    pub source_icons: HashMap<String, Arc<DecodedImage>>,
    pub settings_path: String,
    pub install_dir: String,
    pub auto_detect_install_dir: bool,
    pub items: Vec<Item>,
    pub busy: bool,
    pub auto_update: bool,
    pub update_interval_minutes: u32,
    pub tray_notifications: bool,
    pub accent: String,
    pub theme: ThemePreset,
    pub custom_theme: CustomThemeColors,
    pub theme_export_code: String,
    pub renderer: Renderer,
    pub allow_http: bool,
    pub allow_unsigned: bool,
    pub check_aac_api: bool,
    pub aac_api_spec_path: String,
    pub aac_api_spec_status: String,
    pub sort: SortBy,
    pub descending: bool,
    pub installed_first: bool,
    pub view_mode: ViewMode,
    pub sidebar_open: bool,
    pub selected_source: String,
    pub sidebar_sources: Vec<SidebarSource>,
    pub filter: FilterBy,
    pub filter_counts: FilterCounts,
    pub query: String,
    pub shown_addon_count: usize,
    pub total_addon_count: usize,
    pub icon_targets: Vec<ImageSource>,
    pub pending_update_count: usize,
    pub autostart_supported: bool,
    pub autostart_enabled: bool,
    pub show_autostart_prompt: bool,
    pub app_version: String,
    pub self_update_enabled: bool,
    pub self_update_url: String,
    pub self_update_key: String,
    pub app_update_key_locked: bool,
    pub app_update_status: String,
    pub app_update_version: String,
    pub app_update_notes: String,
    pub app_update_banner: bool,
    pub bundled_prompt: Option<BundledPrompt>,
    pub last_refreshed_label: String,
}

/// Whether a listed release may be installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// Signed with the source's pinned publisher key.
    Signed,
    /// From a Classic Addon Manager catalog (HTTPS + published SHA-256).
    Catalog,
    /// Not signed, but unsigned addons are allowed (development).
    Unsigned,
    /// Must not be installed; the reason, for the window.
    Rejected(String),
}

/// How a listed release compares with the installed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Same,
    Newer,
    /// The server offers an older release: never installed (no downgrades).
    Older,
    /// Same release number but different files: never installed.
    ChangedWithoutNewRelease,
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

    /// Creates a clean, isolated preview [`App`] inside `preview_dir` with no saved config,
    /// no bundled config, no sources, no addons, and no real-disk detection.
    pub fn open_preview(preview_dir: &Path) -> App {
        let addons_dir = preview_dir.join("AddOns");
        let _ = std::fs::create_dir_all(&addons_dir);
        let settings_path = preview_dir.join("settings.kdl");
        let credentials = crate::credentials::CredentialStore::for_settings(&settings_path);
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
            baked_update_keys: self_update::baked_update_keys(),
            last_refreshed: None,
            autostart_enabled_cached: false,
            expanded_key: None,
            parsed_readmes: Mutex::default(),
            canonical_dirs: Mutex::default(),
            trust_cache: Mutex::default(),
            source_trust_cache: Mutex::default(),
            aac_api_cache: Mutex::default(),
            detected_cache: Arc::default(),
            local_zip_cache: Mutex::default(),
        }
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
        let credentials = crate::credentials::CredentialStore::for_settings(&settings_path);
        let mut app = App {
            settings,
            settings_path,
            credentials,
            source_auth: HashMap::new(),
            publish_status: HashMap::new(),
            remote: HashMap::new(),
            expanded_sections: HashSet::new(),
            busy: false,
            save_blocked,
            last_check: None,
            source_last_fetched: HashMap::new(),
            poll_jitter: random_poll_jitter(),
            query: String::new(),
            filter: FilterBy::All,
            local: HashMap::new(),
            detected: Vec::new(),
            cam_managed_path: detected::cam_managed_addons_path(),
            available_app_update: None,
            app_update_dismissed: false,
            app_update_status: String::new(),
            last_app_update_check: None,
            media: Arc::default(),
            github_raw_url: GITHUB_RAW_URL.into(),
            github_web_url: GITHUB_WEB_URL.into(),
            pre_sync_disabled: HashMap::new(),
            pending_bundled,
            baked_update_keys,
            last_refreshed: None,
            autostart_enabled_cached: crate::autostart::is_supported() && crate::autostart::is_enabled(),
            expanded_key: None,
            parsed_readmes: Mutex::default(),
            canonical_dirs: Mutex::default(),
            trust_cache: Mutex::default(),
            source_trust_cache: Mutex::default(),
            aac_api_cache: Mutex::default(),
            detected_cache: Arc::default(),
            local_zip_cache: Mutex::default(),
        };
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

    /// Applies `pending_bundled` and records its SHA-256 so the prompt won't repeat.
    pub fn accept_bundled_config(&mut self) -> Result<String> {
        let Some(pending) = self.pending_bundled.take() else {
            return Ok(String::new());
        };
        let added = pending.items.len();
        self.settings.apply_bundled(&pending.config, pending.is_first_run);
        self.settings.mark_bundled_reviewed(&pending.sha256);
        self.save()?;
        Ok(format!(
            "Applied bundled config ({added} change{}).",
            if added == 1 { "" } else { "s" }
        ))
    }

    /// Ignores `pending_bundled` and records its SHA-256 until the file changes.
    pub fn ignore_bundled_config(&mut self) -> Result<String> {
        let Some(pending) = self.pending_bundled.take() else {
            return Ok(String::new());
        };
        self.settings.mark_bundled_reviewed(&pending.sha256);
        self.save()?;
        Ok("Ignored bundled config.".into())
    }

    pub fn respond_autostart_prompt(&mut self, enable: bool) -> Result<String> {
        if enable {
            crate::autostart::set_enabled(true)?;
            self.autostart_enabled_cached = true;
        }
        self.settings.autostart_prompted = true;
        self.save()?;
        Ok(if enable {
            "add on me will start in the system tray at login.".into()
        } else {
            "Start at login left off (you can turn it on anytime in Settings).".into()
        })
    }

    pub fn set_autostart(&mut self, enable: bool) -> Result<String> {
        crate::autostart::set_enabled(enable)?;
        self.autostart_enabled_cached = enable;
        self.settings.autostart_prompted = true;
        self.save()?;
        Ok(if enable {
            "add on me will start in the system tray at login.".into()
        } else {
            "Start at login turned off.".into()
        })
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

    pub fn source_by_url(&self, url: &str) -> Option<&Source> {
        self.settings.sources.iter().find(|s| s.url == url)
    }

    pub fn toggle_section(&mut self, key: &str) {
        if !self.expanded_sections.remove(key) {
            self.expanded_sections.insert(key.to_string());
        }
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

    /// Cached trust check for UI snapshots; installs/updates call [`App::trust_uncached`] directly.
    pub fn trust(&self, source: &Source, info: &AddonInfo) -> Trust {
        if source.kind == SourceKind::Classic {
            return if info.path.is_empty() {
                Trust::Rejected("not trusted: it has no folder (path)".into())
            } else {
                Trust::Catalog
            };
        }
        let Some(key_text) = source.key.as_deref() else {
            return if self.settings.allow_unsigned {
                Trust::Unsigned
            } else {
                Trust::Rejected(format!(
                    "{} has no publisher key, so its addons can't be checked",
                    source.name
                ))
            };
        };
        let fingerprint = trust_cache_fingerprint(&source.name, key_text, info);
        {
            let cache = self.trust_cache.lock_or_recover();
            if let Some(hit) = cache.get(&source.url).and_then(|m| m.get(&info.id)) {
                let expired = info
                    .data_expires_at
                    .as_deref()
                    .and_then(addon_shared::parse_utc_timestamp_secs)
                    .is_some_and(|exp| {
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_secs() as i64)
                            >= exp
                    });
                if (!expired || matches!(hit.trust, Trust::Rejected(_))) && hit.fingerprint == fingerprint {
                    return hit.trust.clone();
                }
            }
        }
        let computed = self.trust_uncached(source, info);
        let mut cache = self.trust_cache.lock_or_recover();
        let entry = cache.entry(source.url.clone()).or_default();
        if entry.len() >= MAX_TRUST_CACHE_PER_SOURCE {
            entry.clear();
        }
        entry.insert(
            info.id.clone(),
            CachedTrust {
                fingerprint,
                trust: computed.clone(),
            },
        );
        computed
    }

    /// Batched cached trust check for a whole source catalog.
    /// Warm calls return a shared `Arc<[Trust]>` in O(1) without hashing every `AddonInfo`.
    pub(in crate::app) fn trust_for_list(&self, source: &Source, list: &[RemoteAddon]) -> Arc<[Trust]> {
        if list.is_empty() {
            return Arc::from([]);
        }
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let key_str = source.key.as_deref().unwrap_or("");
        let list_ptr = list.as_ptr() as usize;
        let list_len = list.len();
        let first_fp = trust_cache_fingerprint(&source.name, key_str, &list[0].info);
        let mid_fp = if list_len > 2 {
            trust_cache_fingerprint(&source.name, key_str, &list[list_len / 2].info)
        } else {
            first_fp
        };
        let last_fp = if list_len > 1 {
            trust_cache_fingerprint(&source.name, key_str, &list[list_len - 1].info)
        } else {
            first_fp
        };
        {
            let sc = self.source_trust_cache.lock_or_recover();
            if let Some(hit) = sc.get(&source.url) {
                if hit.list_ptr == list_ptr
                    && hit.list_len == list_len
                    && hit.first_fp == first_fp
                    && hit.mid_fp == mid_fp
                    && hit.last_fp == last_fp
                    && hit.source_kind == source.kind
                    && hit.allow_unsigned == self.settings.allow_unsigned
                    && hit.source_name == source.name
                    && hit.source_key == source.key
                    && hit.earliest_expiry.is_none_or(|exp| now_unix < exp)
                {
                    return Arc::clone(&hit.trusts);
                }
            }
        }

        let trusts: Arc<[Trust]> = if source.kind == SourceKind::Classic {
            list.iter()
                .map(|r| {
                    if r.info.path.is_empty() {
                        Trust::Rejected("not trusted: it has no folder (path)".into())
                    } else {
                        Trust::Catalog
                    }
                })
                .collect::<Vec<_>>()
                .into()
        } else if let Some(key_text) = source.key.as_deref() {
            let mut results: Vec<Option<Trust>> = Vec::with_capacity(list.len());
            let mut misses: Vec<(usize, (u64, u64))> = Vec::new();
            {
                let cache = self.trust_cache.lock_or_recover();
                let source_map = cache.get(&source.url);
                for (idx, remote) in list.iter().enumerate() {
                    let info = &remote.info;
                    let fp = trust_cache_fingerprint(&source.name, key_text, info);
                    let hit = source_map.and_then(|m| m.get(&info.id)).filter(|h| {
                        let expired = info
                            .data_expires_at
                            .as_deref()
                            .and_then(addon_shared::parse_utc_timestamp_secs)
                            .is_some_and(|exp| now_unix >= exp);
                        (!expired || matches!(h.trust, Trust::Rejected(_))) && h.fingerprint == fp
                    });
                    if let Some(h) = hit {
                        results.push(Some(h.trust.clone()));
                    } else {
                        results.push(None);
                        misses.push((idx, fp));
                    }
                }
            }
            if !misses.is_empty() {
                let parsed_key = parse_public_key(key_text);
                let compute_one = |&(idx, fp): &(usize, (u64, u64))| -> (usize, (u64, u64), Trust) {
                    (
                        idx,
                        fp,
                        trust_with_parsed_key(source, &list[idx].info, parsed_key.as_ref(), now_unix),
                    )
                };
                let computed: Vec<(usize, (u64, u64), Trust)> = if misses.len() >= 32 && parsed_key.is_some() {
                    let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
                    let chunk_size = misses.len().div_ceil(workers);
                    std::thread::scope(|s| {
                        let handles: Vec<_> = misses
                            .chunks(chunk_size)
                            .map(|chunk| s.spawn(|| chunk.iter().map(compute_one).collect::<Vec<_>>()))
                            .collect();
                        let mut out = Vec::with_capacity(misses.len());
                        for h in handles {
                            out.extend(h.join().expect("trust verify worker panicked"));
                        }
                        out
                    })
                } else {
                    misses.iter().map(compute_one).collect()
                };
                let mut cache = self.trust_cache.lock_or_recover();
                let entry = cache.entry(source.url.clone()).or_default();
                if entry.len().saturating_add(computed.len()) > MAX_TRUST_CACHE_PER_SOURCE {
                    entry.clear();
                }
                for (idx, fp, trust) in computed {
                    if entry.len() < MAX_TRUST_CACHE_PER_SOURCE {
                        entry.insert(
                            list[idx].info.id.clone(),
                            CachedTrust {
                                fingerprint: fp,
                                trust: trust.clone(),
                            },
                        );
                    }
                    results[idx] = Some(trust);
                }
            }
            results
                .into_iter()
                .map(|t| t.unwrap_or_else(|| Trust::Rejected("trust verification result missing".into())))
                .collect::<Vec<_>>()
                .into()
        } else {
            let t = if self.settings.allow_unsigned {
                Trust::Unsigned
            } else {
                Trust::Rejected(format!(
                    "{} has no publisher key, so its addons can't be checked",
                    source.name
                ))
            };
            vec![t; list.len()].into()
        };

        let earliest_expiry = list
            .iter()
            .filter_map(|r| {
                r.info
                    .data_expires_at
                    .as_deref()
                    .and_then(addon_shared::parse_utc_timestamp_secs)
            })
            .filter(|&exp| exp > now_unix)
            .min();
        self.source_trust_cache.lock_or_recover().insert(
            source.url.clone(),
            CachedSourceTrusts {
                list_ptr,
                list_len,
                first_fp,
                mid_fp,
                last_fp,
                source_name: source.name.clone(),
                source_key: source.key.clone(),
                source_kind: source.kind,
                allow_unsigned: self.settings.allow_unsigned,
                earliest_expiry,
                trusts: Arc::clone(&trusts),
            },
        );
        trusts
    }

    /// Live, uncached Ed25519 trust verification used at install/update time.
    pub fn trust_uncached(&self, source: &Source, info: &AddonInfo) -> Trust {
        if source.kind == SourceKind::Classic {
            return if info.path.is_empty() {
                Trust::Rejected("not trusted: it has no folder (path)".into())
            } else {
                Trust::Catalog
            };
        }
        let allow_unsigned = self.settings.allow_unsigned;
        let Some(key_text) = &source.key else {
            return if allow_unsigned {
                Trust::Unsigned
            } else {
                Trust::Rejected(format!(
                    "{} has no publisher key, so its addons can't be checked",
                    source.name
                ))
            };
        };
        let parsed_key = parse_public_key(key_text);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        trust_with_parsed_key(source, info, parsed_key.as_ref(), now_unix)
    }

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
        self.save()?;
        Ok(message)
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
        self.save()?;
        Ok(if enabled {
            format!("Automatic addon updates enabled for {name:?}.")
        } else {
            format!("Automatic addon updates disabled for {name:?} (synced files still update automatically).")
        })
    }

    /// Removes a source without uninstalling its addons.
    pub fn remove_source(&mut self, index: usize) -> Result<String> {
        if index >= self.settings.sources.len() {
            bail!("no source selected");
        }
        let removed = self.settings.sources.remove(index);
        self.remote.remove(&removed.url);
        self.trust_cache.lock_or_recover().remove(&removed.url);
        self.source_trust_cache.lock_or_recover().remove(&removed.url);
        self.source_auth.remove(&removed.url);
        self.publish_status.remove(&removed.url);
        let _ = self.credentials.delete(&removed.url);
        if self.settings.selected_source.as_deref() == Some(removed.url.as_str()) {
            self.settings.selected_source = None;
        }
        self.save()?;
        Ok(format!("Removed the source {:?}.", removed.name))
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
        self.save()?;
        Ok(format!("Moved {name} {}.", if delta < 0 { "up" } else { "down" }))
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
        self.save()?;
        Ok(format!("Renamed {old:?} to {trimmed:?}."))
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
        self.settings.auto_update = on;
        self.settings.update_interval_minutes = minutes;
        self.save()?;
        Ok(if on {
            format!("Background update checks and file syncing will run every {minutes} minutes.")
        } else {
            "Scheduled background checks are off.".into()
        })
    }

    pub fn set_tray_notifications(&mut self, on: bool) -> Result<String> {
        self.settings.tray_notifications = on;
        self.save()?;
        Ok(if on {
            "Desktop update notifications are on.".into()
        } else {
            "Desktop update notifications are off.".into()
        })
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
            normalize_color(text).ok_or_else(|| anyhow!("{:?} is not a colour; use the form #60cdff", text.trim()))?;
        self.settings.accent = color.clone();
        self.save()?;
        Ok(format!("Accent colour set to {color}."))
    }

    pub fn set_theme(&mut self, key: &str) -> Result<String> {
        let preset = ThemePreset::from_key(key).ok_or_else(|| {
            anyhow!("unknown theme {key:?}; use dark, midnight, light, high-contrast, nord, catppuccin, rose or custom")
        })?;
        self.settings.theme = preset;
        if preset != ThemePreset::Custom {
            self.settings.custom_theme = CustomThemeColors::default();
        }
        self.save()?;
        Ok(format!("Theme set to {}.", preset.label()))
    }

    /// Exports the currently active palette and accent colour as a compact shareable code.
    pub fn export_theme_code(&self) -> String {
        let (bw, bb, bc, bt) = self.settings.theme.base_hexes();
        let use_custom = self.settings.theme == ThemePreset::Custom;
        let w = if use_custom {
            self.settings.custom_theme.window.as_deref().unwrap_or(bw)
        } else {
            bw
        };
        let b = if use_custom {
            self.settings.custom_theme.bar.as_deref().unwrap_or(bb)
        } else {
            bb
        };
        let c = if use_custom {
            self.settings.custom_theme.card.as_deref().unwrap_or(bc)
        } else {
            bc
        };
        let t = if use_custom {
            self.settings.custom_theme.text.as_deref().unwrap_or(bt)
        } else {
            bt
        };
        format!("add-on-me-theme:{w},{b},{c},{t},{}", self.settings.accent)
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
        self.save()?;
        Ok("Applied shared theme.".into())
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
        self.save()?;
        Ok(match value {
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
        self.save()?;
        Ok(format!("Updated pinned publisher key for {name}."))
    }

    /// Chooses how the window is drawn. The choice is read at start-up.
    pub fn set_renderer(&mut self, renderer: Renderer) -> Result<String> {
        self.settings.renderer = renderer;
        self.save()?;
        Ok(match renderer {
            Renderer::Software => "The window will be drawn by the CPU the next time the app starts.".into(),
            Renderer::OpenGl => "The window will be drawn with the graphics card the next time the app starts.".into(),
        })
    }

    pub fn set_development(&mut self, allow_http: bool, allow_unsigned: bool) -> Result<String> {
        self.settings.allow_http = allow_http;
        self.settings.allow_unsigned = allow_unsigned;
        self.source_trust_cache.lock_or_recover().clear();
        self.save()?;
        Ok(match (allow_http, allow_unsigned) {
            (false, false) => "Development mode is off: https and signed addons are required.".into(),
            (true, false) => "Plain http is allowed (development only).".into(),
            (false, true) => "Unsigned addons are allowed (development only).".into(),
            (true, true) => "Plain http and unsigned addons are allowed (development only).".into(),
        })
    }

    pub fn set_check_aac_api(&mut self, enabled: bool) -> Result<String> {
        self.settings.check_aac_api = enabled;
        self.aac_api_cache.lock_or_recover().dir_results.clear();
        self.save()?;
        Ok(if enabled {
            "AAC api.lua check enabled (advisory notes only).".into()
        } else {
            "AAC api.lua check disabled.".into()
        })
    }

    pub fn set_aac_api_spec_path(&mut self, raw: &str) -> Result<String> {
        let trimmed = raw.trim().trim_matches('"').trim();
        if trimmed.is_empty() {
            self.settings.aac_api_spec_path = None;
            let mut cache = self.aac_api_cache.lock_or_recover();
            cache.custom_spec = None;
            cache.dir_results.clear();
            self.save()?;
            return Ok("Using the bundled AAC api.lua specification.".into());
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
        self.save()?;
        Ok(format!("Loaded custom api.lua ({summary})."))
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

    pub fn set_self_update_enabled(&mut self, enabled: bool) -> Result<String> {
        self.settings.self_update.enabled = enabled;
        self.save()?;
        Ok(if enabled {
            "Automatic app update checks are on.".into()
        } else {
            "Automatic app update checks are off.".into()
        })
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
}

impl App {
    pub fn install_dir_display(&self) -> String {
        self.settings
            .default_install_dir
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_default()
    }

    pub fn set_expanded_key(&mut self, key: String) {
        self.expanded_key = Some(key);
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
        self.expanded_key = Some(String::new());
        self.media.write_or_recover().clear_for_idle();
        {
            let mut pr = self.parsed_readmes.lock_or_recover();
            pr.clear();
            pr.shrink_to_fit();
        }
        {
            let mut tc = self.trust_cache.lock_or_recover();
            tc.clear();
            tc.shrink_to_fit();
        }
        {
            let mut stc = self.source_trust_cache.lock_or_recover();
            stc.clear();
            stc.shrink_to_fit();
        }
        {
            let mut cd = self.canonical_dirs.lock_or_recover();
            cd.clear();
            cd.shrink_to_fit();
        }
        {
            let mut lc = self.local_zip_cache.lock_or_recover();
            lc.clear();
            lc.shrink_to_fit();
        }
        self.publish_status.clear();
        self.publish_status.shrink_to_fit();
    }

    /// Keeps a source's addon list (or why it couldn't be had) for display.
    pub(crate) fn store_remote(&mut self, url: &str, result: Result<Vec<RemoteAddon>, String>) {
        self.source_last_fetched
            .insert(url.to_string(), std::time::Instant::now());
        self.trust_cache.lock_or_recover().remove(url);
        self.source_trust_cache.lock_or_recover().remove(url);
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
    }
}
