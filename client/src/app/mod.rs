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

pub use local::{install_github, install_local};
#[cfg(test)]
use local::read_local_zip;
pub use ops::{
    add_classic_source, add_source, background_update_check, begin_discord_login, begin_image_fetches,
    begin_readme_fetch, finish_icon_fetch, finish_image_fetch, finish_readme_fetch, install,
    poll_discord_login_once, preview_updates, readme_targets_for, refresh, refresh_source, remove,
    rescan_detected_async, set_enabled, set_file_sync, update_selected,
};
#[cfg(test)]
pub use ops::icon_targets;
#[cfg(test)]
pub use ops::update_all;
#[cfg(test)]
use ops::Outcome;
pub use profile::{import_reviewed_profile, preview_import_profile, ProfileImportPreview};
#[cfg(test)]
pub use profile::import_profile;
pub use rows::human_size;
#[cfg(test)]
use rows::safe_kofi_url;
pub use self_update_ops::{apply_app_update, check_app_update, configure_self_update};

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use addon_shared::{is_loopback_host, parse_public_key, verify, AddonInfo, SignatureProblem};
use anyhow::{anyhow, bail, Context, Result};

use crate::{
    api::{normalize_url, Api, RemoteAddon, GITHUB_RAW_URL, GITHUB_WEB_URL},
    detected::{self, DetectedAddon, DetectedOrigin},
    markdown::{self, DecodedImage, ImageSource},
    self_update::{self, AvailableUpdate},
    settings::{
        detect_aac_addon_dir, normalize_color, suggested_install_dir, ManagedAddon, Renderer, Settings, SortBy, Source,
        SourceKind, ViewMode, MAX_INTERVAL_MINUTES, MIN_INTERVAL_MINUTES,
    },
};

use local::expand_tilde;
use ops::{live_sync_out_of_date, static_sync_out_of_date};
pub type Shared = Arc<Mutex<App>>;

/// Polite minimum interval between automatic background polls of a third-party
/// Classic catalog (`aac.gaijin.dev`). Startup and manual refreshes still run
/// immediately.
pub const CLASSIC_BACKGROUND_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
/// Polite minimum interval between automatic background GitHub Releases app
/// self-update checks.
pub const GITHUB_APP_UPDATE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);
/// Polite minimum interval between automatic background self-update checks
/// against a self-hosted `addon-server`.
pub const SERVER_APP_UPDATE_MIN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Maximum per-session random jitter added to background polling (5 minutes).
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

/// Exact-match cached result of [`App::trust_uncached`] for one signed source addon.
struct CachedTrust {
    source_name: String,
    source_key: String,
    info: AddonInfo,
    trust: Trust,
}

const MAX_CACHED_IMAGES: usize = 256;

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
    /// Per-source bearer tokens stored outside `settings.kdl` (OS keychain on
    /// Windows, mode-0600 `credentials.json` on Unix / test paths).
    pub credentials: crate::credentials::CredentialStore,
    /// Auth capability & signed-in Discord user per source URL.
    pub source_auth: HashMap<String, addon_shared::AuthInfo>,
    /// Per-server addon publishing status & review queues keyed by source URL.
    pub publish_status: HashMap<String, addon_shared::publish::PublishStatus>,
    /// What each source (by URL) offered at the last refresh, or why it
    /// couldn't be asked.
    pub remote: HashMap<String, Result<Vec<RemoteAddon>, String>>,
    /// Sections folded away in the window (source URLs; "" for the section
    /// of addons whose source was removed).
    pub collapsed: HashSet<String>,
    /// True while a download, install or removal is running.
    pub busy: bool,
    /// Set when the settings file could not be read or backed up; saving would
    /// then destroy it, so saving is refused with this message.
    pub save_blocked: Option<String>,
    /// When the last "update everything" check started.
    pub last_check: Option<std::time::Instant>,
    /// When each source (by URL) was last fetched from the network.
    pub(crate) source_last_fetched: HashMap<String, std::time::Instant>,
    /// Per-session random jitter added to background poll intervals so clients
    /// don't synchronize requests on the same second.
    poll_jitter: std::time::Duration,
    /// What's typed in the search box.
    pub query: String,
    /// Active quick filter pill on the Addons page.
    pub filter: FilterBy,
    /// For addons installed from a zip on this computer (by id): what that
    /// zip holds now, or why it can't be read. Filled by refresh/update.
    pub local: HashMap<String, Result<AddonInfo, String>>,
    /// Addon folders found on disk in `default_install_dir` (including manual
    /// installs and addons tracked in the official Classic Addon Manager's
    /// `managed_addons.json`).
    pub detected: Vec<DetectedAddon>,
    /// Path to the official Classic Addon Manager's `managed_addons.json`
    /// (read-only). Overridable in tests.
    pub cam_managed_path: Option<PathBuf>,
    /// Verified newer Addon Manager binary offered by the configured self-update server.
    pub available_app_update: Option<AvailableUpdate>,
    /// User dismissed the top update banner for this session (Settings still shows it).
    pub app_update_dismissed: bool,
    /// Human-readable status of the last self-update check.
    pub app_update_status: String,
    /// When the last self-update check ran.
    pub last_app_update_check: Option<std::time::Instant>,
    /// Cached GitHub `README.md` contents keyed by `(repo, branch)`.
    pub readmes: HashMap<(String, String), ReadmeState>,
    /// Cached decoded README images keyed by resolved remote URL or local file path.
    pub images: HashMap<ImageSource, ImageState>,
    /// Raw host used for fetching GitHub READMEs (overridable in tests).
    pub github_raw_url: String,
    /// Web host used for direct GitHub repository zip installs (overridable in tests).
    pub github_web_url: String,
    /// Per-file sync opt-outs configured before installing an addon, keyed by addon id.
    pub pre_sync_disabled: HashMap<String, Vec<String>>,
    /// Unreviewed bundled `add-on-me.kdl` waiting for explicit user consent
    /// before anything in it is applied.
    pub pending_bundled: Option<PendingBundledConfig>,
    /// Compile-time baked self-update publisher keys (when non-empty, locked
    /// against `settings.kdl` tampering and UI key changes).
    pub baked_update_keys: Vec<String>,
    /// When catalogs were last refreshed (for the footer's "Last checked …" indicator).
    pub last_refreshed: Option<std::time::Instant>,
    /// Cached login-autostart status (queried on startup and updated when toggled,
    /// avoiding Windows Registry / disk checks on every UI refresh).
    pub(crate) autostart_enabled_cached: bool,
    /// When `Some(key)`, only parse README Markdown blocks for the card matching
    /// `key` (`"{source_url}|{id}"`), skipping collapsed cards during search/filter.
    /// `None` parses all cards (default for headless unit tests).
    pub expanded_key: Option<String>,
    /// Parsed Markdown block cache keyed by 64-bit hash of the source text.
    parsed_readmes: Mutex<HashMap<u64, Arc<Vec<markdown::Block>>>>,
    /// Cached `canonicalize()` results so `same_dir_cached` avoids repeated syscalls.
    canonical_dirs: Mutex<HashMap<PathBuf, PathBuf>>,
    /// Exact-match cache for Ed25519 signature checks (`source_url -> addon_id -> CachedTrust`)
    /// so UI redraws, search, and filtering don't re-run crypto on every frame.
    trust_cache: Mutex<HashMap<String, HashMap<String, CachedTrust>>>,
    /// Cached disk scan results keyed by `(install_dir, folder)` so rescans skip
    /// re-parsing unchanged `.lua` files with `full_moon`.
    pub(crate) detected_cache: Arc<Mutex<detected::ScanCache>>,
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
}

/// One line of the addon list, ready to display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The source whose section the row is in (install from here).
    pub source_url: String,
    pub id: String,
    pub name: String,
    pub alias: String,
    pub author: String,
    pub description: String,
    pub tags: Vec<String>,
    pub keywords: Vec<String>,
    /// Optional warning message shown as a badge and a callout in Details.
    pub warning: String,
    /// True when this addon is a shared library.
    pub library: bool,
    /// Decoded addon icon (when loaded).
    pub icon: Option<Arc<DecodedImage>>,
    /// Resolved icon source (for background loading).
    pub icon_source: Option<ImageSource>,
    /// Installed version, or "old → new" when an update is waiting.
    pub version: String,
    /// "Up to date", "Update available", …; empty when not installed.
    pub status: String,
    pub tone: Tone,
    /// Shown as an extra warning badge: the release isn't signed.
    pub unsigned: bool,
    /// True when the server gates this addon behind Discord auth / roles.
    pub restricted: bool,
    /// True when installed on disk but disabled (omitted from `addons.txt`).
    pub disabled: bool,
    /// Display names of other installed addons that list this addon in `dependencies`.
    pub dependents: Vec<String>,
    /// Short extra facts: size, synced files, folder, or why it isn't trusted.
    pub note: String,
    /// Label of the main button ("Install", "Update", "Reinstall", "Replace"),
    /// or empty when there is nothing to install.
    pub action: String,
    pub installed: bool,
    /// Full path to this addon's installed folder on disk (empty when not installed).
    pub folder_path: String,
    /// Zip size in bytes (0 when the selected source doesn't list it).
    pub size: u64,
    /// Sorting metadata (downloads, rating, added_at).
    pub downloads: u64,
    pub like_percentage: Option<u8>,
    pub votes: u64,
    pub added_at: Option<String>,
    pub details: Details,
}

/// One file listed in an addon's [`Details`] panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetailFile {
    pub path: String,
    /// True when this file can be synced from the addon's server config.
    pub syncable: bool,
    /// True when syncing is currently enabled for this file.
    pub sync_enabled: bool,
    /// True when this file is a separately-signed `live=#true` data file.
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

/// What an addon's card shows when opened.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Details {
    pub long_description: String,
    /// Parsed Markdown blocks for the README / long description viewer.
    pub readme_blocks: Vec<ReadmeBlock>,
    /// Resolved image sources referenced by `readme_blocks` (for on-demand loading).
    pub readme_images: Vec<ImageSource>,
    /// True while a GitHub `README.md` fetch is in progress for this addon.
    pub readme_loading: bool,
    /// Where the displayed README came from (e.g. `"README.md · owner/name"` or `"Local README.md"`).
    pub readme_source: String,
    /// GitHub repository (`owner/name`) for on-demand `README.md` loading.
    pub readme_repo: String,
    /// GitHub branch (empty defaults to `main`).
    pub readme_branch: String,
    /// "Folder", "Source", "Author", "Repository", "Ko-fi", … with optional links.
    pub facts: Vec<FactItem>,
    /// For an installed addon: every file it put in the folder plus any
    /// configurable synced files. For one not installed: the files it offers to
    /// keep in sync.
    pub files: Vec<DetailFile>,
}

/// One line of the window's list.
// Most lines are addons, so boxing the big variant would save nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// A heading for one server's section.
    Source(SourceHeading),
    /// When sorting by tag: a heading for the addons with that tag.
    Tag { name: String, count: usize },
    Addon(Row),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceHeading {
    /// The section's key: the source's URL, [`LOCAL_SECTION`] or [`OTHER_SECTION`].
    pub key: String,
    pub name: String,
    /// The server's address ("" for the other sections).
    pub address: String,
    /// A line under the name: what went wrong, "not checked yet", or what
    /// the section holds.
    pub note: String,
    pub error: bool,
    /// Plain http:// (development mode only).
    pub insecure: bool,
    pub collapsed: bool,
    /// Addons in the section (after the search filter), and how many of
    /// them are installed.
    pub count: usize,
    pub installed: usize,
    /// True when the server advertises Discord authentication.
    pub auth_enabled: bool,
    /// True when the server requires Discord sign-in even to list addons.
    pub auth_required: bool,
    /// Signed-in Discord username for this source, or empty when signed out.
    pub auth_user: String,
    /// Auth verification status: `""`, `"ok"`, `"forbidden"`, or `"unavailable"`.
    pub auth_status: String,
    /// Optional detail message when `auth_status` is `"forbidden"` or `"unavailable"`.
    pub auth_message: String,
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
            auth_enabled: false,
            auth_required: false,
            auth_user: String::new(),
            auth_status: String::new(),
            auth_message: String::new(),
        }
    }
}

/// Sentinel sidebar key meaning "show all sources".
pub const ALL_SOURCES_KEY: &str = "__all__";
/// The section for installed addons whose source is no longer in the settings.
pub const OTHER_SECTION: &str = "";
/// The section for addons installed from zip files on this computer.
pub const LOCAL_SECTION: &str = "local";
/// The section for addons installed directly from GitHub repository URLs.
pub const GITHUB_SECTION: &str = "github";
/// The section for addons detected on disk (manual installs or official
/// Classic Addon Manager) that aren't already matched by a configured source.
pub const DETECTED_SECTION: &str = "detected";

/// One entry in the Addons page's left Sources sidebar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidebarSource {
    pub key: String,
    pub name: String,
    /// `"all"`, `"server"`, `"github"`, `"local"`, or `"other"`.
    pub kind: &'static str,
    pub initial: String,
    pub count: usize,
    pub updates: usize,
    /// Status dot tone: `""`, `"ok"`, `"auth"`, `"attention"`, or `"error"`.
    pub status_tone: &'static str,
    pub selected: bool,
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
    pub settings_path: String,
    pub install_dir: String,
    pub auto_detect_install_dir: bool,
    pub items: Vec<Item>,
    pub busy: bool,
    pub auto_update: bool,
    pub update_interval_minutes: u32,
    pub tray_notifications: bool,
    pub accent: String,
    pub renderer: Renderer,
    pub allow_http: bool,
    pub allow_unsigned: bool,
    pub sort: SortBy,
    pub descending: bool,
    pub installed_first: bool,
    pub view_mode: ViewMode,
    pub sidebar_open: bool,
    pub selected_source: String,
    pub sidebar_sources: Vec<SidebarSource>,
    pub filter: FilterBy,
    pub filter_counts: FilterCounts,
    pub shown_addon_count: usize,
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

/// Compares a listed signed release with the installed one. With release numbers on
/// both sides only a higher number counts as an update; without them
/// (development), any change of the files does. Live-signed synced data files
/// (`live=#true`) are tracked independently via `data_release` so frequent data
/// updates don't require bumping the main addon `release`.
pub fn compare(m: &ManagedAddon, info: &AddonInfo) -> Change {
    let static_differs = !m.sha256.eq_ignore_ascii_case(&info.sha256) || static_sync_out_of_date(m, info);
    let live_differs = live_sync_out_of_date(m, info);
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
        (Some(_), Some(_)) if static_differs => Change::ChangedWithoutNewRelease,
        (Some(_), Some(_)) => match (m.data_release, info.data_release) {
            (Some(hd), Some(od)) if od > hd => {
                if live_differs {
                    Change::Newer
                } else {
                    Change::Same
                }
            }
            (Some(hd), Some(od)) if od < hd => Change::Older,
            (Some(_), Some(_)) if live_differs => Change::ChangedWithoutNewRelease,
            (None, Some(_)) if live_differs => Change::Newer,
            _ if live_differs && !addon_shared::has_live_sync(info) => Change::ChangedWithoutNewRelease,
            _ if live_differs => Change::Newer,
            _ => Change::Same,
        },
        _ if static_differs || live_differs => Change::Newer,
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

/// Why an addon installed from a local zip needs reinstalling: the zip's
/// contents changed, or what the config beside it says did. `None` when the
/// installed copy matches. (Local zips have no release numbers.)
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
    /// Loads the settings file. If it cannot be read, starts from first-run
    /// settings after copying the unreadable file aside, and says so in the
    /// returned message.
    #[allow(dead_code)]
    pub fn open(settings_path: PathBuf) -> (App, Option<String>) {
        Self::open_with_bundled(settings_path, None)
    }

    /// Loads `settings_path` and checks for an optional bundled config file
    /// (typically `add-on-me.kdl` shipped beside the executable), then scans
    /// the addon folder synchronously.
    ///
    /// A valid unreviewed bundled config is **not** applied automatically: it
    /// is queued in [`App::pending_bundled`] so the UI can show a security
    /// warning and ask for explicit user consent first.
    #[allow(dead_code)]
    pub fn open_with_bundled(settings_path: PathBuf, bundled_path: Option<&Path>) -> (App, Option<String>) {
        Self::open_with_bundled_inner(settings_path, bundled_path, true)
    }

    /// Like [`App::open_with_bundled`], but defers the initial disk/Lua scan so
    /// the desktop GUI window can open immediately while `rescan_detected_async`
    /// runs on a background blocking thread.
    pub fn open_with_bundled_deferred(settings_path: PathBuf, bundled_path: Option<&Path>) -> (App, Option<String>) {
        Self::open_with_bundled_inner(settings_path, bundled_path, false)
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
                let msg = match std::fs::copy(&settings_path, &backup) {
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
                    bundled_warning = Some(format!(
                        "Ignored bundled config {}: {e:#}.",
                        path.display()
                    ));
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
            collapsed: HashSet::new(),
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
            readmes: HashMap::new(),
            images: HashMap::new(),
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
            detected_cache: Arc::default(),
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

    /// Applies the pending bundled config after explicit user consent and
    /// records its SHA-256 so the prompt does not repeat for the same file.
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

    /// Ignores the pending bundled config and records its SHA-256 so the
    /// prompt does not repeat unless the file changes.
    pub fn ignore_bundled_config(&mut self) -> Result<String> {
        let Some(pending) = self.pending_bundled.take() else {
            return Ok(String::new());
        };
        self.settings.mark_bundled_reviewed(&pending.sha256);
        self.save()?;
        Ok("Ignored bundled config.".into())
    }

    /// Handles the user's choice on the startup "Start at login?" prompt.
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

    /// Enables or disables starting at login from Settings.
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

    /// Saves a shareable KDL profile of sources, installed remote addons,
    /// disabled states, and per-file sync opt-outs to `path`.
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

    /// Extra remote hosts allowed for automatic addon icon and README image
    /// fetches (the hosts of configured sources plus `github_raw_url`).
    pub fn allowed_image_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        let mut push = |raw: &str| {
            if let Some(h) = markdown::host_from_url(raw) {
                if !hosts.iter().any(|x: &String| x.eq_ignore_ascii_case(&h)) {
                    hosts.push(h);
                }
            }
        };
        push(&self.github_raw_url);
        for src in &self.settings.sources {
            push(&src.url);
        }
        hosts
    }

    /// True when plain `http://` image fetches are allowed (dev mode or local test raw host).
    pub fn allow_http_images(&self) -> bool {
        self.settings.allow_http || self.github_raw_url.to_ascii_lowercase().starts_with("http://")
    }

    /// Scans `default_install_dir` for already-installed addons (manual installs
    /// and official `classic-addon-manager` installs) and their files on disk.
    pub fn is_pre_sync_disabled(&self, id: &str, target: &str) -> bool {
        self.pre_sync_disabled
            .get(id)
            .is_some_and(|list| list.iter().any(|t| t == target))
    }

    pub fn rescan_detected(&mut self) {
        self.detected = match &self.settings.default_install_dir {
            Some(dir) => {
                let mut cache = self.detected_cache.lock().unwrap();
                detected::scan_cached(dir, self.cam_managed_path.as_deref(), &mut cache)
            }
            None => Vec::new(),
        };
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

    /// Folds or unfolds a section of the list.
    pub fn toggle_section(&mut self, key: &str) {
        if !self.collapsed.remove(key) {
            self.collapsed.insert(key.to_string());
        }
    }

    /// Refuses anything but https:// (and plain http:// when development mode
    /// allows it).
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
            bail!(
                "{url} uses plain http://, which anyone on the network can read and change. \
                 Use an https:// address, or for development turn on Settings → Development → \
                 \"Allow plain http\"."
            );
        }
        Ok(())
    }

    /// Self-updates always require `https://`, except loopback (`127.0.0.1`,
    /// `localhost`, `::1`) when development mode enables `allow_http`.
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

    /// Effective pinned Ed25519 public key(s) used to verify app self-updates.
    /// Compiled-in keys always take precedence over `settings.kdl`.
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

    /// The current settings' copy of a source (its pinned key may have been
    /// updated since an addon was installed), or the recorded one.
    pub fn source_for(&self, recorded: &Source) -> Source {
        self.settings
            .sources
            .iter()
            .find(|s| s.url == recorded.url)
            .cloned()
            .unwrap_or_else(|| recorded.clone())
    }

    /// Whether a release from `source` may be installed. A signed source with a
    /// pinned key always needs a valid signature; a Classic catalog source is
    /// verified via HTTPS + published SHA-256; "allow unsigned" only lets in
    /// addons from signed sources that have no key at all.
    ///
    /// Uses an exact-match cache for Ed25519 verification so UI snapshots and
    /// filtering don't repeat curve math on unchanged manifests. Install/update
    /// operations call [`App::trust_uncached`] directly for defense-in-depth.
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
        {
            let cache = self.trust_cache.lock().unwrap();
            if let Some(hit) = cache.get(&source.url).and_then(|m| m.get(&info.id)) {
                if hit.source_key == key_text && hit.source_name == source.name && hit.info == *info {
                    return hit.trust.clone();
                }
            }
        }
        let computed = self.trust_uncached(source, info);
        let mut cache = self.trust_cache.lock().unwrap();
        let entry = cache.entry(source.url.clone()).or_default();
        if entry.len() > 2_048 {
            entry.clear();
        }
        entry.insert(
            info.id.clone(),
            CachedTrust {
                source_name: source.name.clone(),
                source_key: key_text.to_string(),
                info: info.clone(),
                trust: computed.clone(),
            },
        );
        computed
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
        let Some(key) = parse_public_key(key_text) else {
            return Trust::Rejected(format!("the publisher key saved for {} is unreadable", source.name));
        };
        match verify(info, &key) {
            Ok(()) if info.path.is_empty() => Trust::Rejected("not trusted: it has no folder (path)".into()),
            Ok(()) => {
                if addon_shared::has_live_sync(info) {
                    let Some(dk_text) = info.data_key.as_deref() else {
                        return Trust::Rejected(
                            "not trusted: live synced data has no publisher-approved data key".into(),
                        );
                    };
                    let Some(dk) = parse_public_key(dk_text) else {
                        return Trust::Rejected("not trusted: live data key is unreadable".into());
                    };
                    if let Err(problem) = addon_shared::verify_data(info, &dk) {
                        return Trust::Rejected(format!("not trusted: live data ({problem})"));
                    }
                }
                Trust::Signed
            }
            Err(SignatureProblem::Missing) => {
                Trust::Rejected(format!("not trusted: {} (and {} has a publisher key)", SignatureProblem::Missing, source.name))
            }
            Err(problem) => Trust::Rejected(format!("not trusted: {problem}")),
        }
    }

    /// Adds a source. For signed sources its publisher key is the one given, or
    /// else the one the server offers, pinned from now on. For Classic catalog
    /// sources no publisher key is used (downloads are verified over HTTPS with
    /// published SHA-256 checksums).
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
        self.settings.sources.push(Source { name, url, key, kind });
        self.save()?;
        Ok(message)
    }

    /// Forgets a source. Addons installed from it stay installed and still
    /// record where they came from.
    pub fn remove_source(&mut self, index: usize) -> Result<String> {
        if index >= self.settings.sources.len() {
            bail!("no source selected");
        }
        let removed = self.settings.sources.remove(index);
        self.remote.remove(&removed.url);
        self.trust_cache.lock().unwrap().remove(&removed.url);
        self.source_auth.remove(&removed.url);
        self.publish_status.remove(&removed.url);
        let _ = self.credentials.delete(&removed.url);
        if self.settings.selected_source.as_deref() == Some(removed.url.as_str()) {
            self.settings.selected_source = None;
        }
        self.save()?;
        Ok(format!("Removed the source {:?}.", removed.name))
    }

    /// Moves a configured source up (`delta < 0`) or down (`delta > 0`) in the
    /// source order (affecting both the Sources sidebar and All sources view).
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

    /// Renames a configured source in place, keeping its URL, pinned publisher
    /// key, and stored Discord credentials intact.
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

    /// Shows or hides the left Sources sidebar on the Addons page and saves the choice.
    pub fn set_sidebar_open(&mut self, open: bool) -> Result<()> {
        self.settings.sidebar_open = open;
        self.save()
    }

    /// Selects a source in the left Sources sidebar (`ALL_SOURCES_KEY` shows all sources).
    pub fn set_selected_source(&mut self, key: &str) -> Result<()> {
        let next = if key == ALL_SOURCES_KEY {
            None
        } else {
            Some(key.to_string())
        };
        if self.settings.selected_source == next {
            return Ok(());
        }
        self.settings.selected_source = next;
        self.save()
    }

    /// Signs out of Discord for `source_url` by deleting the stored bearer token.
    pub fn sign_out_source(&mut self, source_url: &str) -> Result<String> {
        self.credentials.delete(source_url)?;
        self.publish_status.remove(source_url);
        if let Some(info) = self.source_auth.get_mut(source_url) {
            info.user = None;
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
            format!("Addons will be updated automatically every {minutes} minutes.")
        } else {
            "Automatic updates are off.".into()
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

    /// Returns the last saved logical window `(width, height)`, falling back to defaults.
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

    /// Saves the logical window `(width, height)` when it changed.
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
        let color = normalize_color(text)
            .ok_or_else(|| anyhow!("{:?} is not a colour; use the form #60cdff", text.trim()))?;
        self.settings.accent = color.clone();
        self.save()?;
        Ok(format!("Accent colour set to {color}."))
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
        self.save()?;
        Ok(match (allow_http, allow_unsigned) {
            (false, false) => "Development mode is off: https and signed addons are required.".into(),
            (true, false) => "Plain http is allowed (development only).".into(),
            (false, true) => "Unsigned addons are allowed (development only).".into(),
            (true, true) => "Plain http and unsigned addons are allowed (development only).".into(),
        })
    }

    /// True when automatic updates are on and the interval has passed.
    pub fn auto_update_due(&self) -> bool {
        let interval = std::time::Duration::from_secs(self.settings.update_interval_minutes as u64 * 60);
        self.settings.auto_update && self.last_check.is_none_or(|t| t.elapsed() >= interval)
    }

    /// True if the user has at least one addon installed from a Classic catalog
    /// source (either managed by us from `source_url` or tracked on disk by the
    /// official Classic Addon Manager).
    pub(crate) fn has_installed_from_classic_source(&self, source_url: &str) -> bool {
        self.settings.addons.iter().any(|m| m.source.url == source_url)
            || self
                .detected
                .iter()
                .any(|d| matches!(d.origin, DetectedOrigin::ClassicManager(_)))
    }

    /// True when `source` is due to be polled by an automatic background timer.
    ///
    /// Respects:
    /// - active `Retry-After` backoff for the source's origin
    /// - skipping Classic catalogs when already fetched once and no addons are
    ///   installed from them
    /// - a 6-hour minimum background floor for Classic catalogs (+ session jitter)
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

    /// True when an automatic background update pass has at least one source or
    /// local zip due to be checked.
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

    /// True when automatic app self-update checks are enabled, a server+key are
    /// configured, the origin is not in `Retry-After` backoff, and the polite
    /// minimum check interval has elapsed.
    pub fn app_update_check_due_with(&self, api: &Api) -> bool {
        let su = &self.settings.self_update;
        let Some(ref target) = su.url else {
            return false;
        };
        if !su.enabled || self.effective_self_update_keys().is_empty() {
            return false;
        }
        let is_github = addon_shared::is_valid_github_repo(target);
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
        self.last_app_update_check
            .is_none_or(|t| t.elapsed() >= min_interval)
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

    /// Names of other currently installed addons (managed or detected) that
    /// list `id` or `folder` in their `dependencies`.
    pub fn installed_dependents(&self, id: &str, folder: &str) -> Vec<String> {
        let matches = |dep: &str| {
            (!folder.is_empty() && dep.eq_ignore_ascii_case(folder))
                || (!id.is_empty() && dep.eq_ignore_ascii_case(id))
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
    /// Returns the display string for `default_install_dir` without building a full snapshot.
    pub fn install_dir_display(&self) -> String {
        self.settings
            .default_install_dir
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_default()
    }

    /// Records which addon card is currently expanded in the GUI so collapsed
    /// cards skip Markdown parsing during rapid search/filter refreshes.
    pub fn set_expanded_key(&mut self, key: String) {
        self.expanded_key = Some(key);
    }

    /// Collects `(owned_files, owned_paths)` for all managed addons other than
    /// `exclude_id` installed in the same directory as `dest`.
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

    /// Compares two directory paths using a small in-memory `canonicalize()` cache
    /// so repeated calls during UI refresh don't hit the filesystem in tight loops.
    pub(crate) fn same_dir_cached(&self, a: &Path, b: &Path) -> bool {
        if a == b {
            return true;
        }
        let mut cache = self.canonical_dirs.lock().unwrap();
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

    /// Parses `md` into Markdown blocks, caching by 64-bit content hash so
    /// re-rendering an expanded card or reopening it never re-parses the same text.
    pub(crate) fn cached_markdown_blocks(&self, md: &str) -> Arc<Vec<markdown::Block>> {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        md.hash(&mut hasher);
        let key = hasher.finish();
        if let Some(hit) = self.parsed_readmes.lock().unwrap().get(&key) {
            return hit.clone();
        }
        let parsed = Arc::new(markdown::parse(md));
        let mut cache = self.parsed_readmes.lock().unwrap();
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert(key, parsed.clone());
        parsed
    }

    /// Keeps a source's addon list (or why it couldn't be had) for display.
    pub(crate) fn store_remote(&mut self, url: &str, result: Result<Vec<RemoteAddon>, String>) {
        self.source_last_fetched
            .insert(url.to_string(), std::time::Instant::now());
        self.trust_cache.lock().unwrap().remove(url);
        if self.source_by_url(url).is_some() {
            self.remote.insert(url.to_string(), result);
        }
    }

    /// Updates cached Discord auth metadata for `source`, dropping the saved
    /// bearer token ONLY when the server explicitly rejected it as unauthorized
    /// (never on a transient `unavailable` outage or `forbidden` role check).
    pub(crate) fn apply_auth_info(&mut self, source: &Source, auth_info: Option<addon_shared::AuthInfo>) {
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
