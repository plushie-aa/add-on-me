//! Public and crate-internal data types, enums, and section keys for [`super::App`].

use std::{collections::HashMap, path::PathBuf, sync::Arc};

use crate::{
    markdown::{DecodedImage, ImageSource},
    settings::{CustomThemeColors, Renderer, SortBy, Source, ThemePreset, ViewMode},
};

use super::cache::ReadmeBlock;

pub const DASHBOARD_KEY: &str = "__dashboard__";
pub const ALL_SOURCES_KEY: &str = "__all__";
pub const OTHER_SECTION: &str = "";
pub const LOCAL_SECTION: &str = "local";
pub const GITHUB_SECTION: &str = "github";
pub const DETECTED_SECTION: &str = "detected";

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

/// A validated bundled `add-on-me.kdl` held until the user clicks Apply or Ignore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBundledConfig {
    pub path: PathBuf,
    pub sha256: String,
    pub config: crate::settings::BundledConfig,
    pub is_first_run: bool,
    pub items: Vec<String>,
}

/// One structured server entry inside [`BundledPrompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledServerEntry {
    pub name: String,
    pub url: String,
    pub key: String,
    pub key_short: String,
    pub auto_update: bool,
    pub require_discord: bool,
}

/// UI-facing summary of [`PendingBundledConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledPrompt {
    pub path: String,
    pub filename: String,
    pub welcome: String,
    pub servers: Vec<BundledServerEntry>,
    pub preferences: Vec<String>,
    pub items: Vec<String>,
    pub install_dir: String,
    pub install_dir_detected: bool,
    pub show_autostart_option: bool,
}

/// Guided Discord sign-in onboarding prompt for a bundled config source requiring Discord auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledDiscordPrompt {
    pub source_url: String,
    pub source_name: String,
    pub step: usize,
    pub total: usize,
    pub auth_user: String,
    /// `""`, `"forbidden"`, or `"unavailable"`.
    pub auth_status: String,
    pub auth_message: String,
    pub initial: String,
    pub icon: Option<Arc<DecodedImage>>,
    pub icon_source: Option<ImageSource>,
}

/// Dismissible starter banner on a newly onboarded bundled server offering one-click install of its addons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledInstallBanner {
    pub source_url: String,
    pub source_name: String,
    pub count: usize,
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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
    pub published_at: Option<String>,
    pub added_at: Option<String>,
    pub details: Details,
}

/// One highlight card in the catalog's collapsible "New & Popular" discovery shelf.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveryItem {
    pub source_url: String,
    pub id: String,
    pub name: String,
    pub author: String,
    pub description: String,
    pub badge: String,
    /// `"accent"` for Updated/New highlights, `"ok"` or `"muted"` for Popular metrics.
    pub badge_tone: &'static str,
    pub has_rating: bool,
    pub icon: Option<Arc<DecodedImage>>,
    pub icon_source: Option<ImageSource>,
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
            ..SourceHeading::default()
        }
    }
}

/// One entry in the Addons page's left Sources sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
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
    pub top_tags: Vec<(String, usize)>,
    pub discovery_items: Vec<DiscoveryItem>,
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
    pub bundled_discord_prompt: Option<BundledDiscordPrompt>,
    pub bundled_install_banner: Option<BundledInstallBanner>,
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
