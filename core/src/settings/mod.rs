//! KDL-backed user settings, bundled config, and shareable addon profiles.

mod bundled;
mod detect;
mod kdl_codec;
mod profile;
#[cfg(test)]
mod tests;

pub(crate) use addon_shared::kdl_quote as kdl_string;
pub use bundled::{
    bundled_config_path, BundledConfig, BUNDLED_CONFIG_FILE, MAX_BUNDLED_CONFIG_BYTES, MAX_BUNDLED_WELCOME_CHARS,
};
pub use detect::{default_path, detect_aac_addon_dir, suggested_install_dir};
#[cfg(any(target_os = "linux", test))]
pub use detect::{detect_aac_addon_dir_linux, LINUX_AAC_DOCS_SUBPATH};
#[cfg(any(windows, test))]
pub use detect::{detect_aac_addon_dir_windows, pick_highest_install};
pub(crate) use kdl_codec::{kdl_bool, source_line};
pub use profile::{AddonProfile, ProfileAddon, MAX_PROFILE_BYTES};

use std::path::{Path, PathBuf};

/// Remote addon source protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceKind {
    /// Standard `addon-server` with pinned Ed25519 signatures.
    #[default]
    Signed,
    /// `classic-addon-manager` catalog API (HTTPS + published SHA-256).
    Classic,
}

impl SourceKind {
    pub fn key(self) -> &'static str {
        match self {
            SourceKind::Signed => "signed",
            SourceKind::Classic => "classic",
        }
    }

    fn from_key(key: &str) -> Option<SourceKind> {
        match key {
            "signed" => Some(SourceKind::Signed),
            "classic" => Some(SourceKind::Classic),
            _ => None,
        }
    }
}

/// A remote or local addon source.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Source {
    pub name: String,
    /// Base URL without trailing slash (or `file://` + path for local zips).
    pub url: String,
    /// Pinned Ed25519 publisher key (`ed25519:…`), or `None` for Classic/dev sources.
    pub key: Option<String>,
    pub kind: SourceKind,
    /// When true, background update checks automatically install newer addon releases without prompting.
    pub auto_update: bool,
}

impl Source {
    pub fn local(path: &Path) -> Source {
        Source {
            name: "This computer".into(),
            url: format!("file://{}", path.display()),
            ..Source::default()
        }
    }

    pub fn local_path(&self) -> Option<PathBuf> {
        self.url.strip_prefix("file://").map(PathBuf::from)
    }

    pub fn github(canonical_url: String) -> Source {
        Source {
            name: "GitHub".into(),
            url: canonical_url,
            ..Source::default()
        }
    }

    pub fn is_github_direct(&self) -> bool {
        self.name == "GitHub" && self.key.is_none() && self.url.starts_with("https://github.com/")
    }
}

/// An addon installed and tracked by this manager.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManagedAddon {
    pub id: String,
    pub name: String,
    pub alias: String,
    pub description: String,
    pub long_description: String,
    pub version: String,
    pub release: Option<u64>,
    /// Live-data release number for `live=#true` synced files.
    pub data_release: Option<u64>,
    pub published_at: Option<String>,
    pub added_at: Option<String>,
    pub commit: Option<String>,
    /// Addon folder inside `install_dir` (empty if unknown).
    pub path: String,
    pub tags: Vec<String>,
    pub keywords: Vec<String>,
    pub dependencies: Vec<String>,
    pub author: String,
    pub repo: String,
    pub branch: String,
    pub icon: Option<String>,
    pub warning: Option<String>,
    pub library: bool,
    pub kofi: Option<String>,
    pub downloads: Option<u64>,
    pub like_percentage: Option<u8>,
    pub votes: Option<u64>,
    /// Files remain on disk; omitted from `addons.txt`.
    pub disabled: bool,
    pub sha256: String,
    pub source: Source,
    pub install_dir: PathBuf,
    /// Installed files relative to `install_dir` (`/`-separated).
    pub files: Vec<String>,
    /// Synced files with their last-written SHA-256.
    pub synced: Vec<SyncedFile>,
    /// Synced-file targets opted out by the user.
    pub sync_disabled: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedFile {
    pub target: String,
    pub sha256: String,
}

impl ManagedAddon {
    pub fn all_files(&self) -> impl Iterator<Item = &String> {
        self.files.iter().chain(self.synced.iter().map(|s| &s.target))
    }

    pub fn is_sync_disabled(&self, target: &str) -> bool {
        self.sync_disabled.iter().any(|t| t.eq_ignore_ascii_case(target))
    }

    pub fn set_sync_disabled(&mut self, target: &str, disabled: bool) {
        if disabled {
            if !self.is_sync_disabled(target) {
                self.sync_disabled.push(target.to_string());
                self.sync_disabled.sort();
            }
        } else {
            self.sync_disabled.retain(|t| !t.eq_ignore_ascii_case(target));
        }
    }

    /// Builds a new [`ManagedAddon`] populated with metadata from `info` (leaving version, release, and sha256 unset until committed).
    pub fn from_info(
        info: &addon_shared::AddonInfo,
        source: Source,
        install_dir: PathBuf,
        files: Vec<String>,
        synced: Vec<SyncedFile>,
    ) -> Self {
        let mut addon = ManagedAddon {
            id: info.id.clone(),
            path: info.path.clone(),
            source,
            install_dir,
            files,
            synced,
            ..ManagedAddon::default()
        };
        addon.apply_metadata(info);
        addon
    }

    /// Copies catalog/config metadata from `info` (preserving release, sha256, source, path, files).
    pub fn apply_metadata(&mut self, info: &addon_shared::AddonInfo) {
        self.name = info.name.clone();
        self.alias = info.alias.clone();
        self.description = info.description.clone();
        self.long_description = info.long_description.clone();
        self.tags = info.tags.clone();
        self.keywords = info.keywords.clone();
        self.dependencies = info.dependencies.clone();
        self.author = info.author.clone();
        self.repo = info.repo.clone();
        self.branch = info.branch.clone();
        self.icon = info.icon.clone();
        self.warning = info.warning.clone();
        self.library = info.library;
        self.kofi = info.kofi.clone();
        self.added_at = info.added_at.clone();
        self.downloads = info.downloads;
        self.like_percentage = info.like_percentage;
        self.votes = info.votes;
    }

    pub fn metadata_matches(&self, info: &addon_shared::AddonInfo) -> bool {
        self.name == info.name
            && self.alias == info.alias
            && self.version == info.version
            && self.description == info.description
            && self.long_description == info.long_description
            && self.tags == info.tags
            && self.keywords == info.keywords
            && self.dependencies == info.dependencies
            && self.author == info.author
            && self.repo == info.repo
            && self.branch == info.branch
            && self.icon == info.icon
            && self.warning == info.warning
            && self.library == info.library
            && self.kofi == info.kofi
            && self.added_at == info.added_at
            && self.published_at == info.published_at
            && self.commit == info.commit
            && self.downloads == info.downloads
            && self.like_percentage == info.like_percentage
            && self.votes == info.votes
            && self.path == info.path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfUpdateSettings {
    pub enabled: bool,
    pub url: Option<String>,
    pub key: Option<String>,
    /// Highest installed client release number (anti-rollback floor).
    pub min_release: u64,
}

impl Default for SelfUpdateSettings {
    fn default() -> Self {
        SelfUpdateSettings {
            enabled: true,
            url: None,
            key: None,
            min_release: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub default_install_dir: Option<PathBuf>,
    pub auto_detect_install_dir: bool,
    pub autostart_prompted: bool,
    pub auto_update: bool,
    pub update_interval_minutes: u32,
    pub tray_notifications: bool,
    pub self_update: SelfUpdateSettings,
    pub accent: String,
    pub theme: ThemePreset,
    pub custom_theme: CustomThemeColors,
    pub renderer: Renderer,
    pub window_width: Option<u32>,
    pub window_height: Option<u32>,
    pub sort: SortBy,
    pub descending: bool,
    pub installed_first: bool,
    pub view_mode: ViewMode,
    pub sidebar_open: bool,
    pub selected_source: Option<String>,
    pub allow_http: bool,
    pub allow_unsigned: bool,
    /// Optional non-blocking Lua validator checked against ArcheAge Classic's `api.lua`.
    pub check_aac_api: bool,
    /// Optional custom/updated `api.lua` file path (uses bundled snapshot when `None`).
    pub aac_api_spec_path: Option<PathBuf>,
    /// Extra PEM CA certificate to trust for HTTPS.
    pub trusted_certificate: Option<PathBuf>,
    pub sources: Vec<Source>,
    /// Bundled source URLs already seeded once (prevents re-adding user-removed sources).
    pub seeded_sources: Vec<String>,
    /// SHA-256 digests of already-reviewed bundled `add-on-me.kdl` files.
    pub reviewed_bundled_configs: Vec<String>,
    pub addons: Vec<ManagedAddon>,
}

pub const DEFAULT_INTERVAL_MINUTES: u32 = 30;
pub const MIN_INTERVAL_MINUTES: u32 = 1;
pub const MAX_INTERVAL_MINUTES: u32 = 7 * 24 * 60;
pub const DEFAULT_ACCENT: &str = "#ff7eb6";
pub const DEFAULT_WINDOW_WIDTH: u32 = 1120;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 660;
pub const MIN_WINDOW_WIDTH: u32 = 640;
pub const MIN_WINDOW_HEIGHT: u32 = 420;
pub const MAX_WINDOW_WIDTH: u32 = 7680;
pub const MAX_WINDOW_HEIGHT: u32 = 4320;

/// Built-in colour theme presets (or `Custom` when individual palette slots are overridden).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemePreset {
    #[default]
    Dark,
    Midnight,
    Light,
    HighContrast,
    Nord,
    Catppuccin,
    Rose,
    Custom,
}

impl ThemePreset {
    pub fn key(self) -> &'static str {
        match self {
            ThemePreset::Dark => "dark",
            ThemePreset::Midnight => "midnight",
            ThemePreset::Light => "light",
            ThemePreset::HighContrast => "high-contrast",
            ThemePreset::Nord => "nord",
            ThemePreset::Catppuccin => "catppuccin",
            ThemePreset::Rose => "rose",
            ThemePreset::Custom => "custom",
        }
    }

    pub fn from_key(key: &str) -> Option<ThemePreset> {
        match key.trim().to_ascii_lowercase().as_str() {
            "dark" => Some(ThemePreset::Dark),
            "midnight" => Some(ThemePreset::Midnight),
            "light" => Some(ThemePreset::Light),
            "high-contrast" | "high_contrast" => Some(ThemePreset::HighContrast),
            "nord" => Some(ThemePreset::Nord),
            "catppuccin" => Some(ThemePreset::Catppuccin),
            "rose" | "rose-pine" | "rose_pine" => Some(ThemePreset::Rose),
            "custom" => Some(ThemePreset::Custom),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ThemePreset::Dark => "Dark",
            ThemePreset::Midnight => "Midnight",
            ThemePreset::Light => "Light",
            ThemePreset::HighContrast => "High contrast",
            ThemePreset::Nord => "Nord",
            ThemePreset::Catppuccin => "Catppuccin",
            ThemePreset::Rose => "Rosé Pine",
            ThemePreset::Custom => "Custom",
        }
    }

    /// Base `(window, bar, card, text)` `#rrggbb` hexes for this theme preset.
    pub fn base_hexes(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            ThemePreset::Dark | ThemePreset::Custom => ("#17171a", "#1f1f23", "#232328", "#f2f2f3"),
            ThemePreset::Midnight => ("#0f131a", "#151b26", "#1c2433", "#eef2ff"),
            ThemePreset::Light => ("#f4f5f7", "#ffffff", "#ffffff", "#18181b"),
            ThemePreset::HighContrast => ("#000000", "#0a0a0c", "#121216", "#ffffff"),
            ThemePreset::Nord => ("#242933", "#2e3440", "#3b4252", "#eceff4"),
            ThemePreset::Catppuccin => ("#181825", "#1e1e2e", "#313244", "#cdd6f4"),
            ThemePreset::Rose => ("#191724", "#1f1d2e", "#26233a", "#e0def4"),
        }
    }
}

/// Optional per-slot `#rrggbb` overrides layered on top of the base theme palette.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CustomThemeColors {
    pub window: Option<String>,
    pub bar: Option<String>,
    pub card: Option<String>,
    pub text: Option<String>,
}

impl CustomThemeColors {
    pub fn is_empty(&self) -> bool {
        self.window.is_none() && self.bar.is_none() && self.card.is_none() && self.text.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Renderer {
    Software,
    #[default]
    OpenGl,
}

impl Renderer {
    pub fn key(self) -> &'static str {
        match self {
            Renderer::Software => "software",
            Renderer::OpenGl => "opengl",
        }
    }

    fn from_key(key: &str) -> Option<Renderer> {
        [Renderer::Software, Renderer::OpenGl]
            .into_iter()
            .find(|r| r.key() == key)
    }
}

/// How the addon list is laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewMode {
    #[default]
    List,
    Grid,
}

impl ViewMode {
    pub fn key(self) -> &'static str {
        match self {
            ViewMode::List => "list",
            ViewMode::Grid => "grid",
        }
    }

    fn from_key(key: &str) -> Option<ViewMode> {
        match key {
            "list" => Some(ViewMode::List),
            "grid" => Some(ViewMode::Grid),
            _ => None,
        }
    }
}

/// What the addon list is sorted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortBy {
    #[default]
    Name,
    Tag,
    Status,
    Size,
    Downloads,
    Rating,
    Updated,
    Added,
}

impl SortBy {
    pub const ALL: [SortBy; 8] = [
        SortBy::Name,
        SortBy::Tag,
        SortBy::Status,
        SortBy::Size,
        SortBy::Downloads,
        SortBy::Rating,
        SortBy::Updated,
        SortBy::Added,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SortBy::Name => "Name",
            SortBy::Tag => "Tag groups",
            SortBy::Status => "Status",
            SortBy::Size => "Size",
            SortBy::Downloads => "Downloads",
            SortBy::Rating => "Rating",
            SortBy::Updated => "Recently updated",
            SortBy::Added => "Recently added",
        }
    }

    fn key(self) -> &'static str {
        match self {
            SortBy::Name => "name",
            SortBy::Tag => "tag",
            SortBy::Status => "status",
            SortBy::Size => "size",
            SortBy::Downloads => "downloads",
            SortBy::Rating => "rating",
            SortBy::Updated => "updated",
            SortBy::Added => "added",
        }
    }

    fn from_key(key: &str) -> Option<SortBy> {
        SortBy::ALL.into_iter().find(|s| s.key() == key)
    }
}

/// Accepts `#rgb` or `#rrggbb` (any case) and returns `#rrggbb` in lower case.
pub fn normalize_color(text: &str) -> Option<String> {
    let hex = text.trim().strip_prefix('#').unwrap_or(text.trim());
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        6 => Some(format!("#{}", hex.to_ascii_lowercase())),
        3 => Some(format!(
            "#{}",
            hex.chars()
                .flat_map(|c| [c, c])
                .collect::<String>()
                .to_ascii_lowercase()
        )),
        _ => None,
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            default_install_dir: None,
            auto_detect_install_dir: true,
            autostart_prompted: false,
            auto_update: true,
            update_interval_minutes: DEFAULT_INTERVAL_MINUTES,
            tray_notifications: true,
            self_update: SelfUpdateSettings::default(),
            accent: DEFAULT_ACCENT.into(),
            theme: ThemePreset::Dark,
            custom_theme: CustomThemeColors::default(),
            renderer: Renderer::OpenGl,
            window_width: None,
            window_height: None,
            sort: SortBy::Name,
            descending: false,
            installed_first: true,
            view_mode: ViewMode::List,
            sidebar_open: true,
            selected_source: None,
            allow_http: false,
            allow_unsigned: false,
            check_aac_api: false,
            aac_api_spec_path: None,
            trusted_certificate: None,
            sources: Vec::new(),
            seeded_sources: Vec::new(),
            reviewed_bundled_configs: Vec::new(),
            addons: Vec::new(),
        }
    }
}

/// The default ArcheAge Classic catalog source (`https://aac.gaijin.dev`).
pub fn default_classic_source() -> Source {
    Source {
        name: "ArcheAge Classic".into(),
        url: crate::api::CLASSIC_CATALOG_URL.into(),
        kind: SourceKind::Classic,
        ..Source::default()
    }
}

impl Settings {
    pub fn first_run() -> Self {
        Settings {
            default_install_dir: suggested_install_dir(),
            auto_detect_install_dir: true,
            self_update: SelfUpdateSettings {
                enabled: true,
                url: crate::self_update::baked_update_url(),
                key: crate::self_update::baked_update_key(),
                min_release: crate::self_update::baked_release(),
            },
            sources: vec![default_classic_source()],
            ..Settings::default()
        }
    }

    pub fn addon(&self, id: &str) -> Option<&ManagedAddon> {
        self.addons.iter().find(|a| a.id == id)
    }

    /// Adds the addon, replacing any earlier entry with the same id.
    pub fn upsert_addon(&mut self, addon: ManagedAddon) {
        match self.addons.iter_mut().find(|a| a.id == addon.id) {
            Some(slot) => *slot = addon,
            None => self.addons.push(addon),
        }
        self.addons.sort_by(|a, b| a.id.cmp(&b.id));
    }

    pub fn remove_addon(&mut self, id: &str) {
        self.addons.retain(|a| a.id != id);
    }
}
