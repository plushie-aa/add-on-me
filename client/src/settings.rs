//! User settings, kept in a KDL file.
//!
//! The file looks like this:
//!
//! ```kdl
//! // Folder that new addons are unpacked into.
//! default-install-dir "/home/me/Games/MyGame/AddOns"
//!
//! // Check every 30 minutes (and at start) for new versions and changed
//! // synced files, and install them.
//! auto-update #true interval-minutes=30
//!
//! // Accent colour of the window.
//! appearance accent="#60cdff" renderer="software"
//!
//! // How the addon list is ordered: sort is name, tag, status or size.
//! list sort="name" order="ascending" installed-first=#true
//!
//! // Development switches: allow plain http:// sources and unsigned addons.
//! development allow-http=#false allow-unsigned=#false
//!
//! // Optional: an extra certificate authority to trust for https, for
//! // servers with a self-made certificate.
//! trusted-certificate "/home/me/my-ca.pem"
//!
//! // Servers to get addons from, with the publisher key their releases must
//! // be signed with.
//! source "Main" url="https://addons.example.org" key="ed25519:…"
//!
//! // One node per addon this manager installed.
//! addon "cool-addon" {
//!     name "Cool Addon"
//!     alias "CA"
//!     description "Makes things cooler."
//!     version "1.2.0"
//!     release 7
//!     path "CoolAddon"
//!     tags "ui" "combat"
//!     sha256 "9f86d08…"
//!     source "Main" url="https://addons.example.org" key="ed25519:…"
//!     install-dir "/home/me/Games/MyGame/AddOns"
//!     files {
//!         file "CoolAddon/init.lua"
//!         file "CoolAddon/README.txt"
//!     }
//!     synced {
//!         file "CoolAddon/news.txt" sha256="2c26b46…"
//!     }
//! }
//! ```
//!
//! `files` lists every file the addon's zip put into `install-dir` (paths
//! relative to it), and `synced` the extra files its config asked to keep in
//! sync with the server. That is what lets the manager update and remove the
//! addon without touching anything else in the folder.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use kdl::{KdlDocument, KdlNode};

/// What protocol a remote addon source speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceKind {
    /// Standard `addon-server`: signed releases checked against a pinned Ed25519 key.
    #[default]
    Signed,
    /// `classic-addon-manager` catalog API (e.g. `https://aac.gaijin.dev`):
    /// unsigned catalog verified over HTTPS + published SHA-256/size.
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

/// A server addons can be downloaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    /// Base URL, e.g. `https://addons.example.org` (no trailing slash). For
    /// an addon installed from a zip on this computer: `file://` + its path.
    pub url: String,
    /// The publisher's public key (`ed25519:…`) that releases from this
    /// source must be signed with; `None` for Classic catalog sources or
    /// development sources.
    pub key: Option<String>,
    /// Server protocol (`Signed` by default).
    pub kind: SourceKind,
}

impl Source {
    /// The source of an addon installed from the local zip at `path`.
    pub fn local(path: &Path) -> Source {
        Source {
            name: "This computer".into(),
            url: format!("file://{}", path.display()),
            key: None,
            kind: SourceKind::Signed,
        }
    }

    /// The zip's path, if this is a local-file source.
    pub fn local_path(&self) -> Option<PathBuf> {
        self.url.strip_prefix("file://").map(PathBuf::from)
    }

    /// The source of an addon installed directly from a GitHub repository URL.
    pub fn github(canonical_url: String) -> Source {
        Source {
            name: "GitHub".into(),
            url: canonical_url,
            key: None,
            kind: SourceKind::Signed,
        }
    }

    /// True when this addon was installed directly from a GitHub repository URL
    /// (rather than via a configured addon server or catalog).
    pub fn is_github_direct(&self) -> bool {
        self.name == "GitHub" && self.key.is_none() && self.url.starts_with("https://github.com/")
    }
}

/// An addon this manager installed and is responsible for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedAddon {
    pub id: String,
    pub name: String,
    pub alias: String,
    pub description: String,
    pub long_description: String,
    pub version: String,
    /// The publisher's release number, if the release had one.
    pub release: Option<u64>,
    /// The live-data release number last installed for `live=#true` synced files.
    pub data_release: Option<u64>,
    /// ISO-8601 publish timestamp from a release or config, if any.
    pub published_at: Option<String>,
    /// ISO-8601 timestamp when the addon was added to a catalog, if any.
    pub added_at: Option<String>,
    /// Git commit SHA of the installed release, if any.
    pub commit: Option<String>,
    /// The addon's own folder inside `install_dir` (empty if unknown).
    pub path: String,
    pub tags: Vec<String>,
    /// Extra search keywords.
    pub keywords: Vec<String>,
    /// Addon folder names this addon depends on (for load-order sorting).
    pub dependencies: Vec<String>,
    /// Addon author name; may be empty.
    pub author: String,
    /// GitHub repository (`owner/name`); may be empty.
    pub repo: String,
    /// Git branch for `repo` (empty defaults to `main`).
    pub branch: String,
    /// Icon URL or relative path, if any.
    pub icon: Option<String>,
    /// Optional warning text.
    pub warning: Option<String>,
    /// True when this addon is a shared library.
    pub library: bool,
    /// Optional Ko-fi username or URL.
    pub kofi: Option<String>,
    /// Reported total downloads, if any.
    pub downloads: Option<u64>,
    /// Reported positive rating percentage (0..=100), if any.
    pub like_percentage: Option<u8>,
    /// Reported total rating votes, if any.
    pub votes: Option<u64>,
    /// True when the user disabled this addon (files stay on disk, omitted from `addons.txt`).
    pub disabled: bool,
    /// SHA-256 of the zip it was installed from; compared with the server's to
    /// spot updates.
    pub sha256: String,
    /// The server it was downloaded from, as it was named at the time.
    pub source: Source,
    /// Folder it was unpacked into.
    pub install_dir: PathBuf,
    /// Files it put there, relative to `install_dir`, with `/` separators.
    pub files: Vec<String>,
    /// Files kept in sync with the server (see the addon's config), with the
    /// SHA-256 they had when last written.
    pub synced: Vec<SyncedFile>,
    /// Synced-file target paths (relative to `install_dir`) the user chose NOT
    /// to sync from the server.
    pub sync_disabled: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedFile {
    /// Relative to the addon's `install_dir`, `/`-separated.
    pub target: String,
    pub sha256: String,
}

impl ManagedAddon {
    /// Every file this addon owns in its folder: unpacked and synced.
    pub fn all_files(&self) -> impl Iterator<Item = &String> {
        self.files.iter().chain(self.synced.iter().map(|s| &s.target))
    }

    pub fn is_sync_disabled(&self, target: &str) -> bool {
        self.sync_disabled.iter().any(|t| t == target)
    }

    pub fn set_sync_disabled(&mut self, target: &str, disabled: bool) {
        if disabled {
            if !self.is_sync_disabled(target) {
                self.sync_disabled.push(target.to_string());
                self.sync_disabled.sort();
            }
        } else {
            self.sync_disabled.retain(|t| t != target);
        }
    }

    /// Copies catalog/config metadata from `info` onto this record (leaving
    /// version, release, published_at, commit, sha256, source, path and files intact).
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

    /// True when all display/config metadata fields match `info` (excluding
    /// `sha256`, `release`, `data_release`, `source`, `files`, and `synced`).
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

/// Self-update settings for the Addon Manager binary itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfUpdateSettings {
    /// Automatically check the configured `addon-server` for signed app updates.
    pub enabled: bool,
    /// Base URL of the `addon-server` serving `/api/client/release` (no trailing slash).
    pub url: Option<String>,
    /// Pinned Ed25519 publisher public key (`ed25519:…`) required to verify app releases.
    pub key: Option<String>,
    /// Highest client release number installed so far (prevents rollbacks).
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
    /// Where newly installed addons are unpacked.
    pub default_install_dir: Option<PathBuf>,
    /// Auto-detect the ArcheAge Classic addon folder at startup (Windows
    /// `C:\AAClassic*\Documents\Addon` or Linux Steam/Proton path).
    pub auto_detect_install_dir: bool,
    /// True once the user has answered the startup "Start at login?" prompt
    /// (or toggled the setting manually).
    pub autostart_prompted: bool,
    /// Install new versions and synced files without being asked.
    pub auto_update: bool,
    /// How often to check when `auto_update` is on.
    pub update_interval_minutes: u32,
    /// Show OS tray/desktop notifications when background checks find or apply updates.
    pub tray_notifications: bool,
    /// Signed self-updates for the Addon Manager binary itself.
    pub self_update: SelfUpdateSettings,
    /// Window accent colour, `#rrggbb`.
    pub accent: String,
    /// How the window is drawn (read when the app starts).
    pub renderer: Renderer,
    /// Last saved logical window width in pixels (restored on next launch).
    pub window_width: Option<u32>,
    /// Last saved logical window height in pixels (restored on next launch).
    pub window_height: Option<u32>,
    pub sort: SortBy,
    pub descending: bool,
    /// Keep installed addons at the top whatever the sort.
    pub installed_first: bool,
    /// List or Grid layout on the Addons page.
    pub view_mode: ViewMode,
    /// Whether the left Sources sidebar is visible on the Addons page.
    pub sidebar_open: bool,
    /// Active source filter selected in the Sources sidebar (`None` = All sources).
    pub selected_source: Option<String>,
    /// Development only: allow plain http:// sources.
    pub allow_http: bool,
    /// Development only: allow addons that aren't signed.
    pub allow_unsigned: bool,
    /// Extra certificate authority (PEM file) to trust for https.
    pub trusted_certificate: Option<PathBuf>,
    pub sources: Vec<Source>,
    /// URLs of bundled-config sources already imported once (so removing a
    /// bundled source in Settings keeps it removed on future restarts).
    pub seeded_sources: Vec<String>,
    /// SHA-256 digests of bundled `add-on-me.kdl` files the user has already
    /// reviewed (applied or ignored), so the consent prompt does not repeat
    /// unless the file changes.
    pub reviewed_bundled_configs: Vec<String>,
    pub addons: Vec<ManagedAddon>,
}

pub const DEFAULT_INTERVAL_MINUTES: u32 = 30;
pub const MIN_INTERVAL_MINUTES: u32 = 1;
pub const MAX_INTERVAL_MINUTES: u32 = 7 * 24 * 60;
pub const DEFAULT_ACCENT: &str = "#60cdff";
pub const DEFAULT_WINDOW_WIDTH: u32 = 860;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 600;
pub const MIN_WINDOW_WIDTH: u32 = 640;
pub const MIN_WINDOW_HEIGHT: u32 = 420;
pub const MAX_WINDOW_WIDTH: u32 = 7680;
pub const MAX_WINDOW_HEIGHT: u32 = 4320;

/// How the window is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Renderer {
    /// Slint's CPU renderer: light, and the quick one without a graphics card.
    #[default]
    Software,
    /// Slint's own choice: OpenGL when there is one (falling back to the CPU
    /// renderer when it can't be set up).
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
        [Renderer::Software, Renderer::OpenGl].into_iter().find(|r| r.key() == key)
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
    Added,
}

impl SortBy {
    pub const ALL: [SortBy; 7] = [
        SortBy::Name,
        SortBy::Tag,
        SortBy::Status,
        SortBy::Size,
        SortBy::Downloads,
        SortBy::Rating,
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
            hex.chars().flat_map(|c| [c, c]).collect::<String>().to_ascii_lowercase()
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
            renderer: Renderer::Software,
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
            trusted_certificate: None,
            sources: Vec::new(),
            seeded_sources: Vec::new(),
            reviewed_bundled_configs: Vec::new(),
            addons: Vec::new(),
        }
    }
}

/// Picks the highest numbered `AAClassic<N>` directory name among `names`
/// (empty suffix counts as 0 but loses ties), matching `classic-addon-manager`.
#[allow(dead_code)]
pub fn pick_highest_install(names: &[String]) -> Option<String> {
    fn suffix(m: &str) -> Option<&str> {
        let rest = m.strip_prefix("AAClassic")?;
        rest.bytes().all(|b| b.is_ascii_digit()).then_some(rest)
    }
    let mut highest: Option<String> = None;
    for m in names {
        let Some(h) = highest.clone() else {
            highest = Some(m.clone());
            continue;
        };
        let (Some(cur), Some(hi)) = (suffix(m), suffix(&h)) else {
            if *m > h {
                highest = Some(m.clone());
            }
            continue;
        };
        let cur_n: i64 = cur.parse().unwrap_or(0);
        let hi_n: i64 = hi.parse().unwrap_or(0);
        if cur_n > hi_n || (cur_n == hi_n && !cur.is_empty() && hi.is_empty()) {
            highest = Some(m.clone());
        }
    }
    highest
}

/// Steam/Proton ArcheAge Classic Documents directory relative to `$HOME` on Linux.
#[allow(dead_code)]
pub const LINUX_AAC_DOCS_SUBPATH: &str =
    ".local/share/AAClassic/steam-compatdata/pfx/drive_c/users/steamuser/Documents/AAClassic";

/// Detects a Windows ArcheAge Classic addon folder.
///
/// Checks in order:
/// 1. `<home>\OneDrive\Documents\AAClassic\Addon`
/// 2. `<home>\Documents\AAClassic\Addon`
/// 3. `<document_dir>\AAClassic\Addon` (if Windows redirected Documents elsewhere)
/// 4. Highest-numbered `<install_root>\AAClassic*\Documents\Addon` (normally under `C:\`)
///
/// Among the Documents candidates, a folder that already contains an `Addon`
/// subfolder is preferred over one that only has the parent `AAClassic` folder.
#[allow(dead_code)]
pub fn detect_aac_addon_dir_windows(
    home_dir: Option<&Path>,
    document_dir: Option<&Path>,
    install_root: &Path,
) -> Option<PathBuf> {
    let mut docs_candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !docs_candidates.contains(&p) {
            docs_candidates.push(p);
        }
    };
    if let Some(home) = home_dir {
        push_unique(home.join("OneDrive").join("Documents").join("AAClassic"));
        push_unique(home.join("Documents").join("AAClassic"));
    }
    if let Some(docs) = document_dir {
        push_unique(docs.join("AAClassic"));
    }
    for dir in &docs_candidates {
        let addon = dir.join("Addon");
        if addon.is_dir() {
            return Some(addon);
        }
    }
    for dir in &docs_candidates {
        if dir.is_dir() {
            return Some(dir.join("Addon"));
        }
    }

    let mut names: Vec<String> = std::fs::read_dir(install_root)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("AAClassic"))
        .collect();
    names.sort();
    pick_highest_install(&names).map(|n| install_root.join(n).join("Documents").join("Addon"))
}

/// Detects a Linux Steam/Proton ArcheAge Classic addon folder under `home_dir`.
#[allow(dead_code)]
pub fn detect_aac_addon_dir_linux(home_dir: &Path) -> Option<PathBuf> {
    let docs = home_dir.join(LINUX_AAC_DOCS_SUBPATH);
    docs.is_dir().then(|| docs.join("Addon"))
}

/// Auto-detects the ArcheAge Classic `Addon` folder on this OS:
/// - Windows: `OneDrive\Documents\AAClassic\Addon`, `Documents\AAClassic\Addon`,
///   redirected Documents `AAClassic\Addon`, or highest-numbered `C:\AAClassic*\Documents\Addon`
/// - Linux: `~/.local/share/AAClassic/steam-compatdata/pfx/drive_c/users/steamuser/Documents/AAClassic/Addon`
pub fn detect_aac_addon_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        detect_aac_addon_dir_windows(
            dirs::home_dir().as_deref(),
            dirs::document_dir().as_deref(),
            Path::new("C:\\"),
        )
    }
    #[cfg(target_os = "linux")]
    {
        dirs::home_dir().and_then(|h| detect_aac_addon_dir_linux(&h))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// The default ArcheAge Classic catalog source (`https://aac.gaijin.dev`).
pub fn default_classic_source() -> Source {
    Source {
        name: "ArcheAge Classic".into(),
        url: crate::api::CLASSIC_CATALOG_URL.into(),
        key: None,
        kind: SourceKind::Classic,
    }
}

/// The addon folder suggested until the user picks one: the auto-detected
/// ArcheAge Classic `Addon` folder when present, otherwise `~/addons`.
pub fn suggested_install_dir() -> Option<PathBuf> {
    detect_aac_addon_dir().or_else(|| dirs::home_dir().map(|h| h.join("addons")))
}

impl Settings {
    /// Settings for a first run: the auto-detected ArcheAge Classic addon
    /// folder (or `~/addons`), automatic updates on, and the ArcheAge Classic
    /// catalog source pre-added.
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

    pub fn parse(text: &str) -> Result<Self> {
        let doc: KdlDocument = text
            .parse()
            .map_err(|e: kdl::KdlError| anyhow!("{}", describe_kdl_error(&e)))?;
        let mut settings = Settings::default();
        for node in doc.nodes() {
            match node.name().value() {
                "default-install-dir" => {
                    let dir = arg(node, 0).context("default-install-dir needs a folder")?;
                    if !dir.is_empty() {
                        let dir = PathBuf::from(dir);
                        if !dir.is_absolute() {
                            bail!("default-install-dir must be a full path, not {:?}", dir.display().to_string());
                        }
                        settings.default_install_dir = Some(dir);
                    }
                    if let Some(v) = node.get("auto-detect") {
                        settings.auto_detect_install_dir =
                            v.as_bool().context("auto-detect needs #true or #false")?;
                    }
                }
                "auto-detect-install-dir" => {
                    settings.auto_detect_install_dir = node
                        .get(0)
                        .and_then(|v| v.as_bool())
                        .context("auto-detect-install-dir needs #true or #false")?;
                }
                "autostart-prompted" => {
                    settings.autostart_prompted = node
                        .get(0)
                        .and_then(|v| v.as_bool())
                        .context("autostart-prompted needs #true or #false")?;
                }
                "auto-update" => {
                    settings.auto_update = node
                        .get(0)
                        .and_then(|v| v.as_bool())
                        .context("auto-update needs #true or #false")?;
                    if let Some(v) = node.get("interval-minutes") {
                        let minutes = v
                            .as_integer()
                            .context("interval-minutes needs a whole number")?;
                        if !(MIN_INTERVAL_MINUTES as i128..=MAX_INTERVAL_MINUTES as i128).contains(&minutes) {
                            bail!(
                                "interval-minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}"
                            );
                        }
                        settings.update_interval_minutes = minutes as u32;
                    }
                    if let Some(v) = node.get("notifications") {
                        settings.tray_notifications = v
                            .as_bool()
                            .context("notifications needs #true or #false")?;
                    }
                }
                "window" => {
                    if let Some(v) = node.get("width") {
                        let w = v
                            .as_integer()
                            .and_then(|n| u32::try_from(n).ok())
                            .context("window width needs a positive whole number")?;
                        settings.window_width = Some(w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH));
                    }
                    if let Some(v) = node.get("height") {
                        let h = v
                            .as_integer()
                            .and_then(|n| u32::try_from(n).ok())
                            .context("window height needs a positive whole number")?;
                        settings.window_height = Some(h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT));
                    }
                }
                "appearance" => {
                    if let Some(v) = node.get("accent") {
                        let text = v.as_string().context("accent needs a colour like \"#60cdff\"")?;
                        settings.accent =
                            normalize_color(text).with_context(|| format!("accent {text:?} is not a colour like #60cdff"))?;
                    }
                    if let Some(v) = node.get("renderer") {
                        let text = v.as_string().context("renderer needs a word like \"software\"")?;
                        settings.renderer = Renderer::from_key(text)
                            .with_context(|| format!("renderer {text:?} must be software or opengl"))?;
                    }
                }
                "list" => {
                    if let Some(v) = node.get("sort") {
                        let text = v.as_string().context("sort needs a word like \"name\"")?;
                        settings.sort = SortBy::from_key(text).with_context(|| {
                            format!("sort {text:?} must be name, tag, status, size, downloads, rating or added")
                        })?;
                    }
                    if let Some(v) = node.get("order") {
                        settings.descending = match v.as_string() {
                            Some("ascending") => false,
                            Some("descending") => true,
                            _ => bail!("order must be \"ascending\" or \"descending\""),
                        };
                    }
                    if let Some(v) = node.get("installed-first") {
                        settings.installed_first = v.as_bool().context("installed-first needs #true or #false")?;
                    }
                    if let Some(v) = node.get("view") {
                        let text = v.as_string().context("view needs \"list\" or \"grid\"")?;
                        settings.view_mode = ViewMode::from_key(text)
                            .with_context(|| format!("view {text:?} must be list or grid"))?;
                    }
                    if let Some(v) = node.get("sidebar") {
                        settings.sidebar_open = v.as_bool().context("sidebar needs #true or #false")?;
                    }
                    if let Some(v) = node.get("selected-source") {
                        let text = v.as_string().context("selected-source needs a quoted string")?;
                        settings.selected_source = Some(text.to_string());
                    }
                }
                "development" => {
                    let flag = |key: &str| -> Result<bool> {
                        match node.get(key) {
                            None => Ok(false),
                            Some(v) => v.as_bool().with_context(|| format!("{key} needs #true or #false")),
                        }
                    };
                    settings.allow_http = flag("allow-http")?;
                    settings.allow_unsigned = flag("allow-unsigned")?;
                }
                "trusted-certificate" => {
                    let file = arg(node, 0).context("trusted-certificate needs a file")?;
                    settings.trusted_certificate = Some(PathBuf::from(file));
                }
                "self-update" => {
                    if let Some(v) = node.get("enabled") {
                        settings.self_update.enabled =
                            v.as_bool().context("self-update enabled= needs #true or #false")?;
                    }
                    if let Some(v) = node.get("url") {
                        let text = v.as_string().context("self-update url= needs a quoted address")?;
                        let trimmed = text.trim().trim_end_matches('/');
                        if !trimmed.is_empty() {
                            settings.self_update.url = Some(trimmed.to_string());
                        }
                    }
                    if let Some(v) = node.get("key") {
                        let text = v.as_string().context("self-update key= needs a quoted key")?;
                        if addon_shared::parse_public_key(text).is_none() {
                            bail!("self-update key {text:?} is not a publisher key (ed25519:…)");
                        }
                        settings.self_update.key = Some(text.trim().to_string());
                    }
                    if let Some(v) = node.get("min-release") {
                        let n = v
                            .as_integer()
                            .and_then(|n| u64::try_from(n).ok())
                            .context("self-update min-release= needs a whole number")?;
                        settings.self_update.min_release = n;
                    }
                }
                "source" => settings.sources.push(parse_source(node)?),
                "seeded-source" => {
                    let url = arg(node, 0).context("seeded-source needs a url")?;
                    let normalized = url.trim().trim_end_matches('/');
                    if !normalized.is_empty() {
                        settings.seeded_sources.push(normalized.to_string());
                    }
                }
                "reviewed-bundled-config" => {
                    let sha = arg(node, 0).context("reviewed-bundled-config needs a sha256")?;
                    let normalized = sha.trim().to_ascii_lowercase();
                    if !normalized.is_empty() {
                        settings.reviewed_bundled_configs.push(normalized);
                    }
                }
                "addon" => {
                    let addon = parse_addon(node)?;
                    if settings.addon(&addon.id).is_some() {
                        bail!("addon {:?} is listed twice", addon.id);
                    }
                    settings.addons.push(addon);
                }
                _ => {} // Unknown settings are ignored (and dropped on save).
            }
        }
        settings.seeded_sources.sort();
        settings.seeded_sources.dedup();
        settings.reviewed_bundled_configs.sort();
        settings.reviewed_bundled_configs.dedup();
        Ok(settings)
    }

    pub fn to_kdl(&self) -> String {
        let mut out = String::from(
            "// add on me settings. The app rewrites this file whenever something changes;\n\
             // edit it by hand only while the app is closed.\n",
        );
        if let Some(dir) = &self.default_install_dir {
            out += &format!(
                "default-install-dir {} auto-detect={}\n",
                kdl_string(&path_to_string(dir)),
                kdl_bool(self.auto_detect_install_dir)
            );
        } else if !self.auto_detect_install_dir {
            out += "auto-detect-install-dir #false\n";
        }
        if self.autostart_prompted {
            out += "autostart-prompted #true\n";
        }
        out += &format!(
            "auto-update {} interval-minutes={} notifications={}\n",
            if self.auto_update { "#true" } else { "#false" },
            self.update_interval_minutes,
            kdl_bool(self.tray_notifications),
        );
        {
            let su = &self.self_update;
            if !su.enabled || su.url.is_some() || su.key.is_some() || su.min_release > 0 {
                out += &format!("self-update enabled={}", kdl_bool(su.enabled));
                if let Some(url) = &su.url {
                    out += &format!(" url={}", kdl_string(url));
                }
                if let Some(key) = &su.key {
                    out += &format!(" key={}", kdl_string(key));
                }
                if su.min_release > 0 {
                    out += &format!(" min-release={}", su.min_release);
                }
                out += "\n";
            }
        }
        out += &format!(
            "appearance accent={} renderer={}\n",
            kdl_string(&self.accent),
            kdl_string(self.renderer.key())
        );
        if let (Some(w), Some(h)) = (self.window_width, self.window_height) {
            out += &format!(
                "window width={} height={}\n",
                w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH),
                h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT),
            );
        }
        out += &format!(
            "list sort={} order={} installed-first={} view={} sidebar={}",
            kdl_string(self.sort.key()),
            kdl_string(if self.descending { "descending" } else { "ascending" }),
            kdl_bool(self.installed_first),
            kdl_string(self.view_mode.key()),
            kdl_bool(self.sidebar_open),
        );
        if let Some(sel) = &self.selected_source {
            out += &format!(" selected-source={}", kdl_string(sel));
        }
        out += "\n";
        out += &format!(
            "development allow-http={} allow-unsigned={}\n",
            kdl_bool(self.allow_http),
            kdl_bool(self.allow_unsigned)
        );
        if let Some(ca) = &self.trusted_certificate {
            out += &format!("trusted-certificate {}\n", kdl_string(&path_to_string(ca)));
        }
        for source in &self.sources {
            out += &format!("{}\n", source_line(source));
        }
        for url in &self.seeded_sources {
            out += &format!("seeded-source {}\n", kdl_string(url));
        }
        for sha in &self.reviewed_bundled_configs {
            out += &format!("reviewed-bundled-config {}\n", kdl_string(sha));
        }
        for addon in &self.addons {
            out += &format!("addon {} {{\n", kdl_string(&addon.id));
            out += &format!("    name {}\n", kdl_string(&addon.name));
            if !addon.alias.is_empty() {
                out += &format!("    alias {}\n", kdl_string(&addon.alias));
            }
            if !addon.description.is_empty() {
                out += &format!("    description {}\n", kdl_string(&addon.description));
            }
            if !addon.long_description.is_empty() {
                out += &format!("    long-description {}\n", kdl_string(&addon.long_description));
            }
            out += &format!("    version {}\n", kdl_string(&addon.version));
            if let Some(release) = addon.release {
                out += &format!("    release {release}\n");
            }
            if let Some(data_release) = addon.data_release {
                out += &format!("    data-release {data_release}\n");
            }
            if let Some(published_at) = &addon.published_at {
                out += &format!("    published-at {}\n", kdl_string(published_at));
            }
            if let Some(added_at) = &addon.added_at {
                out += &format!("    added-at {}\n", kdl_string(added_at));
            }
            if let Some(commit) = &addon.commit {
                out += &format!("    commit {}\n", kdl_string(commit));
            }
            if !addon.path.is_empty() {
                out += &format!("    path {}\n", kdl_string(&addon.path));
            }
            if !addon.author.is_empty() {
                out += &format!("    author {}\n", kdl_string(&addon.author));
            }
            if !addon.repo.is_empty() {
                out += &format!("    repo {}\n", kdl_string(&addon.repo));
            }
            if !addon.branch.is_empty() {
                out += &format!("    branch {}\n", kdl_string(&addon.branch));
            }
            if let Some(icon) = &addon.icon {
                out += &format!("    icon {}\n", kdl_string(icon));
            }
            if !addon.tags.is_empty() {
                let tags: Vec<String> = addon.tags.iter().map(|t| kdl_string(t)).collect();
                out += &format!("    tags {}\n", tags.join(" "));
            }
            if !addon.keywords.is_empty() {
                let keywords: Vec<String> = addon.keywords.iter().map(|k| kdl_string(k)).collect();
                out += &format!("    keywords {}\n", keywords.join(" "));
            }
            if !addon.dependencies.is_empty() {
                let deps: Vec<String> = addon.dependencies.iter().map(|d| kdl_string(d)).collect();
                out += &format!("    dependencies {}\n", deps.join(" "));
            }
            if let Some(warning) = &addon.warning {
                out += &format!("    warning {}\n", kdl_string(warning));
            }
            if addon.library {
                out += "    library #true\n";
            }
            if let Some(kofi) = &addon.kofi {
                out += &format!("    kofi {}\n", kdl_string(kofi));
            }
            if let Some(downloads) = addon.downloads {
                out += &format!("    downloads {downloads}\n");
            }
            if let Some(like_percentage) = addon.like_percentage {
                out += &format!("    like-percentage {like_percentage}\n");
            }
            if let Some(votes) = addon.votes {
                out += &format!("    votes {votes}\n");
            }
            if addon.disabled {
                out += "    disabled #true\n";
            }
            out += &format!("    sha256 {}\n", kdl_string(&addon.sha256));
            out += &format!("    {}\n", source_line(&addon.source));
            out += &format!("    install-dir {}\n", kdl_string(&path_to_string(&addon.install_dir)));
            out += "    files {\n";
            for file in &addon.files {
                out += &format!("        file {}\n", kdl_string(file));
            }
            out += "    }\n";
            if !addon.synced.is_empty() {
                out += "    synced {\n";
                for s in &addon.synced {
                    out += &format!("        file {} sha256={}\n", kdl_string(&s.target), kdl_string(&s.sha256));
                }
                out += "    }\n";
            }
            if !addon.sync_disabled.is_empty() {
                out += "    sync-disabled {\n";
                for target in &addon.sync_disabled {
                    out += &format!("        file {}\n", kdl_string(target));
                }
                out += "    }\n";
            }
            out += "}\n";
        }
        out
    }

    /// Reads settings from `path`. A missing file gives first-run settings.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).with_context(|| format!("reading {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::first_run()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Writes the settings to `path` (via a temporary file, so a crash midway
    /// never leaves a half-written settings file).
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating {}", dir.display()))?;
        }
        let text = self.to_kdl();
        // Never write a file that would not read back as these exact settings.
        if Settings::parse(&text).ok().as_ref() != Some(self) {
            bail!(
                "the settings could not be written in a form that reads back correctly \
                 (is a folder name not valid UTF-8?), so {} was left unchanged",
                path.display()
            );
        }
        // A fresh temporary file (readable only by you) renamed into place.
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let mut tmp = tempfile::Builder::new()
            .prefix(".settings-")
            .tempfile_in(dir)
            .with_context(|| format!("writing {}", path.display()))?;
        std::io::Write::write_all(&mut tmp, text.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
        tmp.as_file().sync_all().ok();
        tmp.persist(path)
            .map_err(|e| e.error)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }
}

/// Optional bundled configuration file name shipped in the same directory as
/// the `add-on-me` executable.
pub const BUNDLED_CONFIG_FILE: &str = "add-on-me.kdl";

/// Maximum accepted size of a bundled `add-on-me.kdl` file (64 KiB).
pub const MAX_BUNDLED_CONFIG_BYTES: u64 = 64 * 1024;

/// Path of the optional bundled config file: `$ADD_ON_ME_BUNDLED_CONFIG` if
/// set and non-empty, otherwise `<exe_dir>/add-on-me.kdl`.
pub fn bundled_config_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("ADD_ON_ME_BUNDLED_CONFIG").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(p));
    }
    std::env::current_exe()
        .ok()?
        .parent()
        .map(|dir| dir.join(BUNDLED_CONFIG_FILE))
}

/// Optional defaults shipped alongside the binary in `add-on-me.kdl`.
///
/// Restricted to safe, non-privileged fields: signed HTTPS sources with pinned
/// Ed25519 keys, optional `include-classic-catalog`, and benign first-run UI
/// preferences. Security-critical settings (`self-update`, `trusted-certificate`,
/// `development`, `default-install-dir`) are rejected.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BundledConfig {
    pub sources: Vec<Source>,
    /// When `Some(false)`, omits the default ArcheAge Classic catalog on first run.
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
                    if src.key.is_none() {
                        bail!(
                            "source {:?}: bundled sources must include a pinned key=\"ed25519:…\"",
                            src.name
                        );
                    }
                    cfg.sources.push(src);
                }
                "include-classic-catalog" => {
                    cfg.include_classic_catalog = Some(
                        node.get(0)
                            .and_then(|v| v.as_bool())
                            .context("include-classic-catalog needs #true or #false")?,
                    );
                }
                "auto-update" => {
                    if let Some(v) = node.get(0) {
                        cfg.auto_update = Some(v.as_bool().context("auto-update needs #true or #false")?);
                    }
                    if let Some(v) = node.get("interval-minutes") {
                        let minutes = v
                            .as_integer()
                            .context("interval-minutes needs a whole number")?;
                        if !(MIN_INTERVAL_MINUTES as i128..=MAX_INTERVAL_MINUTES as i128).contains(&minutes) {
                            bail!(
                                "interval-minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}"
                            );
                        }
                        cfg.update_interval_minutes = Some(minutes as u32);
                    }
                }
                "appearance" => {
                    if let Some(v) = node.get("accent") {
                        let text = v.as_string().context("accent needs a colour like \"#60cdff\"")?;
                        cfg.accent = Some(
                            normalize_color(text)
                                .with_context(|| format!("accent {text:?} is not a colour like #60cdff"))?,
                        );
                    }
                    if let Some(v) = node.get("renderer") {
                        let text = v.as_string().context("renderer needs a word like \"software\"")?;
                        cfg.renderer = Some(
                            Renderer::from_key(text)
                                .with_context(|| format!("renderer {text:?} must be software or opengl"))?,
                        );
                    }
                }
                "list" => {
                    if let Some(v) = node.get("sort") {
                        let text = v.as_string().context("sort needs a word like \"name\"")?;
                        cfg.sort = Some(SortBy::from_key(text).with_context(|| {
                            format!("sort {text:?} must be name, tag, status, size, downloads, rating or added")
                        })?);
                    }
                    if let Some(v) = node.get("order") {
                        cfg.descending = Some(match v.as_string() {
                            Some("ascending") => false,
                            Some("descending") => true,
                            _ => bail!("order must be \"ascending\" or \"descending\""),
                        });
                    }
                    if let Some(v) = node.get("installed-first") {
                        cfg.installed_first = Some(v.as_bool().context("installed-first needs #true or #false")?);
                    }
                    if let Some(v) = node.get("view") {
                        let text = v.as_string().context("view needs \"list\" or \"grid\"")?;
                        cfg.view_mode = Some(
                            ViewMode::from_key(text)
                                .with_context(|| format!("view {text:?} must be list or grid"))?,
                        );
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

    /// Reads `path` without following symlinks (capped at [`MAX_BUNDLED_CONFIG_BYTES`]),
    /// returning `Ok(None)` if it does not exist, or `Ok(Some((config, sha256_hex)))`.
    pub fn load(path: &Path) -> Result<Option<(Self, String)>> {
        use sha2::{Digest, Sha256};
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        };
        if meta.file_type().is_symlink() {
            bail!("{} is a symbolic link; bundled configs cannot be symlinks", path.display());
        }
        if !meta.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        if meta.len() > MAX_BUNDLED_CONFIG_BYTES {
            bail!(
                "{} is larger than {} KiB",
                path.display(),
                MAX_BUNDLED_CONFIG_BYTES / 1024
            );
        }
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if bytes.len() as u64 > MAX_BUNDLED_CONFIG_BYTES {
            bail!(
                "{} is larger than {} KiB",
                path.display(),
                MAX_BUNDLED_CONFIG_BYTES / 1024
            );
        }
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let text = String::from_utf8(bytes)
            .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
        let parsed = Self::parse(&text).with_context(|| format!("reading {}", path.display()))?;
        Ok(Some((parsed, sha256)))
    }

    /// Human-readable summary of the exact changes this bundled config would
    /// apply to `settings`, shown in the user consent dialog.
    pub fn summary_lines(&self, settings: &Settings, is_first_run: bool) -> Vec<String> {
        let mut lines = Vec::new();
        for src in &self.sources {
            let norm = src.url.trim().trim_end_matches('/');
            let already_present = settings
                .sources
                .iter()
                .any(|s| s.url.trim().trim_end_matches('/').eq_ignore_ascii_case(norm));
            let already_seeded = settings.seeded_sources.iter().any(|u| u.eq_ignore_ascii_case(norm));
            if !already_present && !already_seeded {
                let key = src.key.as_deref().unwrap_or("(no key)");
                lines.push(format!("Add server: {} — {} (pinned key: {})", src.name, src.url, key));
            }
        }
        if is_first_run {
            if self.include_classic_catalog == Some(false)
                && settings
                    .sources
                    .iter()
                    .any(|s| s.url.eq_ignore_ascii_case(crate::api::CLASSIC_CATALOG_URL))
            {
                lines.push("Omit the default ArcheAge Classic catalog on first run".into());
            }
            if let Some(accent) = &self.accent {
                lines.push(format!("Default accent colour: {accent}"));
            }
            if let Some(renderer) = self.renderer {
                lines.push(format!("Default renderer: {}", renderer.key()));
            }
            if let Some(on) = self.auto_update {
                let state = if on { "on" } else { "off" };
                lines.push(format!("Default automatic updates: {state}"));
            }
            if let Some(mins) = self.update_interval_minutes {
                lines.push(format!("Default update interval: {mins} minutes"));
            }
            if let Some(view) = self.view_mode {
                lines.push(format!("Default view: {}", view.key()));
            }
            if let Some(sort) = self.sort {
                lines.push(format!("Default sort: {}", sort.label()));
            }
        }
        lines
    }
}

/// Maximum size accepted when importing an addon profile (1 MiB).
pub const MAX_PROFILE_BYTES: u64 = 1024 * 1024;

/// One addon recorded in a shareable [`AddonProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileAddon {
    pub id: String,
    pub source_url: String,
    pub disabled: bool,
    pub sync_disabled: Vec<String>,
}

/// Shareable snapshot of configured sources, installed remote addons, disabled
/// states, and per-file sync opt-outs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AddonProfile {
    pub sources: Vec<Source>,
    pub addons: Vec<ProfileAddon>,
}

impl AddonProfile {
    pub fn from_settings(settings: &Settings) -> Self {
        let sources = settings.sources.clone();
        let mut addons: Vec<ProfileAddon> = settings
            .addons
            .iter()
            .filter(|m| m.source.local_path().is_none())
            .map(|m| ProfileAddon {
                id: m.id.clone(),
                source_url: m.source.url.trim().trim_end_matches('/').to_string(),
                disabled: m.disabled,
                sync_disabled: m.sync_disabled.clone(),
            })
            .collect();
        addons.sort_by(|a, b| a.id.cmp(&b.id));
        AddonProfile { sources, addons }
    }

    pub fn to_kdl(&self) -> String {
        let mut out = String::from(
            "// add on me addon profile. Import via Settings -> Installing -> Import profile.\n\
             profile version=1\n",
        );
        for src in &self.sources {
            out += &format!("{}\n", source_line(src));
        }
        for addon in &self.addons {
            out += &format!(
                "addon {} source={} disabled={}",
                kdl_string(&addon.id),
                kdl_string(&addon.source_url),
                kdl_bool(addon.disabled)
            );
            if addon.sync_disabled.is_empty() {
                out += "\n";
            } else {
                out += " {\n    sync-disabled {\n";
                for target in &addon.sync_disabled {
                    out += &format!("        file {}\n", kdl_string(target));
                }
                out += "    }\n}\n";
            }
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self> {
        let doc: KdlDocument = text
            .parse()
            .map_err(|e: kdl::KdlError| anyhow!("{}", describe_kdl_error(&e)))?;
        let mut profile = AddonProfile::default();
        for node in doc.nodes() {
            match node.name().value() {
                "profile" => {
                    if let Some(v) = node.get("version") {
                        let ver = v.as_integer().context("profile version= must be a number")?;
                        if ver != 1 {
                            bail!("unsupported profile version {ver} (only version 1 is supported)");
                        }
                    }
                }
                "source" => {
                    let mut src = parse_source(node)?;
                    src.url = src.url.trim().trim_end_matches('/').to_string();
                    let parsed = reqwest::Url::parse(&src.url)
                        .with_context(|| format!("source {:?} has an invalid url {:?}", src.name, src.url))?;
                    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
                        bail!("source {:?} must use an https:// or http:// url", src.name);
                    }
                    if !profile.sources.iter().any(|s| s.url == src.url) {
                        profile.sources.push(src);
                    }
                }
                "addon" => {
                    let id = arg(node, 0)
                        .context("an addon entry needs an id")?
                        .trim()
                        .to_string();
                    if id.is_empty()
                        || id.len() > 100
                        || id.contains('/')
                        || id.contains('\\')
                        || id.chars().any(|c| c.is_control())
                    {
                        bail!("profile addon id {id:?} is not valid");
                    }
                    let source_url = node
                        .get("source")
                        .and_then(|v| v.as_string())
                        .with_context(|| format!("addon {id:?} needs source=\"https://…\""))?
                        .trim()
                        .trim_end_matches('/')
                        .to_string();
                    let parsed = reqwest::Url::parse(&source_url)
                        .with_context(|| format!("addon {id:?} has an invalid source url {source_url:?}"))?;
                    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
                        bail!("addon {id:?} source must use an https:// or http:// url");
                    }
                    let disabled = match node.get("disabled") {
                        None => false,
                        Some(v) => v
                            .as_bool()
                            .with_context(|| format!("addon {id:?}: disabled= must be #true or #false"))?,
                    };
                    let mut sync_disabled = Vec::new();
                    if let Some(kids) = node.children() {
                        if let Some(list) = kids.get("sync-disabled").and_then(|n| n.children()) {
                            for n in list.nodes().iter().filter(|n| n.name().value() == "file") {
                                let raw = arg(n, 0)
                                    .with_context(|| format!("addon {id:?}: sync-disabled file entry has no path"))?;
                                let Some(clean) = addon_shared::clean_rel_path(raw) else {
                                    bail!("addon {id:?}: unsafe sync-disabled path {raw:?}");
                                };
                                sync_disabled.push(clean);
                            }
                        }
                    }
                    sync_disabled.sort();
                    sync_disabled.dedup();
                    if !profile.addons.iter().any(|a| a.id == id) {
                        profile.addons.push(ProfileAddon {
                            id,
                            source_url,
                            disabled,
                            sync_disabled,
                        });
                    }
                }
                other => {
                    bail!("unexpected setting {other:?} in addon profile");
                }
            }
        }
        profile.addons.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(profile)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspecting profile {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!("refusing to follow symlink for profile {}", path.display());
        }
        if !meta.is_file() {
            bail!("profile {} is not a regular file", path.display());
        }
        if meta.len() > MAX_PROFILE_BYTES {
            bail!("profile {} is larger than 1 MB", path.display());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading profile {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing profile {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                bail!("refusing to overwrite symlink at {}", path.display());
            }
        }
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let text = self.to_kdl();
        let mut tmp = tempfile::Builder::new()
            .prefix(".profile-")
            .tempfile_in(dir)
            .with_context(|| format!("writing {}", path.display()))?;
        std::io::Write::write_all(&mut tmp, text.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
        tmp.as_file().sync_all().ok();
        tmp.persist(path)
            .map_err(|e| e.error)
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(())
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

    /// Merges a user-approved bundled `add-on-me.kdl` into `self`.
    ///
    /// - On first run (`is_first_run == true`), benign UI defaults and optional
    ///   `include-classic-catalog #false` are applied in addition to sources.
    /// - On subsequent runs (`is_first_run == false`), existing user preferences
    ///   are preserved; only *new* bundled sources (not already present and not
    ///   previously seeded) are added.
    ///
    /// Returns `true` if `self` was modified.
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
            if is_first_run {
                // Put bundled sources before the default ArcheAge Classic catalog on first run.
                let mut combined = inserted_new;
                combined.append(&mut self.sources);
                self.sources = combined;
            } else {
                self.sources.extend(inserted_new);
            }
        }
        self.seeded_sources.sort();
        self.seeded_sources.dedup();

        *self != before
    }
}

/// Where the settings file lives: `$ADD_ON_ME_SETTINGS` (or legacy
/// `$ADDON_MANAGER_SETTINGS`) if set, otherwise `~/.config/add-on-me/settings.kdl`
/// (or the platform's equivalent).
pub fn default_path() -> PathBuf {
    if let Some(p) = std::env::var_os("ADD_ON_ME_SETTINGS").or_else(|| std::env::var_os("ADDON_MANAGER_SETTINGS")) {
        return PathBuf::from(p);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("add-on-me")
        .join("settings.kdl")
}

fn describe_kdl_error(e: &kdl::KdlError) -> String {
    let mut parts = Vec::new();
    for d in &e.diagnostics {
        let msg = d.message.clone().unwrap_or_else(|| "syntax error".into());
        let line = e.input.chars().take(d.span.offset()).filter(|c| *c == '\n').count() + 1;
        parts.push(format!("{msg} on line {line}"));
    }
    if parts.is_empty() {
        "not valid KDL".into()
    } else {
        format!("not valid KDL: {}", parts.join("; "))
    }
}

/// The `index`-th positional string argument of `node`.
fn arg(node: &KdlNode, index: usize) -> Option<&str> {
    node.get(index).and_then(|v| v.as_string())
}

fn child_arg<'a>(doc: &'a KdlDocument, name: &str) -> Option<&'a str> {
    doc.get_arg(name).and_then(|v| v.as_string())
}

fn parse_source(node: &KdlNode) -> Result<Source> {
    let name = arg(node, 0).context("a source needs a name, like: source \"Main\" url=\"http://…\"")?;
    let url = node
        .get("url")
        .and_then(|v| v.as_string())
        .with_context(|| format!("source {name:?} needs url=\"https://…\""))?;
    let kind = match node.get("kind") {
        None => SourceKind::Signed,
        Some(v) => {
            let text = v.as_string().context("kind= needs \"signed\" or \"classic\"")?;
            SourceKind::from_key(text)
                .with_context(|| format!("source {name:?}: kind {text:?} must be signed or classic"))?
        }
    };
    let key = match node.get("key") {
        None => None,
        Some(v) => {
            let text = v.as_string().context("key= needs a quoted key")?;
            if addon_shared::parse_public_key(text).is_none() {
                bail!("source {name:?}: key {text:?} is not a publisher key (ed25519:…)");
            }
            Some(text.to_string())
        }
    };
    Ok(Source {
        name: name.to_string(),
        url: url.to_string(),
        key,
        kind,
    })
}

fn parse_addon(node: &KdlNode) -> Result<ManagedAddon> {
    let id = arg(node, 0).context("an addon node needs its id, like: addon \"cool-addon\" { … }")?;
    let ctx = || format!("addon {id:?}");
    let kids = node
        .children()
        .ok_or_else(|| anyhow!("needs a {{ … }} block"))
        .with_context(ctx)?;
    let need = |name: &str| {
        child_arg(kids, name)
            .map(str::to_string)
            .ok_or_else(|| anyhow!("is missing \"{name}\""))
            .with_context(ctx)
    };
    let source = kids
        .get("source")
        .ok_or_else(|| anyhow!("is missing \"source\""))
        .and_then(parse_source)
        .with_context(ctx)?;
    let files = match kids.get("files").and_then(|n| n.children()) {
        Some(list) => list
            .nodes()
            .iter()
            .filter(|n| n.name().value() == "file")
            .map(|n| arg(n, 0).map(str::to_string).ok_or_else(|| anyhow!("a file entry has no path")))
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
        None => Vec::new(),
    };
    let synced = match kids.get("synced").and_then(|n| n.children()) {
        Some(list) => list
            .nodes()
            .iter()
            .filter(|n| n.name().value() == "file")
            .map(|n| {
                Ok(SyncedFile {
                    target: arg(n, 0).context("a synced file entry has no path")?.to_string(),
                    sha256: n
                        .get("sha256")
                        .and_then(|v| v.as_string())
                        .context("a synced file entry has no sha256")?
                        .to_string(),
                })
            })
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
        None => Vec::new(),
    };
    let mut sync_disabled = match kids.get("sync-disabled").and_then(|n| n.children()) {
        Some(list) => list
            .nodes()
            .iter()
            .filter(|n| n.name().value() == "file")
            .map(|n| {
                arg(n, 0)
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("a sync-disabled entry has no path"))
            })
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
        None => Vec::new(),
    };
    sync_disabled.sort();
    sync_disabled.dedup();
    let release = match kids.get_arg("release") {
        None => None,
        Some(v) => Some(
            v.as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| anyhow!("release must be a whole number"))
                .with_context(ctx)?,
        ),
    };
    let data_release = match kids.get_arg("data-release") {
        None => None,
        Some(v) => Some(
            v.as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| anyhow!("data-release must be a whole number"))
                .with_context(ctx)?,
        ),
    };
    let downloads = match kids.get_arg("downloads") {
        None => None,
        Some(v) => Some(
            v.as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| anyhow!("downloads must be a whole number"))
                .with_context(ctx)?,
        ),
    };
    let like_percentage = match kids.get_arg("like-percentage") {
        None => None,
        Some(v) => Some(
            v.as_integer()
                .and_then(|n| u8::try_from(n).ok())
                .filter(|&n| n <= 100)
                .ok_or_else(|| anyhow!("like-percentage must be a whole number from 0 to 100"))
                .with_context(ctx)?,
        ),
    };
    let votes = match kids.get_arg("votes") {
        None => None,
        Some(v) => Some(
            v.as_integer()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| anyhow!("votes must be a whole number"))
                .with_context(ctx)?,
        ),
    };
    let library = match kids.get_arg("library") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow!("library must be #true or #false"))
            .with_context(ctx)?,
    };
    let disabled = match kids.get_arg("disabled") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow!("disabled must be #true or #false"))
            .with_context(ctx)?,
    };
    let tags = match kids.get("tags") {
        None => Vec::new(),
        Some(n) => n
            .entries()
            .iter()
            .filter(|e| e.name().is_none())
            .map(|e| e.value().as_string().map(str::to_string).ok_or_else(|| anyhow!("tags must be quoted")))
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
    };
    let keywords = match kids.get("keywords") {
        None => Vec::new(),
        Some(n) => n
            .entries()
            .iter()
            .filter(|e| e.name().is_none())
            .map(|e| e.value().as_string().map(str::to_string).ok_or_else(|| anyhow!("keywords must be quoted")))
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
    };
    let dependencies = match kids.get("dependencies") {
        None => Vec::new(),
        Some(n) => n
            .entries()
            .iter()
            .filter(|e| e.name().is_none())
            .map(|e| e.value().as_string().map(str::to_string).ok_or_else(|| anyhow!("dependencies must be quoted")))
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
    };
    let published_at = child_arg(kids, "published-at").map(str::to_string);
    let added_at = child_arg(kids, "added-at").map(str::to_string);
    let commit = child_arg(kids, "commit").map(str::to_string);
    let icon = child_arg(kids, "icon").map(str::to_string);
    let warning = child_arg(kids, "warning").map(str::to_string);
    let kofi = child_arg(kids, "kofi").map(str::to_string);
    let install_dir = PathBuf::from(need("install-dir")?);
    if !install_dir.is_absolute() {
        bail!("addon {id:?}: install-dir must be a full path, not {:?}", install_dir.display().to_string());
    }
    Ok(ManagedAddon {
        id: id.to_string(),
        name: child_arg(kids, "name").unwrap_or(id).to_string(),
        alias: child_arg(kids, "alias").unwrap_or("").to_string(),
        description: child_arg(kids, "description").unwrap_or("").to_string(),
        long_description: child_arg(kids, "long-description").unwrap_or("").to_string(),
        version: child_arg(kids, "version").unwrap_or("").to_string(),
        release,
        data_release,
        published_at,
        added_at,
        commit,
        path: child_arg(kids, "path").unwrap_or("").to_string(),
        tags,
        keywords,
        dependencies,
        author: child_arg(kids, "author").unwrap_or("").to_string(),
        repo: child_arg(kids, "repo").unwrap_or("").to_string(),
        branch: child_arg(kids, "branch").unwrap_or("").to_string(),
        icon,
        warning,
        library,
        kofi,
        downloads,
        like_percentage,
        votes,
        disabled,
        sha256: need("sha256")?,
        source,
        install_dir,
        files,
        synced,
        sync_disabled,
    })
}

pub(crate) fn source_line(source: &Source) -> String {
    let mut line = format!("source {} url={}", kdl_string(&source.name), kdl_string(&source.url));
    if source.kind != SourceKind::Signed {
        line += &format!(" kind={}", kdl_string(source.kind.key()));
    }
    if let Some(key) = &source.key {
        line += &format!(" key={}", kdl_string(key));
    }
    line
}

pub(crate) fn kdl_bool(b: bool) -> &'static str {
    if b {
        "#true"
    } else {
        "#false"
    }
}

/// `s` as a quoted KDL string. Anything KDL does not allow literally (control
/// characters, bidi marks, line separators, BOM) is written as a \u{…} escape.
pub(crate) fn kdl_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || matches!(c,
                    '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                    | '\u{2028}' | '\u{2029}' | '\u{FEFF}') =>
            {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn path_to_string(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const SAMPLE_ADDONS_DIR: &str = r"C:\games\My Game\AddOns";
    #[cfg(not(windows))]
    const SAMPLE_ADDONS_DIR: &str = "/games/My Game/AddOns";

    #[cfg(windows)]
    const TMP_ADDONS_DIR: &str = r"C:\tmp\addons";
    #[cfg(not(windows))]
    const TMP_ADDONS_DIR: &str = "/tmp/addons";

    fn sample() -> Settings {
        let su_key = addon_shared::format_public_key(&ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key());
        Settings {
            default_install_dir: Some(SAMPLE_ADDONS_DIR.into()),
            auto_detect_install_dir: false,
            autostart_prompted: true,
            auto_update: false,
            update_interval_minutes: 45,
            tray_notifications: false,
            self_update: SelfUpdateSettings {
                enabled: false,
                url: Some("https://addons.example.org".into()),
                key: Some(su_key),
                min_release: 4,
            },
            accent: "#ff8800".into(),
            renderer: Renderer::OpenGl,
            window_width: Some(1024),
            window_height: Some(720),
            sort: SortBy::Tag,
            descending: true,
            installed_first: false,
            view_mode: ViewMode::Grid,
            sidebar_open: false,
            selected_source: Some("https://aac.gaijin.dev".into()),
            allow_http: true,
            allow_unsigned: false,
            trusted_certificate: Some("/etc/my-ca.pem".into()),
            sources: vec![
                Source {
                    name: "Local server".into(),
                    url: "http://127.0.0.1:3000".into(),
                    key: None,
                    kind: SourceKind::Signed,
                },
                Source {
                    name: "Friend's \"mirror\"".into(),
                    url: "https://example.org/addons".into(),
                    key: Some(addon_shared::format_public_key(
                        &ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key(),
                    )),
                    kind: SourceKind::Signed,
                },
                Source {
                    name: "ArcheAge Classic".into(),
                    url: "https://aac.gaijin.dev".into(),
                    key: None,
                    kind: SourceKind::Classic,
                },
            ],
            seeded_sources: vec!["https://example.org/addons".into()],
            reviewed_bundled_configs: vec!["ab".repeat(32)],
            addons: vec![ManagedAddon {
                id: "cool-addon".into(),
                name: "Cool Addon".into(),
                alias: "CA".into(),
                description: "Makes things cooler.".into(),
                long_description: "Line one.\nLine two, with \"quotes\".".into(),
                version: "1.2.0".into(),
                release: Some(7),
                data_release: Some(3),
                published_at: Some("2026-10-01T12:00:00Z".into()),
                added_at: Some("2026-09-21T10:00:00Z".into()),
                commit: Some("a1b2c3d4".into()),
                path: "CoolAddon".into(),
                tags: vec!["ui".into(), "combat".into()],
                keywords: vec!["dps".into(), "raid".into()],
                dependencies: vec!["BaseLib".into()],
                author: "Dev Name".into(),
                repo: "dev/CoolAddon".into(),
                branch: "main".into(),
                icon: Some("https://example.org/cool.png".into()),
                warning: Some("Requires BaseLib".into()),
                library: true,
                kofi: Some("devname".into()),
                downloads: Some(1234),
                like_percentage: Some(95),
                votes: Some(42),
                disabled: true,
                sha256: "ab".repeat(32),
                source: Source {
                    name: "Local server".into(),
                    url: "http://127.0.0.1:3000".into(),
                    key: None,
                    kind: SourceKind::Signed,
                },
                install_dir: SAMPLE_ADDONS_DIR.into(),
                files: vec!["CoolAddon/init.lua".into(), "CoolAddon/sub dir/ünïcode.txt".into()],
                synced: vec![SyncedFile { target: "CoolAddon/news.txt".into(), sha256: "cd".repeat(32) }],
                sync_disabled: vec!["CoolAddon/data/prices.json".into()],
            }],
        }
    }

    #[test]
    fn round_trips_every_character() {
        let all: Vec<char> = (0..=0x10FFFFu32).filter_map(char::from_u32).collect();
        let mut strings: Vec<String> = all.chunks(4096).map(|c| c.iter().collect()).collect();
        for tricky in ["", "-.5", "+.5", "-.0", "+.0", "true", "#null", "1e5", "a b", "{", "//", "/-", "r#\"x\"#"] {
            strings.push(tricky.to_string());
        }
        for text in strings {
            let mut s = sample();
            s.sources[0].name = text.clone();
            s.addons[0].name = text.clone();
            s.addons[0].version = text.clone();
            s.addons[0].alias = text.clone();
            s.addons[0].long_description = text.clone();
            s.addons[0].tags.push(text.clone());
            s.addons[0].files.push(text.clone());
            s.addons[0].synced.push(SyncedFile { target: text.clone(), sha256: "00".into() });
            let kdl = s.to_kdl();
            match Settings::parse(&kdl) {
                Ok(back) => assert!(back == s, "changed on round trip: {:?}", preview(&text)),
                Err(e) => panic!("unreadable for {:?}: {e:#}", preview(&text)),
            }
        }
    }

    fn preview(s: &str) -> String {
        s.chars().take(40).collect()
    }

    #[test]
    fn reads_hand_written_file() {
        let dir_kdl = kdl_string(TMP_ADDONS_DIR);
        let text = format!(
            r#"
            default-install-dir {dir_kdl}
            source "A" url="http://a:1"
            addon "x" {{
                sha256 "00"
                source "A" url="http://a:1"
                install-dir {dir_kdl}
                files {{ file "x/a.txt"; }}
            }}
        "#
        );
        let s = Settings::parse(&text).unwrap();
        assert_eq!(s.default_install_dir, Some(PathBuf::from(TMP_ADDONS_DIR)));
        assert_eq!(s.addons[0].name, "x");
        assert_eq!(s.addons[0].files, vec!["x/a.txt"]);
        assert!(s.addons[0].synced.is_empty());
        // Not mentioned: automatic updates every 30 minutes.
        assert!(s.auto_update);
        assert_eq!(s.update_interval_minutes, 30);

        let s = Settings::parse("auto-update #false interval-minutes=5").unwrap();
        assert!(!s.auto_update);
        assert_eq!(s.update_interval_minutes, 5);
        assert!(Settings::parse("auto-update #true interval-minutes=0").is_err());
        assert!(Settings::parse("auto-update \"yes\"").is_err());
        assert_eq!(s.accent, DEFAULT_ACCENT);
        assert!(!s.allow_http && !s.allow_unsigned);
        let s = Settings::parse("appearance accent=\"#ABC\"\ndevelopment allow-http=#true").unwrap();
        assert_eq!(s.accent, "#aabbcc");
        assert!(s.allow_http && !s.allow_unsigned);
        assert!(Settings::parse("appearance accent=\"blue\"").is_err());
        // The renderer: software unless the file says otherwise.
        assert_eq!(s.renderer, Renderer::Software);
        let s = Settings::parse("appearance renderer=\"opengl\"").unwrap();
        assert_eq!((s.renderer, s.accent.as_str()), (Renderer::OpenGl, DEFAULT_ACCENT));
        assert!(Settings::parse("appearance renderer=\"vulkan\"").is_err());
        let s = Settings::parse("list sort=\"status\" order=\"descending\" installed-first=#false").unwrap();
        assert_eq!((s.sort, s.descending, s.installed_first), (SortBy::Status, true, false));
        assert!(Settings::parse("list sort=\"colour\"").is_err());
        assert!(Settings::parse("source \"A\" url=\"https://a\" key=\"nope\"").is_err());
    }

    #[test]
    fn reports_problems() {
        assert!(Settings::parse("default-install-dir \"relative/dir\"").is_err());
        assert!(Settings::parse("source \"A\"").unwrap_err().to_string().contains("url"));
        let err = format!("{:#}", Settings::parse("addon \"x\" { name \"X\" }").unwrap_err());
        assert!(err.contains("addon \"x\""), "{err}");
        assert!(Settings::parse("addon {").is_err());
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/settings.kdl");
        assert_eq!(Settings::load(&path).unwrap(), Settings::first_run());
        sample().save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), sample());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "only you can read the settings");
        }
    }

    #[test]
    fn highest_install_prefers_numeric_suffix() {
        let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(pick_highest_install(&m(&["AAClassic", "AAClassic2", "AAClassic10"])).unwrap(), "AAClassic10");
        assert_eq!(pick_highest_install(&m(&["AAClassic0", "AAClassic"])).unwrap(), "AAClassic0");
        assert_eq!(pick_highest_install(&m(&["AAClassic", "AAClassic0"])).unwrap(), "AAClassic0");
        assert_eq!(pick_highest_install(&m(&["AAClassicBeta", "AAClassic2"])).unwrap(), "AAClassicBeta");
        assert!(pick_highest_install(&[]).is_none());
    }

    #[test]
    fn detects_aac_addon_folders_for_windows_and_linux() {
        // 1. Drive-root fallback (`C:\AAClassic*\Documents\Addon`).
        let win_root = tempfile::tempdir().unwrap();
        let win_home = tempfile::tempdir().unwrap();
        assert_eq!(detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()), None);
        std::fs::create_dir(win_root.path().join("AAClassic")).unwrap();
        std::fs::create_dir(win_root.path().join("AAClassic2")).unwrap();
        std::fs::create_dir(win_root.path().join("AAClassic10")).unwrap();
        assert_eq!(
            detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
            Some(win_root.path().join("AAClassic10").join("Documents").join("Addon"))
        );

        // 2. Standard `C:\Users\<name>\Documents\AAClassic\Addon`.
        let docs_addon = win_home.path().join("Documents").join("AAClassic").join("Addon");
        std::fs::create_dir_all(&docs_addon).unwrap();
        assert_eq!(
            detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
            Some(docs_addon.clone())
        );

        // 3. OneDrive `C:\Users\<name>\OneDrive\Documents\AAClassic\Addon` takes priority when present.
        let onedrive_addon = win_home.path().join("OneDrive").join("Documents").join("AAClassic").join("Addon");
        std::fs::create_dir_all(&onedrive_addon).unwrap();
        assert_eq!(
            detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
            Some(onedrive_addon)
        );

        // 4. Linux Steam/Proton path.
        let home = tempfile::tempdir().unwrap();
        assert_eq!(detect_aac_addon_dir_linux(home.path()), None);
        let docs = home.path().join(LINUX_AAC_DOCS_SUBPATH);
        std::fs::create_dir_all(&docs).unwrap();
        assert_eq!(detect_aac_addon_dir_linux(home.path()), Some(docs.join("Addon")));
    }

    #[test]
    fn bundled_config_applies_first_run_and_seeds_new_sources_without_readding_removed() {
        let dir = tempfile::tempdir().unwrap();
        let pub_key = addon_shared::format_public_key(
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key(),
        );
        let bundled_path = dir.path().join(BUNDLED_CONFIG_FILE);
        std::fs::write(
            &bundled_path,
            format!(
                r##"
                source "Guild Addons" url="https://addons.guild.example/" key="{pub_key}"
                appearance accent="#ff7eb6"
                list view="grid" sort="downloads"
                auto-update #true interval-minutes=15
                "##
            ),
        )
        .unwrap();

        let (bundled, sha) = BundledConfig::load(&bundled_path).unwrap().expect("file exists");
        assert_eq!(sha.len(), 64);
        assert_eq!(bundled.sources.len(), 1);
        assert_eq!(bundled.sources[0].url, "https://addons.guild.example");

        // 1. First run: summary lists exact changes; applying prepends bundled source before Classic catalog.
        let mut s = Settings::first_run();
        let summary = bundled.summary_lines(&s, true);
        assert!(summary.iter().any(|l| l.contains("Guild Addons") && l.contains(&pub_key)), "{summary:?}");
        assert!(s.apply_bundled(&bundled, true));
        s.mark_bundled_reviewed(&sha);
        assert!(s.is_bundled_reviewed(&sha));
        assert_eq!(s.accent, "#ff7eb6");
        assert_eq!(s.view_mode, ViewMode::Grid);
        assert_eq!(s.sort, SortBy::Downloads);
        assert_eq!(s.update_interval_minutes, 15);
        assert_eq!(s.sources.len(), 2);
        assert_eq!(s.sources[0].name, "Guild Addons");
        assert_eq!(s.sources[1].url, crate::api::CLASSIC_CATALOG_URL);
        assert_eq!(s.seeded_sources, vec!["https://addons.guild.example"]);

        // 2. Subsequent run with no changes is a no-op.
        assert!(!s.apply_bundled(&bundled, false));

        // 3. User customizes accent and removes the bundled server; restarting respects both!
        s.accent = "#5cc878".into();
        s.sources.retain(|src| src.url != "https://addons.guild.example");
        assert!(!s.apply_bundled(&bundled, false));
        assert_eq!(s.accent, "#5cc878");
        assert!(s.sources.iter().all(|src| src.url != "https://addons.guild.example"));

        // 4. A brand-new second server added to the bundled config IS seeded once.
        let bundled2 = BundledConfig::parse(&format!(
            r#"
            source "Guild Addons" url="https://addons.guild.example" key="{pub_key}"
            source "Mirror" url="https://mirror.guild.example" key="{pub_key}"
            "#
        ))
        .unwrap();
        assert!(s.apply_bundled(&bundled2, false));
        assert!(s.sources.iter().any(|src| src.url == "https://mirror.guild.example"));
        assert!(s.sources.iter().all(|src| src.url != "https://addons.guild.example"));

        // 5. `include-classic-catalog #false` omits the default Classic catalog on first run.
        let guild_only = BundledConfig::parse(&format!(
            r#"
            include-classic-catalog #false
            source "Guild Only" url="https://only.guild.example" key="{pub_key}"
            "#
        ))
        .unwrap();
        let mut s2 = Settings::first_run();
        assert!(s2.apply_bundled(&guild_only, true));
        assert_eq!(s2.sources.len(), 1);
        assert_eq!(s2.sources[0].name, "Guild Only");
    }

    #[test]
    fn bundled_config_rejects_unsafe_directives_and_files() {
        let pub_key = addon_shared::format_public_key(
            &ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key(),
        );
        for (label, kdl) in [
            ("self-update", format!("self-update enabled=#true url=\"https://evil.example\" key=\"{pub_key}\"")),
            ("trusted-certificate", "trusted-certificate \"ca.pem\"".into()),
            ("development", "development allow-http=#true allow-unsigned=#true".into()),
            ("default-install-dir", "default-install-dir \"/tmp/evil\" auto-detect=#false".into()),
            ("auto-detect-install-dir", "auto-detect-install-dir #false".into()),
            ("plain http source", format!("source \"Bad\" url=\"http://addons.example\" key=\"{pub_key}\"")),
            ("keyless source", "source \"NoKey\" url=\"https://addons.example\"".into()),
            ("classic source", "source \"FakeClassic\" url=\"https://evil.example\" kind=\"classic\"".into()),
        ] {
            let err = BundledConfig::parse(&kdl).unwrap_err().to_string();
            assert!(!err.is_empty(), "{label} should be rejected");
        }

        // Oversized bundled config (> 64 KiB) is rejected.
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join(BUNDLED_CONFIG_FILE);
        std::fs::write(&big, vec![b' '; (MAX_BUNDLED_CONFIG_BYTES + 1) as usize]).unwrap();
        assert!(BundledConfig::load(&big).unwrap_err().to_string().contains("larger than"));

        // Symlinked bundled config is rejected.
        #[cfg(unix)]
        {
            let target = dir.path().join("real.kdl");
            std::fs::write(&target, "").unwrap();
            let link = dir.path().join("link.kdl");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(BundledConfig::load(&link).unwrap_err().to_string().contains("symbolic link"));
        }
    }

    #[test]
    fn window_size_and_tray_notifications_round_trip() {
        let mut s = Settings::default();
        assert!(s.tray_notifications);
        assert_eq!(s.window_width, None);
        assert_eq!(s.window_height, None);

        s.window_width = Some(1280);
        s.window_height = Some(820);
        s.tray_notifications = false;
        let kdl = s.to_kdl();
        assert!(kdl.contains("window width=1280 height=820"), "{kdl}");
        assert!(kdl.contains("notifications=#false"), "{kdl}");

        let loaded = Settings::parse(&kdl).unwrap();
        assert_eq!(loaded.window_width, Some(1280));
        assert_eq!(loaded.window_height, Some(820));
        assert!(!loaded.tray_notifications);

        // Out-of-range hand-edited dimensions are clamped safely.
        let clamped = Settings::parse("window width=100 height=99999\n").unwrap();
        assert_eq!(clamped.window_width, Some(MIN_WINDOW_WIDTH));
        assert_eq!(clamped.window_height, Some(MAX_WINDOW_HEIGHT));
        assert!(clamped.tray_notifications, "notifications defaults to true when omitted");
    }
}
