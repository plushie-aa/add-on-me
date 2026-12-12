//! KDL serialization, parsing, and atomic persistence for `Settings`.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use kdl::{KdlDocument, KdlNode};

use super::*;

impl Settings {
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
                            bail!(
                                "default-install-dir must be a full path, not {:?}",
                                dir.display().to_string()
                            );
                        }
                        settings.default_install_dir = Some(dir);
                    }
                    if let Some(v) = node.get("auto-detect") {
                        settings.auto_detect_install_dir = v.as_bool().context("auto-detect needs #true or #false")?;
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
                        let minutes = v.as_integer().context("interval-minutes needs a whole number")?;
                        if !(MIN_INTERVAL_MINUTES as i128..=MAX_INTERVAL_MINUTES as i128).contains(&minutes) {
                            bail!("interval-minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}");
                        }
                        settings.update_interval_minutes = minutes as u32;
                    }
                    if let Some(v) = node.get("notifications") {
                        settings.tray_notifications = v.as_bool().context("notifications needs #true or #false")?;
                    }
                }
                "window" => {
                    let parsed_w = if let Some(v) = node.get("width") {
                        let w = v
                            .as_integer()
                            .and_then(|n| u32::try_from(n).ok())
                            .context("window width needs a positive whole number")?;
                        Some(w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH))
                    } else {
                        None
                    };
                    let parsed_h = if let Some(v) = node.get("height") {
                        let h = v
                            .as_integer()
                            .and_then(|n| u32::try_from(n).ok())
                            .context("window height needs a positive whole number")?;
                        Some(h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT))
                    } else {
                        None
                    };
                    if let (Some(w), Some(h)) = (parsed_w, parsed_h) {
                        settings.window_width = Some(w);
                        settings.window_height = Some(h);
                    }
                }
                "appearance" => {
                    if let Some(v) = node.get("accent") {
                        let text = v.as_string().context("accent needs a colour like \"#60cdff\"")?;
                        settings.accent = normalize_color(text)
                            .with_context(|| format!("accent {text:?} is not a colour like #60cdff"))?;
                    }
                    if let Some(v) = node.get("theme") {
                        let text = v.as_string().context("theme needs a word like \"dark\"")?;
                        settings.theme = ThemePreset::from_key(text).with_context(|| {
                            format!("theme {text:?} must be dark, midnight, light, high-contrast or custom")
                        })?;
                    }
                    if let Some(v) = node.get("renderer") {
                        let text = v.as_string().context("renderer needs a word like \"software\"")?;
                        settings.renderer = Renderer::from_key(text)
                            .with_context(|| format!("renderer {text:?} must be software or opengl"))?;
                    }
                }
                "theme-colors" => {
                    let parse_slot = |slot: &str| -> Result<Option<String>> {
                        match node.get(slot) {
                            None => Ok(None),
                            Some(v) => {
                                let text = v
                                    .as_string()
                                    .with_context(|| format!("theme-colors {slot} needs a colour like \"#17171a\""))?;
                                let c = normalize_color(text).with_context(|| {
                                    format!("theme-colors {slot} {text:?} is not a colour like #17171a")
                                })?;
                                Ok(Some(c))
                            }
                        }
                    };
                    settings.custom_theme.window = parse_slot("window")?;
                    settings.custom_theme.bar = parse_slot("bar")?;
                    settings.custom_theme.card = parse_slot("card")?;
                    settings.custom_theme.text = parse_slot("text")?;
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
                        settings.view_mode =
                            ViewMode::from_key(text).with_context(|| format!("view {text:?} must be list or grid"))?;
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
                "aac-api" => {
                    if let Some(v) = node.get(0) {
                        settings.check_aac_api = v.as_bool().context("aac-api needs #true or #false")?;
                    }
                    if let Some(v) = node.get("path") {
                        let text = v.as_string().context("aac-api path needs a quoted file path")?;
                        let trimmed = text.trim();
                        settings.aac_api_spec_path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
                    }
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
            "appearance accent={} theme={} renderer={}\n",
            kdl_string(&self.accent),
            kdl_string(self.theme.key()),
            kdl_string(self.renderer.key())
        );
        if !self.custom_theme.is_empty() {
            out += "theme-colors";
            if let Some(c) = &self.custom_theme.window {
                out += &format!(" window={}", kdl_string(c));
            }
            if let Some(c) = &self.custom_theme.bar {
                out += &format!(" bar={}", kdl_string(c));
            }
            if let Some(c) = &self.custom_theme.card {
                out += &format!(" card={}", kdl_string(c));
            }
            if let Some(c) = &self.custom_theme.text {
                out += &format!(" text={}", kdl_string(c));
            }
            out += "\n";
        }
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
        if self.check_aac_api || self.aac_api_spec_path.is_some() {
            out += &format!("aac-api {}", kdl_bool(self.check_aac_api));
            if let Some(p) = &self.aac_api_spec_path {
                out += &format!(" path={}", kdl_string(&path_to_string(p)));
            }
            out += "\n";
        }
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
            for chunk in addon.files.chunks(32) {
                out += "    files";
                for file in chunk {
                    out.push(' ');
                    out += &kdl_string(file);
                }
                out.push('\n');
            }
            if !addon.synced.is_empty() {
                out += "    synced {\n";
                for s in &addon.synced {
                    out += &format!(
                        "        file {} sha256={}\n",
                        kdl_string(&s.target),
                        kdl_string(&s.sha256)
                    );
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

    /// Reads settings from `path` (bounded, refusing symlinks). A missing file gives first-run settings.
    pub fn load(path: &Path) -> Result<Self> {
        const MAX_SETTINGS_BYTES: u64 = 16 * 1024 * 1024;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::first_run()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        }
        let bytes = addon_shared::read_bounded_no_symlink(path, MAX_SETTINGS_BYTES, "settings")
            .with_context(|| format!("reading {}", path.display()))?;
        let text = String::from_utf8(bytes).with_context(|| format!("{} is not valid UTF-8", path.display()))?;
        Self::parse(&text).with_context(|| format!("reading {}", path.display()))
    }

    /// Atomically saves settings to `path` after verifying round-trip parseability.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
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
        crate::write_atomic_file(path, text.as_bytes(), false).with_context(|| format!("writing {}", path.display()))
    }
}

pub(super) fn describe_kdl_error(e: &kdl::KdlError) -> String {
    let mut parts = Vec::new();
    for d in &e.diagnostics {
        let msg = d.message.clone().unwrap_or_else(|| "syntax error".into());
        let line = e.input.bytes().take(d.span.offset()).filter(|b| *b == b'\n').count() + 1;
        parts.push(format!("{msg} on line {line}"));
    }
    if parts.is_empty() {
        "not valid KDL".into()
    } else {
        format!("not valid KDL: {}", parts.join("; "))
    }
}

/// The `index`-th positional string argument of `node`.
pub(super) fn arg(node: &KdlNode, index: usize) -> Option<&str> {
    node.get(index).and_then(|v| v.as_string())
}

fn child_arg<'a>(doc: &'a KdlDocument, name: &str) -> Option<&'a str> {
    doc.get_arg(name).and_then(|v| v.as_string())
}

pub(super) fn parse_source(node: &KdlNode) -> Result<Source> {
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
    let auto_update = match node.get("auto-update") {
        None => false,
        Some(v) => v
            .as_bool()
            .with_context(|| format!("source {name:?}: auto-update= needs #true or #false"))?,
    };
    Ok(Source {
        name: name.to_string(),
        url: url.to_string(),
        key,
        kind,
        auto_update,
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
    let mut files = Vec::new();
    for node in kids.nodes().iter().filter(|n| n.name().value() == "files") {
        for entry in node.entries().iter().filter(|e| e.name().is_none()) {
            let path = entry
                .value()
                .as_string()
                .ok_or_else(|| anyhow!("a files entry is not a string"))
                .with_context(ctx)?;
            files.push(path.to_string());
        }
        if let Some(list) = node.children() {
            for n in list.nodes().iter().filter(|n| n.name().value() == "file") {
                let mut had_any = false;
                for entry in n.entries().iter().filter(|e| e.name().is_none()) {
                    let path = entry
                        .value()
                        .as_string()
                        .ok_or_else(|| anyhow!("a file entry is not a string"))
                        .with_context(ctx)?;
                    files.push(path.to_string());
                    had_any = true;
                }
                if !had_any {
                    return Err(anyhow!("a file entry has no path")).with_context(ctx);
                }
            }
        }
    }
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
            .map(|e| {
                e.value()
                    .as_string()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("tags must be quoted"))
            })
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
    };
    let keywords = match kids.get("keywords") {
        None => Vec::new(),
        Some(n) => n
            .entries()
            .iter()
            .filter(|e| e.name().is_none())
            .map(|e| {
                e.value()
                    .as_string()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("keywords must be quoted"))
            })
            .collect::<Result<Vec<_>>>()
            .with_context(ctx)?,
    };
    let dependencies = match kids.get("dependencies") {
        None => Vec::new(),
        Some(n) => n
            .entries()
            .iter()
            .filter(|e| e.name().is_none())
            .map(|e| {
                e.value()
                    .as_string()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("dependencies must be quoted"))
            })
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
        bail!(
            "addon {id:?}: install-dir must be a full path, not {:?}",
            install_dir.display().to_string()
        );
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
    if source.auto_update {
        line += " auto-update=#true";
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

fn path_to_string(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}
