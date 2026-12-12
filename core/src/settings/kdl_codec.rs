//! KDL serialization, parsing, and atomic persistence for `Settings`.

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use kdl::{KdlDocument, KdlNode};

use super::*;

/// Single source of truth for `ManagedAddon` scalar/list fields shared by KDL writer and parser
/// (in exact serialization order, preserving `settings.kdl` layout).
macro_rules! for_addon_fields {
    ($cb:ident) => {
        $cb!(
            str  alias            => "alias",
            str  description      => "description",
            str  long_description => "long-description",
            req  version          => "version",
            num  release          => "release",
            num  data_release     => "data-release",
            opt  published_at     => "published-at",
            opt  added_at         => "added-at",
            opt  commit           => "commit",
            str  path             => "path",
            str  author           => "author",
            str  repo             => "repo",
            str  branch           => "branch",
            opt  icon             => "icon",
            list tags             => "tags",
            list keywords         => "keywords",
            list dependencies     => "dependencies",
            opt  warning          => "warning",
            flag library          => "library",
            opt  kofi             => "kofi",
            num  downloads        => "downloads",
            pct  like_percentage  => "like-percentage",
            num  votes            => "votes",
            flag disabled         => "disabled",
        )
    };
}

impl Settings {
    pub fn parse(text: &str) -> Result<Self> {
        let doc: KdlDocument = text
            .parse()
            .map_err(|e: kdl::KdlError| anyhow!("{}", describe_kdl_error(&e)))?;
        let mut s = Settings::default();
        macro_rules! assign_opt {
            ($dst:expr, $expr:expr) => {
                if let Some(v) = $expr? {
                    $dst = v;
                }
            };
        }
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
                        s.default_install_dir = Some(dir);
                    }
                    assign_opt!(s.auto_detect_install_dir, parse_bool_prop(node, "auto-detect"));
                }
                "auto-detect-install-dir" => {
                    s.auto_detect_install_dir = parse_bool_arg(node, "auto-detect-install-dir")?;
                }
                "autostart-prompted" => s.autostart_prompted = parse_bool_arg(node, "autostart-prompted")?,
                "auto-update" => {
                    s.auto_update = parse_bool_arg(node, "auto-update")?;
                    assign_opt!(s.update_interval_minutes, parse_interval_minutes(node));
                    assign_opt!(s.tray_notifications, parse_bool_prop(node, "notifications"));
                }
                "window" => {
                    let dim = |key: &str, min: u32, max: u32| -> Result<Option<u32>> {
                        node.get(key)
                            .map(|v| {
                                v.as_integer()
                                    .and_then(|n| u32::try_from(n).ok())
                                    .with_context(|| format!("window {key} needs a positive whole number"))
                                    .map(|n| n.clamp(min, max))
                            })
                            .transpose()
                    };
                    if let (Some(w), Some(h)) = (
                        dim("width", MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH)?,
                        dim("height", MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT)?,
                    ) {
                        s.window_width = Some(w);
                        s.window_height = Some(h);
                    }
                }
                "appearance" => {
                    assign_opt!(s.accent, parse_accent(node));
                    assign_opt!(
                        s.theme,
                        parse_str_prop(node, "theme", "a word like \"dark\"", |t| {
                            ThemePreset::from_key(t).with_context(|| {
                                format!("theme {t:?} must be dark, midnight, light, high-contrast or custom")
                            })
                        })
                    );
                    assign_opt!(s.renderer, parse_renderer(node));
                }
                "theme-colors" => {
                    for (slot, dst) in [
                        ("window", &mut s.custom_theme.window),
                        ("bar", &mut s.custom_theme.bar),
                        ("card", &mut s.custom_theme.card),
                        ("text", &mut s.custom_theme.text),
                    ] {
                        *dst = node
                            .get(slot)
                            .map(|v| {
                                let text = v
                                    .as_string()
                                    .with_context(|| format!("theme-colors {slot} needs a colour like \"#17171a\""))?;
                                normalize_color(text).with_context(|| {
                                    format!("theme-colors {slot} {text:?} is not a colour like #17171a")
                                })
                            })
                            .transpose()?;
                    }
                }
                "list" => {
                    assign_opt!(s.sort, parse_sort(node));
                    assign_opt!(s.descending, parse_order(node));
                    assign_opt!(s.installed_first, parse_bool_prop(node, "installed-first"));
                    assign_opt!(s.view_mode, parse_view(node));
                    assign_opt!(s.sidebar_open, parse_bool_prop(node, "sidebar"));
                    if let Some(sel) =
                        parse_str_prop(node, "selected-source", "a quoted string", |t| Ok(t.to_string()))?
                    {
                        s.selected_source = Some(sel);
                    }
                }
                "development" => {
                    s.allow_http = parse_bool_prop(node, "allow-http")?.unwrap_or(false);
                    s.allow_unsigned = parse_bool_prop(node, "allow-unsigned")?.unwrap_or(false);
                }
                "aac-api" => {
                    if let Some(v) = node.get(0) {
                        s.check_aac_api = v.as_bool().context("aac-api needs #true or #false")?;
                    }
                    if let Some(v) = node.get("path") {
                        let trimmed = v.as_string().context("aac-api path needs a quoted file path")?.trim();
                        s.aac_api_spec_path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
                    }
                }
                "trusted-certificate" => {
                    s.trusted_certificate =
                        Some(PathBuf::from(arg(node, 0).context("trusted-certificate needs a file")?));
                }
                "self-update" => parse_self_update(node, &mut s.self_update)?,
                "source" => s.sources.push(parse_source(node)?),
                "seeded-source" => {
                    let norm = arg(node, 0)
                        .context("seeded-source needs a url")?
                        .trim()
                        .trim_end_matches('/');
                    if !norm.is_empty() {
                        s.seeded_sources.push(norm.to_string());
                    }
                }
                "reviewed-bundled-config" => {
                    let norm = arg(node, 0)
                        .context("reviewed-bundled-config needs a sha256")?
                        .trim()
                        .to_ascii_lowercase();
                    if !norm.is_empty() {
                        s.reviewed_bundled_configs.push(norm);
                    }
                }
                "addon" => {
                    let addon = parse_addon(node)?;
                    if s.addon(&addon.id).is_some() {
                        bail!("addon {:?} is listed twice", addon.id);
                    }
                    s.addons.push(addon);
                }
                _ => {} // Unknown settings are ignored (and dropped on save).
            }
        }
        s.seeded_sources.sort();
        s.seeded_sources.dedup();
        s.reviewed_bundled_configs.sort();
        s.reviewed_bundled_configs.dedup();
        Ok(s)
    }

    pub fn to_kdl(&self) -> String {
        let mut out = String::from(
            "// add on me settings. The app rewrites this file whenever something changes;\n\
             // edit it by hand only while the app is closed.\n",
        );
        if let Some(dir) = &self.default_install_dir {
            let _ = writeln!(
                out,
                "default-install-dir {} auto-detect={}",
                kdl_string(&path_to_string(dir)),
                kdl_bool(self.auto_detect_install_dir),
            );
        } else if !self.auto_detect_install_dir {
            out += "auto-detect-install-dir #false\n";
        }
        if self.autostart_prompted {
            out += "autostart-prompted #true\n";
        }
        let _ = writeln!(
            out,
            "auto-update {} interval-minutes={} notifications={}",
            kdl_bool(self.auto_update),
            self.update_interval_minutes,
            kdl_bool(self.tray_notifications),
        );
        let su = &self.self_update;
        if !su.enabled || su.url.is_some() || su.key.is_some() || su.min_release > 0 {
            let _ = write!(out, "self-update enabled={}", kdl_bool(su.enabled));
            if let Some(url) = &su.url {
                let _ = write!(out, " url={}", kdl_string(url));
            }
            if let Some(key) = &su.key {
                let _ = write!(out, " key={}", kdl_string(key));
            }
            if su.min_release > 0 {
                let _ = write!(out, " min-release={}", su.min_release);
            }
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "appearance accent={} theme={} renderer={}",
            kdl_string(&self.accent),
            kdl_string(self.theme.key()),
            kdl_string(self.renderer.key()),
        );
        if !self.custom_theme.is_empty() {
            out += "theme-colors";
            for (k, v) in [
                ("window", &self.custom_theme.window),
                ("bar", &self.custom_theme.bar),
                ("card", &self.custom_theme.card),
                ("text", &self.custom_theme.text),
            ] {
                if let Some(c) = v {
                    let _ = write!(out, " {k}={}", kdl_string(c));
                }
            }
            out.push('\n');
        }
        if let (Some(w), Some(h)) = (self.window_width, self.window_height) {
            let _ = writeln!(
                out,
                "window width={} height={}",
                w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH),
                h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT),
            );
        }
        let _ = write!(
            out,
            "list sort={} order={} installed-first={} view={} sidebar={}",
            kdl_string(self.sort.key()),
            kdl_string(if self.descending { "descending" } else { "ascending" }),
            kdl_bool(self.installed_first),
            kdl_string(self.view_mode.key()),
            kdl_bool(self.sidebar_open),
        );
        if let Some(sel) = &self.selected_source {
            let _ = write!(out, " selected-source={}", kdl_string(sel));
        }
        out.push('\n');
        let _ = writeln!(
            out,
            "development allow-http={} allow-unsigned={}",
            kdl_bool(self.allow_http),
            kdl_bool(self.allow_unsigned),
        );
        if self.check_aac_api || self.aac_api_spec_path.is_some() {
            let _ = write!(out, "aac-api {}", kdl_bool(self.check_aac_api));
            if let Some(p) = &self.aac_api_spec_path {
                let _ = write!(out, " path={}", kdl_string(&path_to_string(p)));
            }
            out.push('\n');
        }
        if let Some(ca) = &self.trusted_certificate {
            let _ = writeln!(out, "trusted-certificate {}", kdl_string(&path_to_string(ca)));
        }
        for source in &self.sources {
            let _ = writeln!(out, "{}", source_line(source));
        }
        for url in &self.seeded_sources {
            let _ = writeln!(out, "seeded-source {}", kdl_string(url));
        }
        for sha in &self.reviewed_bundled_configs {
            let _ = writeln!(out, "reviewed-bundled-config {}", kdl_string(sha));
        }
        for addon in &self.addons {
            write_addon_kdl(&mut out, addon);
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

fn parse_self_update(node: &KdlNode, su: &mut SelfUpdateSettings) -> Result<()> {
    if let Some(v) = node.get("enabled") {
        su.enabled = v.as_bool().context("self-update enabled= needs #true or #false")?;
    }
    if let Some(v) = node.get("url") {
        let trimmed = v
            .as_string()
            .context("self-update url= needs a quoted address")?
            .trim()
            .trim_end_matches('/');
        if !trimmed.is_empty() {
            su.url = Some(trimmed.to_string());
        }
    }
    if let Some(v) = node.get("key") {
        let text = v.as_string().context("self-update key= needs a quoted key")?;
        if addon_shared::parse_public_key(text).is_none() {
            bail!("self-update key {text:?} is not a publisher key (ed25519:…)");
        }
        su.key = Some(text.trim().to_string());
    }
    if let Some(v) = node.get("min-release") {
        su.min_release = v
            .as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .context("self-update min-release= needs a whole number")?;
    }
    Ok(())
}

fn write_addon_kdl(out: &mut String, a: &ManagedAddon) {
    let _ = writeln!(out, "addon {} {{", kdl_string(&a.id));
    let _ = writeln!(out, "    name {}", kdl_string(&a.name));
    macro_rules! write_fields {
        ($($kind:ident $f:ident => $k:literal),* $(,)?) => {{
            $(write_fields!(@one $kind $f => $k);)*
        }};
        (@one req  $f:ident => $k:literal) => { let _ = writeln!(out, "    {} {}", $k, kdl_string(&a.$f)); };
        (@one str  $f:ident => $k:literal) => { if !a.$f.is_empty() { let _ = writeln!(out, "    {} {}", $k, kdl_string(&a.$f)); } };
        (@one opt  $f:ident => $k:literal) => { if let Some(s) = a.$f.as_deref() { let _ = writeln!(out, "    {} {}", $k, kdl_string(s)); } };
        (@one num  $f:ident => $k:literal) => { if let Some(n) = a.$f { let _ = writeln!(out, "    {} {n}", $k); } };
        (@one pct  $f:ident => $k:literal) => { if let Some(n) = a.$f { let _ = writeln!(out, "    {} {n}", $k); } };
        (@one flag $f:ident => $k:literal) => { if a.$f { out.push_str(concat!("    ", $k, " #true\n")); } };
        (@one list $f:ident => $k:literal) => { push_kdl_list(out, $k, &a.$f); };
    }
    for_addon_fields!(write_fields);
    let _ = writeln!(out, "    sha256 {}", kdl_string(&a.sha256));
    let _ = writeln!(out, "    {}", source_line(&a.source));
    let _ = writeln!(out, "    install-dir {}", kdl_string(&path_to_string(&a.install_dir)));
    for chunk in a.files.chunks(32) {
        push_kdl_list(out, "files", chunk);
    }
    if !a.synced.is_empty() {
        out.push_str("    synced {\n");
        for s in &a.synced {
            let _ = writeln!(
                out,
                "        file {} sha256={}",
                kdl_string(&s.target),
                kdl_string(&s.sha256)
            );
        }
        out.push_str("    }\n");
    }
    if !a.sync_disabled.is_empty() {
        out.push_str("    sync-disabled {\n");
        for target in &a.sync_disabled {
            let _ = writeln!(out, "        file {}", kdl_string(target));
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n");
}

pub(super) fn describe_kdl_error(e: &kdl::KdlError) -> String {
    let parts: Vec<String> = e
        .diagnostics
        .iter()
        .map(|d| {
            let msg = d.message.as_deref().unwrap_or("syntax error");
            let line = e.input.bytes().take(d.span.offset()).filter(|b| *b == b'\n').count() + 1;
            format!("{msg} on line {line}")
        })
        .collect();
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

fn parse_str_prop<T>(
    node: &KdlNode,
    key: &str,
    expect: &str,
    convert: impl FnOnce(&str) -> Result<T>,
) -> Result<Option<T>> {
    let Some(v) = node.get(key) else {
        return Ok(None);
    };
    let text = v.as_string().with_context(|| format!("{key} needs {expect}"))?;
    convert(text).map(Some)
}

pub(super) fn parse_bool_arg(node: &KdlNode, label: &str) -> Result<bool> {
    node.get(0)
        .and_then(|v| v.as_bool())
        .with_context(|| format!("{label} needs #true or #false"))
}

pub(super) fn parse_bool_prop(node: &KdlNode, key: &str) -> Result<Option<bool>> {
    node.get(key)
        .map(|v| v.as_bool().with_context(|| format!("{key} needs #true or #false")))
        .transpose()
}

pub(super) fn parse_interval_minutes(node: &KdlNode) -> Result<Option<u32>> {
    let Some(v) = node.get("interval-minutes") else {
        return Ok(None);
    };
    let minutes = v.as_integer().context("interval-minutes needs a whole number")?;
    if !(MIN_INTERVAL_MINUTES as i128..=MAX_INTERVAL_MINUTES as i128).contains(&minutes) {
        bail!("interval-minutes must be between {MIN_INTERVAL_MINUTES} and {MAX_INTERVAL_MINUTES}");
    }
    Ok(Some(minutes as u32))
}

pub(super) fn parse_accent(node: &KdlNode) -> Result<Option<String>> {
    parse_str_prop(node, "accent", "a colour like \"#ff7eb6\"", |text| {
        normalize_color(text).with_context(|| format!("accent {text:?} is not a colour like #ff7eb6"))
    })
}

pub(super) fn parse_renderer(node: &KdlNode) -> Result<Option<Renderer>> {
    parse_str_prop(node, "renderer", "a word like \"software\"", |text| {
        Renderer::from_key(text).with_context(|| format!("renderer {text:?} must be software or opengl"))
    })
}

pub(super) fn parse_sort(node: &KdlNode) -> Result<Option<SortBy>> {
    parse_str_prop(node, "sort", "a word like \"name\"", |text| {
        SortBy::from_key(text).with_context(|| {
            format!("sort {text:?} must be name, tag, status, size, downloads, rating, updated or added")
        })
    })
}

pub(super) fn parse_order(node: &KdlNode) -> Result<Option<bool>> {
    node.get("order")
        .map(|v| match v.as_string() {
            Some("ascending") => Ok(false),
            Some("descending") => Ok(true),
            _ => bail!("order must be \"ascending\" or \"descending\""),
        })
        .transpose()
}

pub(super) fn parse_view(node: &KdlNode) -> Result<Option<ViewMode>> {
    parse_str_prop(node, "view", "\"list\" or \"grid\"", |text| {
        ViewMode::from_key(text).with_context(|| format!("view {text:?} must be list or grid"))
    })
}

fn push_kdl_list(out: &mut String, key: &str, vals: &[String]) {
    if !vals.is_empty() {
        let _ = write!(out, "    {key}");
        for v in vals {
            let _ = write!(out, " {}", kdl_string(v));
        }
        out.push('\n');
    }
}

pub(super) fn parse_source(node: &KdlNode) -> Result<Source> {
    let name = arg(node, 0).context("a source needs a name, like: source \"Main\" url=\"http://…\"")?;
    let url = node
        .get("url")
        .and_then(|v| v.as_string())
        .with_context(|| format!("source {name:?} needs url=\"https://…\""))?;
    let kind = parse_str_prop(node, "kind", "\"signed\" or \"classic\"", |text| {
        SourceKind::from_key(text).with_context(|| format!("source {name:?}: kind {text:?} must be signed or classic"))
    })?
    .unwrap_or(SourceKind::Signed);
    let key = parse_str_prop(node, "key", "a quoted key", |text| {
        if addon_shared::parse_public_key(text).is_none() {
            bail!("source {name:?}: key {text:?} is not a publisher key (ed25519:…)");
        }
        Ok(text.to_string())
    })?;
    let auto_update = node
        .get("auto-update")
        .map(|v| {
            v.as_bool()
                .with_context(|| format!("source {name:?}: auto-update= needs #true or #false"))
        })
        .transpose()?
        .unwrap_or(false);
    Ok(Source {
        name: name.to_string(),
        url: url.to_string(),
        key,
        kind,
        auto_update,
    })
}

fn positional_strings(node: &KdlNode, err_msg: &str) -> Result<Vec<String>> {
    node.entries()
        .iter()
        .filter(|e| e.name().is_none())
        .map(|e| {
            e.value()
                .as_string()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("{err_msg}"))
        })
        .collect()
}

fn parse_addon_files(kids: &KdlDocument) -> Result<Vec<String>> {
    let mut files = Vec::new();
    for node in kids.nodes().iter().filter(|n| n.name().value() == "files") {
        files.extend(positional_strings(node, "a files entry is not a string")?);
        if let Some(list) = node.children() {
            for n in list.nodes().iter().filter(|n| n.name().value() == "file") {
                let items = positional_strings(n, "a file entry is not a string")?;
                if items.is_empty() {
                    bail!("a file entry has no path");
                }
                files.extend(items);
            }
        }
    }
    Ok(files)
}

fn parse_file_children<T>(
    kids: &KdlDocument,
    block_name: &str,
    mut parse_entry: impl FnMut(&KdlNode) -> Result<T>,
) -> Result<Vec<T>> {
    let Some(list) = kids.get(block_name).and_then(|n| n.children()) else {
        return Ok(Vec::new());
    };
    list.nodes()
        .iter()
        .filter(|n| n.name().value() == "file")
        .map(&mut parse_entry)
        .collect()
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
    let files = parse_addon_files(kids).with_context(ctx)?;
    let synced = parse_file_children(kids, "synced", |n| {
        Ok(SyncedFile {
            target: arg(n, 0).context("a synced file entry has no path")?.to_string(),
            sha256: n
                .get("sha256")
                .and_then(|v| v.as_string())
                .context("a synced file entry has no sha256")?
                .to_string(),
        })
    })
    .with_context(ctx)?;
    let mut sync_disabled = parse_file_children(kids, "sync-disabled", |n| {
        arg(n, 0)
            .map(str::to_string)
            .ok_or_else(|| anyhow!("a sync-disabled entry has no path"))
    })
    .with_context(ctx)?;
    sync_disabled.sort();
    sync_disabled.dedup();
    let install_dir = PathBuf::from(need("install-dir")?);
    if !install_dir.is_absolute() {
        bail!(
            "addon {id:?}: install-dir must be a full path, not {:?}",
            install_dir.display().to_string()
        );
    }
    macro_rules! read_fields {
        ($($kind:ident $f:ident => $k:literal),* $(,)?) => {
            ManagedAddon {
                id: id.to_string(),
                name: child_arg(kids, "name").unwrap_or(id).to_string(),
                sha256: need("sha256")?,
                source,
                install_dir,
                files,
                synced,
                sync_disabled,
                $($f: read_fields!(@one $kind $k),)*
            }
        };
        (@one req  $k:literal) => { child_arg(kids, $k).unwrap_or("").to_string() };
        (@one str  $k:literal) => { child_arg(kids, $k).unwrap_or("").to_string() };
        (@one opt  $k:literal) => { child_arg(kids, $k).map(str::to_string) };
        (@one num  $k:literal) => {
            kids.get_arg($k)
                .map(|v| {
                    v.as_integer()
                        .and_then(|n| u64::try_from(n).ok())
                        .ok_or_else(|| anyhow!("{} must be a whole number", $k))
                        .with_context(ctx)
                })
                .transpose()?
        };
        (@one pct  $k:literal) => {
            kids.get_arg($k)
                .map(|v| {
                    v.as_integer()
                        .and_then(|n| u8::try_from(n).ok())
                        .filter(|&n| n <= 100)
                        .ok_or_else(|| anyhow!("{} must be a whole number from 0 to 100", $k))
                        .with_context(ctx)
                })
                .transpose()?
        };
        (@one flag $k:literal) => {
            kids.get_arg($k)
                .map(|v| {
                    v.as_bool()
                        .ok_or_else(|| anyhow!("{} must be #true or #false", $k))
                        .with_context(ctx)
                })
                .transpose()?
                .unwrap_or(false)
        };
        (@one list $k:literal) => {
            kids.get($k)
                .map(|n| positional_strings(n, concat!($k, " must be quoted")).with_context(ctx))
                .transpose()?
                .unwrap_or_default()
        };
    }
    Ok(for_addon_fields!(read_fields))
}

pub(crate) fn source_line(source: &Source) -> String {
    let mut line = format!("source {} url={}", kdl_string(&source.name), kdl_string(&source.url));
    if source.kind != SourceKind::Signed {
        let _ = write!(line, " kind={}", kdl_string(source.kind.key()));
    }
    if let Some(key) = &source.key {
        let _ = write!(line, " key={}", kdl_string(key));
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
