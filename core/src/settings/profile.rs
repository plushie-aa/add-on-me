//! Exportable/importable `.kdl` addon profile snapshots.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use kdl::KdlDocument;

use super::kdl_codec::{arg, describe_kdl_error, parse_source};
use super::*;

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
                    if !parsed.username().is_empty() || parsed.password().is_some() {
                        bail!("source {:?} url may not include credentials", src.name);
                    }
                    src.url = parsed.as_str().trim_end_matches('/').to_string();
                    if !profile.sources.iter().any(|s| s.url == src.url) {
                        profile.sources.push(src);
                    }
                }
                "addon" => {
                    let id = arg(node, 0).context("an addon entry needs an id")?.trim().to_string();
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
                    if !parsed.username().is_empty() || parsed.password().is_some() {
                        bail!("addon {id:?} source url may not include credentials");
                    }
                    let source_url = parsed.as_str().trim_end_matches('/').to_string();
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
        let bytes = addon_shared::read_bounded_no_symlink(path, MAX_PROFILE_BYTES, "profile")
            .with_context(|| format!("reading profile {}", path.display()))?;
        let text =
            String::from_utf8(bytes).with_context(|| format!("profile {} is not valid UTF-8", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing profile {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = self.to_kdl();
        crate::write_atomic_file(path, text.as_bytes(), false).with_context(|| format!("writing {}", path.display()))
    }
}
