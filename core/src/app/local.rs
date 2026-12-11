//! Installing and refreshing addons loaded from local .zip files.

use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use addon_shared::{clean_rel_path, AddonInfo};
use anyhow::{anyhow, bail, Context, Result};

use crate::{
    api::{Api, RemoteAddon},
    installer,
    settings::{ManagedAddon, Source},
    spool::Spool,
    MutexExt, RwLockExt,
};

use super::ops::{apply_from, rescan_detected_async};
use super::rows::human_size;
use super::{local_change, Shared};
/// Maximum size accepted for a sibling `<zip>.kdl` config file (256 KiB).
const MAX_LOCAL_KDL_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalZipStamp {
    zip_len: u64,
    zip_modified: Option<SystemTime>,
    kdl_stamp: Option<(u64, Option<SystemTime>)>,
}

fn stat_local_zip_stamp(zip_path: &Path) -> Option<LocalZipStamp> {
    let zip_meta = std::fs::symlink_metadata(zip_path).ok()?;
    if zip_meta.file_type().is_symlink() || !zip_meta.is_file() {
        return None;
    }
    let kdl_path = zip_path.with_extension("kdl");
    let kdl_stamp = match std::fs::symlink_metadata(&kdl_path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => Some((m.len(), m.modified().ok())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        _ => return None,
    };
    Some(LocalZipStamp {
        zip_len: zip_meta.len(),
        zip_modified: zip_meta.modified().ok(),
        kdl_stamp,
    })
}

fn sha256_reader<R: std::io::Read + std::io::Seek>(reader: &mut R, limit: u64) -> Result<(String, u64)> {
    use sha2::{Digest, Sha256};
    reader.rewind().context("rewinding archive stream")?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            bail!("archive is larger than the {} allowed for an addon", human_size(limit));
        }
        hasher.update(&buf[..n]);
    }
    reader.rewind().context("rewinding archive stream")?;
    Ok((hex::encode(hasher.finalize()), total))
}

/// Reads a local zip (and optional sibling `<zip>.kdl`; `sync` ignored) into an [`AddonInfo`].
#[cfg(test)]
pub fn read_local_zip(zip_path: &Path) -> Result<(AddonInfo, Vec<u8>)> {
    let (info, spool, _) = read_local_zip_scanned(zip_path)?;
    Ok((info, spool.into_vec()?))
}

fn read_local_zip_scanned(zip_path: &Path) -> Result<(AddonInfo, Spool, installer::ScannedArchive)> {
    use std::io::Read;
    let zip_meta =
        std::fs::symlink_metadata(zip_path).with_context(|| format!("could not read {}", zip_path.display()))?;
    if zip_meta.file_type().is_symlink() {
        bail!("refusing to follow symlink for {}", zip_path.display());
    }
    if !zip_meta.is_file() {
        bail!("{} is not a regular file", zip_path.display());
    }
    let mut file = std::fs::File::open(zip_path).with_context(|| format!("could not read {}", zip_path.display()))?;
    let fmeta = file
        .metadata()
        .with_context(|| format!("could not read {}", zip_path.display()))?;
    if !fmeta.is_file() {
        bail!("{} is not a regular file", zip_path.display());
    }
    if fmeta.len() > crate::api::MAX_ZIP_BYTES {
        bail!(
            "{} is larger than the {} allowed for an addon",
            zip_path.display(),
            human_size(crate::api::MAX_ZIP_BYTES)
        );
    }
    let (sha256, size) = sha256_reader(&mut file, crate::api::MAX_ZIP_BYTES)
        .with_context(|| format!("could not read {}", zip_path.display()))?;
    let file_name = zip_path
        .file_name()
        .and_then(|s| s.to_str())
        .with_context(|| format!("{} has a name that is not plain text", zip_path.display()))?;
    // Everything before the last dot, so `.zip` gives an empty name.
    let stem = file_name.rsplit_once('.').map_or(file_name, |(s, _)| s);

    let config_path = zip_path.with_extension("kdl");
    let config_text = match std::fs::symlink_metadata(&config_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to follow symlink for {}", config_path.display());
            }
            if !meta.is_file() {
                bail!("{} is not a regular file", config_path.display());
            }
            let f = std::fs::File::open(&config_path)
                .with_context(|| format!("could not read {}", config_path.display()))?;
            let mut raw = Vec::new();
            f.take(MAX_LOCAL_KDL_BYTES + 1)
                .read_to_end(&mut raw)
                .with_context(|| format!("could not read {}", config_path.display()))?;
            if raw.len() as u64 > MAX_LOCAL_KDL_BYTES {
                bail!(
                    "{} is larger than the {} allowed for an addon config",
                    config_path.display(),
                    human_size(MAX_LOCAL_KDL_BYTES)
                );
            }
            String::from_utf8(raw).with_context(|| format!("{} is not valid UTF-8", config_path.display()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("could not read {}", config_path.display())),
    };
    let doc: Option<kdl::KdlDocument> = config_text.parse().ok();
    let declared = |key: &str| {
        doc.as_ref()
            .and_then(|d| d.get_arg(key))
            .and_then(|v| v.as_string())
            .map(str::to_string)
    };
    // The id: from the config, else the file name with odd characters replaced.
    let id = declared("id").unwrap_or_else(|| {
        stem.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_start_matches('.')
            .to_string()
    });
    if !addon_shared::is_valid_id(&id) {
        bail!(
            "{id:?} can't be used as an addon id; rename the zip, or set id in {}",
            config_path.display()
        );
    }
    let config = addon_shared::config::parse_config(&config_text, &id)
        .with_context(|| format!("in {}", config_path.display()))?;
    let path = if declared("path").is_some() {
        config.path
    } else {
        if stem.is_empty()
            || stem == "."
            || stem == ".."
            || stem.ends_with('.')
            || stem.ends_with(' ')
            || clean_rel_path(stem).as_deref() != Some(stem)
        {
            bail!("invalid addon folder name derived from zip file name {file_name:?}");
        }
        stem.to_string()
    };
    let scanned = installer::inspect_zip_reader(&mut file).with_context(|| format!("in {}", zip_path.display()))?;
    let lua_meta = scanned.main_lua().clone();
    let spool = Spool::from_disk_file(file, size)?;
    let info = AddonInfo {
        id,
        name: config.name.or(lua_meta.name).unwrap_or_else(|| stem.to_string()),
        alias: config.alias.unwrap_or_default(),
        version: config
            .version
            .or(lua_meta.version)
            .unwrap_or_else(|| sha256[..8].to_string()),
        // Release numbers are for signed server releases; ignored here.
        release: None,
        description: config.description.or(lua_meta.description).unwrap_or_default(),
        long_description: config.long_description.unwrap_or_default(),
        release_notes: config.release_notes,
        path,
        tags: config.tags,
        author: config.author.or(lua_meta.author).unwrap_or_default(),
        repo: config.repo.unwrap_or_default(),
        branch: config.branch.unwrap_or_default(),
        icon: config.icon,
        dependencies: config.dependencies,
        keywords: config.keywords,
        warning: config.warning,
        library: config.library,
        kofi: config.kofi,
        added_at: config.added_at,
        published_at: config.published_at,
        commit: config.commit,
        downloads: config.downloads,
        like_percentage: config.like_percentage,
        votes: config.votes,
        size,
        sha256,
        sync: Vec::new(),
        data_key: None,
        min_data_release: None,
        data_release: None,
        data_expires_at: None,
        data_signature: None,
        restricted: false,
        signature: None,
    };
    Ok((info, spool, scanned))
}

/// Expands a leading `~`, `~/`, or `~\` to the user's home directory.
pub(crate) fn expand_tilde(text: &str) -> Result<PathBuf> {
    let rest = text
        .strip_prefix("~/")
        .or_else(|| text.strip_prefix("~\\"))
        .or((text == "~").then_some(""));
    match rest {
        Some(sub) => Ok(dirs::home_dir()
            .ok_or_else(|| anyhow!("could not find your home folder"))?
            .join(sub)),
        None => Ok(PathBuf::from(text)),
    }
}

/// Canonicalizes `path` and strips the Windows `\\?\` verbatim prefix when safe.
fn canonicalize_clean(path: &Path) -> std::io::Result<PathBuf> {
    let canonical = path.canonicalize()?;
    #[cfg(windows)]
    {
        if let Some(s) = canonical.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                if !stripped.starts_with("UNC\\") && stripped.len() < 248 {
                    return Ok(PathBuf::from(stripped));
                }
            }
        }
    }
    Ok(canonical)
}

/// Installs (or reinstalls) an addon from a zip file on this computer.
pub async fn install_local(shared: &Shared, api: &Api, zip_path: &str) -> Result<String> {
    let text = zip_path.trim();
    if text.is_empty() {
        bail!("Type the path of a .zip file, or use Browse.");
    }
    let expanded = expand_tilde(text)?;
    if !expanded.is_absolute() {
        bail!("Give the full path of the zip, like /home/you/Downloads/addon.zip");
    }
    if let Ok(meta) = std::fs::symlink_metadata(&expanded) {
        if meta.file_type().is_symlink() {
            bail!("refusing to install from symlinked zip {}", expanded.display());
        }
    }
    let path = canonicalize_clean(&expanded).with_context(|| format!("could not find {}", expanded.display()))?;
    if path.to_str().is_none() {
        // The path is remembered as text in the settings file.
        bail!(
            "{} has characters in its path that can't be saved; move the zip somewhere else",
            path.display()
        );
    }
    let read_path = path.clone();
    let (info, spool, scanned) = tokio::task::spawn_blocking(move || read_local_zip_scanned(&read_path))
        .await
        .context("reading the zip failed")??;
    let source = Source::local(&path);
    {
        let mut app = shared.write_or_recover();
        if let Some(m) = app.settings.addon(&info.id).filter(|m| m.source.url != source.url) {
            let from = match m.source.local_path() {
                Some(zip) => zip.display().to_string(),
                None => m.source.name.clone(),
            };
            bail!(
                "An addon with the id {:?} ({}) is already installed from {from}. Remove it first.",
                info.id,
                m.name
            );
        }
        app.local.insert(info.id.clone(), Ok(info.clone()));
    }
    let remote = RemoteAddon::from_signed(info.clone());
    let outcome = apply_from(shared, api, &source, &remote, true, Some(spool), Some(scanned)).await?;
    rescan_detected_async(shared).await;
    let dest = shared
        .read_or_recover()
        .settings
        .addon(&info.id)
        .map(|m| m.install_dir.clone())
        .unwrap_or_default();
    Ok(outcome.describe(&info, &dest))
}

pub(crate) fn github_addon_id(repo_name: &str) -> String {
    repo_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_start_matches('.')
        .to_ascii_lowercase()
}

/// Installs or updates an addon directly from a GitHub URL or `owner/repo[@branch]`.
pub async fn install_github(
    shared: &Shared,
    api: &Api,
    raw_url: &str,
    branch_override: &str,
    folder_override: &str,
) -> Result<String> {
    let target = crate::api::parse_github_url(raw_url, branch_override)?;
    let folder = {
        let custom = folder_override.trim();
        let candidate = if custom.is_empty() {
            target.repo_name.as_str()
        } else {
            custom
        };
        if candidate.is_empty()
            || candidate == "."
            || candidate == ".."
            || candidate.ends_with('.')
            || candidate.ends_with(' ')
            || clean_rel_path(candidate).as_deref() != Some(candidate)
            || candidate.contains('/')
        {
            bail!("invalid addon folder name {candidate:?}");
        }
        candidate.to_string()
    };
    let id = github_addon_id(&target.repo_name);
    if !addon_shared::is_valid_id(&id) {
        bail!("could not derive a valid addon id from {:?}", target.repo_name);
    }

    let source = Source::github(target.canonical_url());
    let github_web_url = {
        let app = shared.read_or_recover();
        if app.settings.default_install_dir.is_none() {
            bail!("Choose an addon folder under Settings before installing addons.");
        }
        if let Some(m) = app.settings.addon(&id).filter(|m| m.source.url != source.url) {
            let from = match m.source.local_path() {
                Some(zip) => zip.display().to_string(),
                None => m.source.name.clone(),
            };
            bail!(
                "An addon with the id {:?} ({}) is already installed from {from}. Remove it first.",
                id,
                m.name
            );
        }
        app.github_web_url.clone()
    };

    let mut spool = api.download_github_archive_spool(&github_web_url, &target).await?;
    let repo_label = target.repo.clone();
    let (spool, scanned, sha256, size) = tokio::task::spawn_blocking(move || -> Result<_> {
        let (sha256, size) = sha256_reader(&mut spool, crate::api::MAX_ZIP_BYTES)
            .with_context(|| format!("hashing GitHub archive for {repo_label}"))?;
        let scanned =
            installer::inspect_zip_reader(&mut spool).with_context(|| format!("in GitHub archive for {repo_label}"))?;
        Ok((spool, scanned, sha256, size))
    })
    .await
    .context("validating downloaded GitHub archive failed")??;
    let lua_meta = scanned.main_lua().clone();
    let version = lua_meta
        .version
        .or_else(|| target.version_hint().map(str::to_string))
        .unwrap_or_else(|| sha256[..8].to_string());
    let info = AddonInfo {
        id: id.clone(),
        name: lua_meta.name.unwrap_or_else(|| target.repo_name.clone()),
        alias: String::new(),
        version,
        release: None,
        description: lua_meta.description.unwrap_or_default(),
        long_description: String::new(),
        release_notes: None,
        path: folder,
        tags: Vec::new(),
        author: lua_meta.author.unwrap_or_default(),
        repo: target.repo.clone(),
        branch: target.branch_hint().to_string(),
        icon: None,
        dependencies: Vec::new(),
        keywords: Vec::new(),
        warning: None,
        library: false,
        kofi: None,
        added_at: None,
        published_at: None,
        commit: None,
        downloads: None,
        like_percentage: None,
        votes: None,
        size,
        sha256,
        sync: Vec::new(),
        data_key: None,
        min_data_release: None,
        data_release: None,
        data_expires_at: None,
        data_signature: None,
        restricted: false,
        signature: None,
    };
    let remote = RemoteAddon::from_signed(info.clone());
    let outcome = apply_from(shared, api, &source, &remote, true, Some(spool), Some(scanned)).await?;
    rescan_detected_async(shared).await;
    let dest = shared
        .read_or_recover()
        .settings
        .addon(&info.id)
        .map(|m| m.install_dir.clone())
        .unwrap_or_default();
    Ok(outcome.describe(&info, &dest))
}

/// Re-reads local addon zips, skipping unchanged files via `(mtime, size)` and keeping file handles only when a reinstall is needed.
pub(crate) async fn refresh_local(shared: &Shared) -> Vec<(ManagedAddon, Result<(AddonInfo, Option<Spool>), String>)> {
    let locals: Vec<ManagedAddon> = shared
        .read_or_recover()
        .settings
        .addons
        .iter()
        .filter(|m| m.source.local_path().is_some())
        .cloned()
        .collect();
    let mut results = Vec::new();
    for record in locals {
        let zip = record.source.local_path().expect("filtered above");
        let cached_info = {
            let app = shared.read_or_recover();
            let cache = app.local_zip_cache.lock_or_recover();
            cache.get(&zip).cloned()
        };
        let zip_for_task = zip.clone();
        let record_for_task = record.clone();
        let read = tokio::task::spawn_blocking(move || -> Result<(AddonInfo, Option<Spool>, Option<LocalZipStamp>)> {
            let stamp = stat_local_zip_stamp(&zip_for_task);
            if let (Some(ref cur), Some((ref prev, ref info))) = (&stamp, &cached_info) {
                if cur == prev && info.id == record_for_task.id && local_change(&record_for_task, info).is_none() {
                    return Ok((info.clone(), None, stamp));
                }
            }
            let (info, spool, _) = read_local_zip_scanned(&zip_for_task)?;
            Ok((info, Some(spool), stamp))
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| format!("{e:#}")));

        if let Ok((ref info, _, Some(ref stamp))) = read {
            let app = shared.read_or_recover();
            let mut cache = app.local_zip_cache.lock_or_recover();
            if cache.len() >= 128 && !cache.contains_key(&zip) {
                cache.clear();
            }
            cache.insert(zip.clone(), (stamp.clone(), info.clone()));
        } else {
            shared.read_or_recover().local_zip_cache.lock_or_recover().remove(&zip);
        }

        // The zip must still be the same addon.
        let read = read.and_then(|(info, spool, _)| {
            if info.id == record.id {
                let needed_spool = if local_change(&record, &info).is_some() {
                    spool
                } else {
                    None
                };
                Ok((info, needed_spool))
            } else {
                Err(format!("the zip now holds a different addon ({})", info.id))
            }
        });
        shared.write_or_recover().local.insert(
            record.id.clone(),
            read.as_ref().map(|(info, _)| info.clone()).map_err(Clone::clone),
        );
        results.push((record, read));
    }
    results
}
