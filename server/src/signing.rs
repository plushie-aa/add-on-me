//! Offline/live signing, verification, and KDL release metadata updates.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use addon_shared::config::{format_data_signature_file, parse_client_release_config, parse_config};
use addon_shared::{
    has_live_sync, is_valid_id, kdl_quote, parse_public_key, verify, verify_client_release, verify_data, AddonInfo,
    ClientRelease,
};
use anyhow::Context;

use crate::{
    catalog::{
        check_no_symlinks_under, load_client_release, read_addon, read_addons, read_config, AppState,
    },
    CLIENT_DIR, CLIENT_PUBLISHER_KEY_FILE, CLIENT_RELEASE_FILE, CLIENT_SIGNATURE_FILE, DATA_KEY_FILE,
    PUBLISHER_KEY_FILE,
};
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SignOptions {
    pub replace_key: bool,
    pub bump: bool,
    pub only_changed: bool,
    pub version: Option<String>,
    pub expires_at: Option<String>,
    /// Uses `client/client.pub` instead of `publisher.pub` for client releases.
    pub dedicated_client_key: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SignReport {
    pub signed: Vec<AddonInfo>,
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyStatus {
    Ok,
    Unsigned,
    Invalid(String),
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyEntry {
    pub id: String,
    pub version: String,
    pub release: Option<u64>,
    pub status: VerifyStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub public_key: String,
    pub addons: Vec<VerifyEntry>,
    pub client: Option<VerifyEntry>,
    pub publish_checked: bool,
    pub publish_issues: Vec<String>,
}

impl VerifyReport {
    pub fn all_ok(&self) -> bool {
        self.addons.iter().all(|a| a.status == VerifyStatus::Ok)
            && self.client.as_ref().is_none_or(|c| c.status == VerifyStatus::Ok)
            && self.publish_issues.is_empty()
    }
}

/// Verifies all addon and client signatures in `dir` (and `<dir>/.publish` if present).
pub async fn verify_dir(dir: &Path) -> anyhow::Result<VerifyReport> {
    verify_dir_with_publish(dir, None).await
}

/// Verifies all addon and client signatures in `dir` plus publish DB consistency in `publish_dir`
/// (defaulting to `<dir>/.publish` if present).
pub async fn verify_dir_with_publish(dir: &Path, publish_dir: Option<&Path>) -> anyhow::Result<VerifyReport> {
    let scanned = read_addons(dir).await?;
    let key_path = dir.join(PUBLISHER_KEY_FILE);
    let client_key_path = dir.join(CLIENT_DIR).join(CLIENT_PUBLISHER_KEY_FILE);

    let addon_key = match std::fs::read_to_string(&key_path) {
        Ok(key_text) => Some(parse_public_key(&key_text).with_context(|| {
            format!("{} is not a valid publisher key (expected ed25519:<base64>)", key_path.display())
        })?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && scanned.is_empty() && client_key_path.is_file() => None,
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "reading {} (sign the folder first with 'addon-server sign')",
                    key_path.display()
                )
            });
        }
    };

    let mut addons = Vec::new();
    for (path, result) in scanned {
        let fallback_id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        match result {
            Ok(info) => {
                let key = addon_key.expect("addon_key is required when addon zips exist");
                let status = match verify(&info, &key) {
                    Ok(()) => {
                        if has_live_sync(&info) {
                            match info.data_key.as_deref().and_then(parse_public_key) {
                                None => VerifyStatus::Invalid("missing data-key for live synced files".into()),
                                Some(dk) => match verify_data(&info, &dk) {
                                    Ok(()) => VerifyStatus::Ok,
                                    Err(addon_shared::SignatureProblem::Missing) => {
                                        VerifyStatus::Invalid("live data is not signed (run addon-server sign-data)".into())
                                    }
                                    Err(p) => VerifyStatus::Invalid(format!("live data: {p}")),
                                },
                            }
                        } else {
                            VerifyStatus::Ok
                        }
                    }
                    Err(addon_shared::SignatureProblem::Missing) => VerifyStatus::Unsigned,
                    Err(problem) => VerifyStatus::Invalid(problem.to_string()),
                };
                addons.push(VerifyEntry {
                    id: info.id,
                    version: info.version,
                    release: info.release,
                    status,
                });
            }
            Err(e) => addons.push(VerifyEntry {
                id: fallback_id,
                version: String::new(),
                release: None,
                status: VerifyStatus::Error(format!("{e:#}")),
            }),
        }
    }

    let mut client_key_used = None;
    let client = if has_client_release(dir) {
        let client_verifying = if client_key_path.is_file() {
            let ck_text = std::fs::read_to_string(&client_key_path)
                .with_context(|| format!("reading {}", client_key_path.display()))?;
            parse_public_key(&ck_text).with_context(|| {
                format!(
                    "{} is not a valid publisher key (expected ed25519:<base64>)",
                    client_key_path.display()
                )
            })?
        } else {
            addon_key.with_context(|| {
                format!(
                    "reading {} (sign the folder first with 'addon-server sign')",
                    key_path.display()
                )
            })?
        };
        client_key_used = Some(client_verifying);
        let state = AppState::new(dir.to_path_buf());
        Some(match load_client_release(&state).await {
            Ok(Some((rel, _))) => {
                let status = match verify_client_release(&rel, &client_verifying) {
                    Ok(()) => VerifyStatus::Ok,
                    Err(addon_shared::SignatureProblem::Missing) => VerifyStatus::Unsigned,
                    Err(problem) => VerifyStatus::Invalid(problem.to_string()),
                };
                VerifyEntry {
                    id: "client".into(),
                    version: rel.version,
                    release: Some(rel.release),
                    status,
                }
            }
            Ok(None) => VerifyEntry {
                id: "client".into(),
                version: String::new(),
                release: None,
                status: VerifyStatus::Error("missing client/release.kdl".into()),
            },
            Err(e) => VerifyEntry {
                id: "client".into(),
                version: String::new(),
                release: None,
                status: VerifyStatus::Error(format!("{e:#}")),
            },
        })
    } else {
        None
    };

    let display_key = addon_key
        .or(client_key_used)
        .context("no publisher key found in folder")?;

    let effective_pub_dir = publish_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join(".publish"));
    let (publish_checked, publish_issues) = match crate::publish::verify_publish_consistency(dir, &effective_pub_dir) {
        Ok(Some(issues)) => (true, issues),
        Ok(None) => (false, Vec::new()),
        Err(e) => (true, vec![format!("publish state error: {e:#}")]),
    };

    Ok(VerifyReport {
        public_key: addon_shared::format_public_key(&display_key),
        addons,
        client,
        publish_checked,
        publish_issues,
    })
}

fn check_key_file(key_path: &Path, key: &ed25519_dalek::SigningKey, replace_key: bool) -> anyhow::Result<bool> {
    let public = addon_shared::format_public_key(&key.verifying_key());
    let existing = match std::fs::read_to_string(key_path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", key_path.display())),
    };
    let same_key = existing
        .as_deref()
        .and_then(parse_public_key)
        .is_some_and(|k| k == key.verifying_key());
    if existing.is_some() && !same_key && !replace_key {
        anyhow::bail!(
            "{} doesn't hold this key's public key ({public}). Clients that trust the key in that \
             file will reject releases signed with this one. Sign with the old key, or pass \
             --replace-key to replace it.",
            key_path.display()
        );
    }
    Ok(same_key)
}

fn check_publisher_key_file(dir: &Path, key: &ed25519_dalek::SigningKey, replace_key: bool) -> anyhow::Result<bool> {
    check_key_file(&dir.join(PUBLISHER_KEY_FILE), key, replace_key)
}

/// Signs addons in `dir` (all if `ids` is empty), writing `<id>.sig` and `publisher.pub`.
pub async fn sign_addons(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    ids: &[String],
    replace_key: bool,
) -> anyhow::Result<Vec<AddonInfo>> {
    let report = sign_addons_with_options(
        dir,
        key,
        ids,
        &SignOptions {
            replace_key,
            ..SignOptions::default()
        },
    )
    .await?;
    Ok(report.signed)
}

/// Signs addons with release bumping, change filtering, and version updates.
pub async fn sign_addons_with_options(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    ids: &[String],
    opts: &SignOptions,
) -> anyhow::Result<SignReport> {
    if opts.version.is_some() && ids.len() != 1 {
        anyhow::bail!("--version requires naming a single addon ID (or using --client)");
    }
    let public = addon_shared::format_public_key(&key.verifying_key());
    let key_path = dir.join(PUBLISHER_KEY_FILE);
    let same_key = check_publisher_key_file(dir, key, opts.replace_key)?;

    let mut candidates: Vec<(String, anyhow::Result<AddonInfo>)> = Vec::new();
    if ids.is_empty() {
        for (path, result) in read_addons(dir).await? {
            candidates.push((path.display().to_string(), result));
        }
        if candidates.is_empty() {
            anyhow::bail!("there are no addon .zip files in {}", dir.display());
        }
    } else {
        for id in ids {
            let result = match read_addon(dir, id).await {
                Ok(Some(info)) => Ok(info),
                Ok(None) => Err(anyhow::anyhow!("there is no {id}.zip in {}", dir.display())),
                Err(e) => Err(e),
            };
            candidates.push((id.clone(), result));
        }
    }

    let verifying = key.verifying_key();
    let skip_unchanged = opts.only_changed || (opts.bump && ids.is_empty() && opts.version.is_none());

    let mut problems = Vec::new();
    let mut work: Vec<(AddonInfo, Option<u64>, Option<String>)> = Vec::new();
    let mut skipped = Vec::new();

    for (name, result) in candidates {
        match result {
            Ok(info) => {
                if has_live_sync(&info) && info.data_key.as_deref().and_then(parse_public_key).is_none() {
                    problems.push(format!(
                        "{name}: has live=#true synced files but no data-signing key; run `addon-server sign-data --key <data.key> --dir {}` first (or set `data-key` in {}.kdl)",
                        dir.display(),
                        info.id
                    ));
                    continue;
                }
                if skip_unchanged && opts.version.is_none() && verify(&info, &verifying).is_ok() {
                    skipped.push(info.id);
                    continue;
                }
                let new_release = if opts.bump {
                    let next = info
                        .release
                        .map_or(1, |n| n.saturating_add(1));
                    Some(next)
                } else if info.release.is_none() {
                    problems.push(format!(
                        "{name}: it has no release number; add `release 1` to {}.kdl or pass --bump",
                        info.id
                    ));
                    continue;
                } else {
                    None
                };
                work.push((info, new_release, opts.version.clone()));
            }
            Err(e) => problems.push(format!("{name}: {e:#}")),
        }
    }
    if !problems.is_empty() {
        anyhow::bail!("nothing was signed:\n  {}", problems.join("\n  "));
    }

    let mut signed = Vec::new();
    for (mut info, new_release, new_version) in work {
        if new_release.is_some() || new_version.is_some() {
            let kdl_path = dir.join(format!("{}.kdl", info.id));
            update_addon_kdl(&kdl_path, &info.id, new_release, new_version.as_deref())?;
            info = read_addon(dir, &info.id)
                .await?
                .with_context(|| format!("re-reading {} after updating {}", info.id, kdl_path.display()))?;
        }
        info.signature = None;
        let signature = addon_shared::sign(&info, key);
        write_replacing(&dir.join(format!("{}.sig", info.id)), format!("{signature}\n").as_bytes())?;
        info.signature = Some(signature);
        debug_assert_eq!(verify(&info, &verifying), Ok(()));
        signed.push(info);
    }
    if !same_key && (!signed.is_empty() || !skipped.is_empty()) {
        write_replacing(&key_path, format!("{public}\n").as_bytes())?;
    }
    Ok(SignReport { signed, skipped })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SignDataReport {
    pub signed: Vec<(String, u64)>,
    pub skipped: Vec<String>,
}

/// Signs `live=#true` synced files with a data key, writing `data.pub` and `<id>.data.sig`.
pub async fn sign_data_addons(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    ids: &[String],
    replace_key: bool,
    force: bool,
) -> anyhow::Result<SignDataReport> {
    let public = addon_shared::format_public_key(&key.verifying_key());
    let verifying = key.verifying_key();
    let key_path = dir.join(DATA_KEY_FILE);

    let mut candidates: Vec<(String, anyhow::Result<AddonInfo>)> = Vec::new();
    if ids.is_empty() {
        for (path, result) in read_addons(dir).await? {
            match result {
                Ok(info) if has_live_sync(&info) => {
                    // Skip addons that pin a different per-addon `data-key` when signing with the server key.
                    if let Some(ref dk) = info.data_key {
                        if parse_public_key(dk) != Some(verifying) {
                            continue;
                        }
                    }
                    candidates.push((path.display().to_string(), Ok(info)));
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("sign-data: skipping {}: {e:#}", path.display());
                }
            }
        }
    } else {
        for id in ids {
            let result = match read_addon(dir, id).await {
                Ok(Some(info)) if has_live_sync(&info) => Ok(info),
                Ok(Some(_)) => Err(anyhow::anyhow!("addon {id} has no live=#true synced files")),
                Ok(None) => Err(anyhow::anyhow!("there is no {id}.zip in {}", dir.display())),
                Err(e) => Err(e),
            };
            candidates.push((id.clone(), result));
        }
    }

    // Only check/write server-wide `data.pub` when at least one candidate relies on it (not a per-addon `data-key`).
    let needs_server_data_pub = ids.is_empty()
        || candidates.iter().any(|(_, res)| {
            res.as_ref()
                .is_ok_and(|info| info.data_key.as_deref().and_then(parse_public_key) != Some(verifying))
        });
    let same_key = if needs_server_data_pub {
        check_key_file(&key_path, key, replace_key)?
    } else {
        true
    };

    let mut problems = Vec::new();
    let mut work = Vec::new();
    let mut skipped = Vec::new();
    for (name, result) in candidates {
        match result {
            Ok(info) => {
                if let Some(ref dk) = info.data_key {
                    if parse_public_key(dk) != Some(verifying) {
                        problems.push(format!(
                            "{name}: {}.kdl pins a different data-key ({dk}); sign it with that key instead",
                            info.id
                        ));
                        continue;
                    }
                }
                if !force && verify_data(&info, &verifying).is_ok() {
                    skipped.push(info.id);
                    continue;
                }
                work.push(info);
            }
            Err(e) => problems.push(format!("{name}: {e:#}")),
        }
    }
    if !problems.is_empty() {
        anyhow::bail!("nothing was signed:\n  {}", problems.join("\n  "));
    }

    let mut signed = Vec::new();
    for mut info in work {
        let next_release = info.data_release.map_or(1, |r| r.saturating_add(1).max(1));
        info.data_release = Some(next_release);
        info.data_signature = None;
        let signature = addon_shared::sign_data(&info, key);
        let content = format_data_signature_file(next_release, &signature);
        write_replacing(&dir.join(format!("{}.data.sig", info.id)), content.as_bytes())?;
        info.data_signature = Some(signature);
        debug_assert_eq!(verify_data(&info, &verifying), Ok(()));
        signed.push((info.id, next_release));
    }
    if needs_server_data_pub && !same_key {
        write_replacing(&key_path, format!("{public}\n").as_bytes())?;
    }
    Ok(SignDataReport { signed, skipped })
}

/// Snapshots `(size, mtime)` of `live=#true` files to detect active writes.
pub async fn snapshot_live_files(dir: &Path) -> BTreeMap<PathBuf, (u64, Option<SystemTime>)> {
    let mut out = BTreeMap::new();
    let Ok(mut entries) = tokio::fs::read_dir(dir).await else {
        return out;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("zip") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_id(id) {
            continue;
        }
        let Ok(config) = read_config(&path, id).await else {
            continue;
        };
        let sync_root = dir.join(id);
        for sync_entry in config.sync.iter().filter(|e| e.live) {
            if let Ok(file_path) = check_no_symlinks_under(&sync_root, &sync_entry.path).await {
                if let Ok(meta) = tokio::fs::symlink_metadata(&file_path).await {
                    if !meta.file_type().is_symlink() && meta.is_file() {
                        out.insert(file_path, (meta.len(), meta.modified().ok()));
                    }
                }
            }
        }
    }
    out
}

/// Polls up to 5 times until `live=#true` file snapshots stay unchanged for `debounce`.
pub async fn wait_for_stable_live_files(dir: &Path, debounce: Duration) -> bool {
    if debounce.is_zero() {
        return true;
    }
    let mut prev = snapshot_live_files(dir).await;
    for _ in 0..5 {
        tokio::time::sleep(debounce).await;
        let next = snapshot_live_files(dir).await;
        if next == prev {
            return true;
        }
        prev = next;
    }
    false
}

pub fn has_client_release(dir: &Path) -> bool {
    dir.join(CLIENT_DIR).join(CLIENT_RELEASE_FILE).is_file()
}

/// Signs `client/release.kdl`, writing `client/release.sig` and the public key.
pub async fn sign_client_release(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    replace_key: bool,
) -> anyhow::Result<ClientRelease> {
    sign_client_release_with_options(
        dir,
        key,
        &SignOptions {
            replace_key,
            ..SignOptions::default()
        },
    )
    .await?
    .context("client release was unexpectedly skipped")
}

/// Signs `client/release.kdl` with options; returns `Ok(None)` if unchanged and skipped.
pub async fn sign_client_release_with_options(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    opts: &SignOptions,
) -> anyhow::Result<Option<ClientRelease>> {
    let public = addon_shared::format_public_key(&key.verifying_key());
    let dedicated_path = dir.join(CLIENT_DIR).join(CLIENT_PUBLISHER_KEY_FILE);
    let use_dedicated = opts.dedicated_client_key || dedicated_path.is_file();
    let key_path = if use_dedicated {
        dedicated_path
    } else {
        dir.join(PUBLISHER_KEY_FILE)
    };
    let same_key = check_key_file(&key_path, key, opts.replace_key)?;

    let state = AppState::new(dir.to_path_buf());
    let Some((mut release, _)) = load_client_release(&state).await? else {
        anyhow::bail!(
            "there is no {CLIENT_DIR}/{CLIENT_RELEASE_FILE} in {}",
            dir.display()
        );
    };
    let verifying = key.verifying_key();
    if opts.only_changed
        && opts.version.is_none()
        && opts.expires_at.is_none()
        && verify_client_release(&release, &verifying).is_ok()
    {
        return Ok(None);
    }
    if opts.bump || opts.version.is_some() || opts.expires_at.is_some() {
        let next_release = opts.bump.then(|| release.release.saturating_add(1).max(1));
        let kdl_path = dir.join(CLIENT_DIR).join(CLIENT_RELEASE_FILE);
        update_client_release_kdl(
            &kdl_path,
            next_release,
            opts.version.as_deref(),
            opts.expires_at.as_deref(),
        )?;
        let Some((reloaded, _)) = load_client_release(&state).await? else {
            anyhow::bail!("could not re-read {}", kdl_path.display());
        };
        release = reloaded;
    }
    release.signature = None;
    let signature = addon_shared::sign_client_release(&release, key);
    let sig_path = dir.join(CLIENT_DIR).join(CLIENT_SIGNATURE_FILE);
    write_replacing(&sig_path, format!("{signature}\n").as_bytes())?;
    release.signature = Some(signature);
    debug_assert_eq!(verify_client_release(&release, &verifying), Ok(()));
    if !same_key {
        write_replacing(&key_path, format!("{public}\n").as_bytes())?;
    }
    Ok(Some(release))
}

fn update_addon_kdl(
    kdl_path: &Path,
    id: &str,
    new_release: Option<u64>,
    new_version: Option<&str>,
) -> anyhow::Result<()> {
    let existing = match std::fs::read_to_string(kdl_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", kdl_path.display())),
    };
    let mut updated = existing;
    if let Some(ver) = new_version {
        let escaped = kdl_quote(ver);
        updated = set_top_level_kdl_node(&updated, "version", &format!("version {escaped}"));
    }
    if let Some(rel) = new_release {
        updated = set_top_level_kdl_node(&updated, "release", &format!("release {rel}"));
    }
    parse_config(&updated, id).with_context(|| format!("validating updated {}", kdl_path.display()))?;
    write_replacing(kdl_path, updated.as_bytes())
}

fn update_client_release_kdl(
    kdl_path: &Path,
    new_release: Option<u64>,
    new_version: Option<&str>,
    new_expires_at: Option<&str>,
) -> anyhow::Result<()> {
    let existing = std::fs::read_to_string(kdl_path)
        .with_context(|| format!("reading {}", kdl_path.display()))?;
    let mut updated = existing;
    if let Some(ver) = new_version {
        let escaped = kdl_quote(ver);
        updated = set_top_level_kdl_node(&updated, "version", &format!("version {escaped}"));
    }
    if let Some(rel) = new_release {
        updated = set_top_level_kdl_node(&updated, "release", &format!("release {rel}"));
    }
    if let Some(exp) = new_expires_at {
        let escaped = kdl_quote(exp);
        updated = set_top_level_kdl_node(&updated, "expires-at", &format!("expires-at {escaped}"));
    }
    parse_client_release_config(&updated).with_context(|| format!("validating updated {}", kdl_path.display()))?;
    write_replacing(kdl_path, updated.as_bytes())
}

/// Replaces the first top-level `key` line (preserving comments/indent) or appends `replacement`.
pub(crate) fn set_top_level_kdl_node(text: &str, key: &str, replacement: &str) -> String {
    let line_ending = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = Vec::new();
    let mut state = KdlLineState::default();
    let mut replaced = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();
        let indent = &raw_line[..raw_line.len() - trimmed.len()];
        let is_match = !replaced
            && state.is_top_level()
            && trimmed
                .strip_prefix(key)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']));
        if is_match {
            let comment = find_inline_comment(trimmed).unwrap_or("");
            if comment.is_empty() {
                out.push(format!("{indent}{replacement}"));
            } else {
                out.push(format!("{indent}{replacement} {comment}"));
            }
            replaced = true;
            state.advance(replacement);
        } else {
            out.push(raw_line.to_string());
            state.advance(trimmed);
        }
    }
    if !replaced {
        out.push(replacement.to_string());
    }
    let mut joined = out.join(line_ending);
    if !joined.is_empty() && !joined.ends_with('\n') {
        joined.push_str(line_ending);
    }
    joined
}

#[derive(Default)]
struct KdlLineState {
    depth: i32,
    block_comment_depth: usize,
    in_multiline_string: bool,
}

impl KdlLineState {
    fn is_top_level(&self) -> bool {
        self.depth == 0 && self.block_comment_depth == 0 && !self.in_multiline_string
    }

    fn advance(&mut self, line: &str) {
        let b = line.as_bytes();
        let mut i = 0;
        let mut in_quotes = false;
        let mut escaped = false;
        while i < b.len() {
            if self.in_multiline_string {
                if escaped {
                    escaped = false;
                    i += 1;
                    continue;
                }
                if b[i] == b'\\' {
                    escaped = true;
                    i += 1;
                    continue;
                }
                if b.get(i..i + 3) == Some(b"\"\"\"") {
                    self.in_multiline_string = false;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if self.block_comment_depth > 0 {
                if b.get(i..i + 2) == Some(b"/*") {
                    self.block_comment_depth += 1;
                    i += 2;
                } else if b.get(i..i + 2) == Some(b"*/") {
                    self.block_comment_depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b[i] == b'\\' {
                    escaped = true;
                } else if b[i] == b'"' {
                    in_quotes = false;
                }
                i += 1;
                continue;
            }
            if b.get(i..i + 2) == Some(b"//") {
                break;
            }
            if b.get(i..i + 2) == Some(b"/*") {
                self.block_comment_depth += 1;
                i += 2;
                continue;
            }
            if b.get(i..i + 3) == Some(b"\"\"\"") {
                self.in_multiline_string = true;
                i += 3;
                continue;
            }
            match b[i] {
                b'"' => in_quotes = true,
                b'{' => self.depth += 1,
                b'}' => self.depth = (self.depth - 1).max(0),
                _ => {}
            }
            i += 1;
        }
    }
}

fn find_inline_comment(line: &str) -> Option<&str> {
    let mut in_quotes = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        if b == b'"' {
            in_quotes = true;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return Some(&line[i..]);
        }
    }
    None
}

/// Atomically writes `path` via a unique sibling temp file (`sync_all` + `persist`), refusing symlinks.
pub(crate) fn write_replacing(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!("refusing to overwrite symlink {}", path.display());
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::Builder::new()
        .prefix(".addon-server-")
        .tempfile_in(parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    tmp.write_all(contents)
        .with_context(|| format!("writing temp file for {}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("syncing temp file for {}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

