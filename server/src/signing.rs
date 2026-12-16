//! Offline/live signing, verification, and KDL release metadata updates.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use addon_shared::config::{format_data_signature_file_with_expiry, parse_client_release_config, parse_config};
use addon_shared::{
    has_live_sync, is_valid_id, kdl_quote, now_unix_secs, parse_public_key, parse_utc_timestamp_secs, verify,
    verify_client_release, verify_client_release_at, verify_data, verify_data_at, AddonInfo, ClientRelease,
};
use anyhow::Context;

use crate::{
    catalog::{check_no_symlinks_under, load_client_release, read_addon, read_addons, read_config, AppState},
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
            format!(
                "{} is not a valid publisher key (expected ed25519:<base64>)",
                key_path.display()
            )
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

    let verify_one = |(path, result): &(PathBuf, anyhow::Result<AddonInfo>)| -> VerifyEntry {
        let fallback_id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        match result {
            Ok(info) => {
                let key = addon_key.expect("addon_key is required when addon zips exist");
                let status = match verify(info, &key) {
                    Ok(()) => {
                        if has_live_sync(info) {
                            let now_unix = now_unix_secs();
                            match info.data_key.as_deref().and_then(parse_public_key) {
                                None => VerifyStatus::Invalid("missing data-key for live synced files".into()),
                                Some(dk) => match verify_data_at(info, &dk, now_unix) {
                                    Ok(()) => VerifyStatus::Ok,
                                    Err(addon_shared::SignatureProblem::Missing) => VerifyStatus::Invalid(
                                        "live data is not signed (run addon-server sign-data)".into(),
                                    ),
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
                VerifyEntry {
                    id: info.id.clone(),
                    version: info.version.clone(),
                    release: info.release,
                    status,
                }
            }
            Err(e) => VerifyEntry {
                id: fallback_id,
                version: String::new(),
                release: None,
                status: VerifyStatus::Error(format!("{e:#}")),
            },
        }
    };
    let addons: Vec<VerifyEntry> = if scanned.len() >= 32 {
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
        let chunk_size = scanned.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = scanned
                .chunks(chunk_size)
                .map(|chunk| s.spawn(|| chunk.iter().map(verify_one).collect::<Vec<_>>()))
                .collect();
            let mut out = Vec::with_capacity(scanned.len());
            for h in handles {
                out.extend(h.join().expect("verify worker thread panicked"));
            }
            out
        })
    } else {
        scanned.iter().map(verify_one).collect()
    };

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
                let status = match verify_client_release_at(&rel, &client_verifying, now_unix_secs()) {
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

    let effective_pub_dir = publish_dir.map(PathBuf::from).unwrap_or_else(|| dir.join(".publish"));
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

async fn load_named_addons(dir: &Path, ids: &[String]) -> Vec<(String, anyhow::Result<AddonInfo>)> {
    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let res = match read_addon(dir, id).await {
            Ok(Some(info)) => Ok(info),
            Ok(None) => Err(anyhow::anyhow!("there is no {id}.zip in {}", dir.display())),
            Err(e) => Err(e),
        };
        out.push((id.clone(), res));
    }
    out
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

    let candidates: Vec<(String, anyhow::Result<AddonInfo>)> = if ids.is_empty() {
        let all: Vec<_> = read_addons(dir)
            .await?
            .into_iter()
            .map(|(path, result)| (path.display().to_string(), result))
            .collect();
        if all.is_empty() {
            anyhow::bail!("there are no addon .zip files in {}", dir.display());
        }
        all
    } else {
        load_named_addons(dir, ids).await
    };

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
                    let next = info.release.map_or(1, |n| n.saturating_add(1));
                    Some(next)
                } else if !info.release.is_some_and(|r| r > 0) {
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

    let dir_owned = dir.to_path_buf();
    let key_owned = key.clone();
    let key_path_owned = key_path.clone();
    let public_owned = public.clone();
    let has_skipped = !skipped.is_empty();
    let signed: Vec<AddonInfo> = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<AddonInfo>> {
        let sign_one = |(mut info, new_release, new_version): (AddonInfo, Option<u64>, Option<String>)| -> anyhow::Result<AddonInfo> {
            let new_min_data_release = if new_release.is_some() {
                info.data_release.filter(|&dr| dr > info.min_data_release.unwrap_or(0))
            } else {
                None
            };
            if new_release.is_some() || new_version.is_some() || new_min_data_release.is_some() {
                let kdl_path = dir_owned.join(format!("{}.kdl", info.id));
                update_addon_kdl(
                    &kdl_path,
                    &info.id,
                    new_release,
                    new_version.as_deref(),
                    new_min_data_release,
                )?;
                if let Some(rel) = new_release {
                    info.release = Some(rel);
                }
                if let Some(ver) = new_version {
                    info.version = ver;
                }
                if let Some(min_dr) = new_min_data_release {
                    info.min_data_release = Some(min_dr);
                }
            }
            info.signature = None;
            let signature = addon_shared::sign(&info, &key_owned);
            write_replacing(
                &dir_owned.join(format!("{}.sig", info.id)),
                format!("{signature}\n").as_bytes(),
            )?;
            info.signature = Some(signature);
            debug_assert_eq!(verify(&info, &verifying), Ok(()));
            Ok(info)
        };
        let signed: Vec<AddonInfo> = if work.len() >= 16 {
            let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
            let chunk_size = work.len().div_ceil(workers);
            let mut chunks: Vec<Vec<_>> = Vec::with_capacity(workers);
            let mut iter = work.into_iter();
            loop {
                let chunk: Vec<_> = iter.by_ref().take(chunk_size).collect();
                if chunk.is_empty() {
                    break;
                }
                chunks.push(chunk);
            }
            std::thread::scope(|s| -> anyhow::Result<Vec<AddonInfo>> {
                let handles: Vec<_> = chunks
                    .into_iter()
                    .map(|chunk| s.spawn(|| chunk.into_iter().map(&sign_one).collect::<anyhow::Result<Vec<_>>>()))
                    .collect();
                let mut out = Vec::new();
                for h in handles {
                    out.extend(h.join().expect("sign worker panicked")?);
                }
                Ok(out)
            })?
        } else {
            work.into_iter().map(sign_one).collect::<anyhow::Result<Vec<_>>>()?
        };
        if !same_key && (!signed.is_empty() || has_skipped) {
            write_replacing(&key_path_owned, format!("{public_owned}\n").as_bytes())?;
        }
        Ok(signed)
    })
    .await
    .context("addon signing task failed")??;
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
    sign_data_addons_with_expiry(dir, key, ids, replace_key, force, None).await
}

/// Like [`sign_data_addons`], with optional UTC expiration (`expires_at`) for anti-freeze protection.
/// Holds a cross-process lock on `<dir>/.data-sign.lock` and verifies live files did not change mid-hash.
pub async fn sign_data_addons_with_expiry(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    ids: &[String],
    replace_key: bool,
    force: bool,
    expires_at: Option<&str>,
) -> anyhow::Result<SignDataReport> {
    sign_data_addons_with_rolling_expiry(dir, key, ids, replace_key, force, expires_at, None).await
}

/// Like [`sign_data_addons_with_expiry`], but when `renew_if_remaining_secs` is `Some(threshold)`,
/// an already-valid signature is kept until its remaining TTL drops below `threshold` instead of
/// re-signing on every tick when the target timestamp advances.
pub async fn sign_data_addons_with_rolling_expiry(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    ids: &[String],
    replace_key: bool,
    force: bool,
    expires_at: Option<&str>,
    renew_if_remaining_secs: Option<i64>,
) -> anyhow::Result<SignDataReport> {
    let expires_clean = match expires_at.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ts) => {
            if parse_utc_timestamp_secs(ts).is_none() {
                anyhow::bail!("expires-at {ts:?} must be a UTC ISO-8601 timestamp like \"2027-01-01T00:00:00Z\"");
            }
            Some(ts.to_string())
        }
        None => None,
    };

    // Acquire a cross-process exclusive lock so concurrent `watch-data` / `sign-data` / `PublishService`
    // writers cannot race on `<id>.data.sig` release counters or `data.pub`.
    let lock_dir = dir.to_path_buf();
    let _process_lock = tokio::task::spawn_blocking(move || acquire_data_sign_lock(&lock_dir))
        .await
        .context("acquiring live-data signing lock task failed")??;

    let public = addon_shared::format_public_key(&key.verifying_key());
    let verifying = key.verifying_key();
    let key_path = dir.join(DATA_KEY_FILE);
    let now_unix = now_unix_secs();

    let pre_snap = snapshot_live_files(dir).await;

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
        for (id, res) in load_named_addons(dir, ids).await {
            let result = match res {
                Ok(info) if has_live_sync(&info) => Ok(info),
                Ok(_) => Err(anyhow::anyhow!("addon {id} has no live=#true synced files")),
                Err(e) => Err(e),
            };
            candidates.push((id, result));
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
                let expiry_fresh = match renew_if_remaining_secs {
                    Some(threshold) if expires_clean.is_some() => info
                        .data_expires_at
                        .as_deref()
                        .and_then(parse_utc_timestamp_secs)
                        .is_some_and(|exp_ts| exp_ts.saturating_sub(now_unix) >= threshold),
                    _ => info.data_expires_at.as_deref() == expires_clean.as_deref(),
                };
                if !force && expiry_fresh && verify_data_at(&info, &verifying, now_unix).is_ok() {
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

    // Validate live file contents (strict Lua data-literal AST / data-file safety checks)
    // BEFORE checking `post_snap`, so any concurrent file modification invalidates the sign run.
    if !work.is_empty() {
        let mut content_problems = Vec::new();
        for info in &work {
            let sync_root = dir.join(&info.id);
            for f in info.sync.iter().filter(|f| f.live) {
                match check_no_symlinks_under(&sync_root, &f.path).await {
                    Ok(file_path) => {
                        let target_name = f.target.clone();
                        let res =
                            tokio::task::spawn_blocking(move || validate_live_file_on_disk(&file_path, &target_name))
                                .await
                                .context("validating live file task failed")?;
                        if let Err(why) = res {
                            content_problems.push(format!("{} ({}): {why}", info.id, f.target));
                        }
                    }
                    Err(e) => content_problems.push(format!("{} ({}): {e:#}", info.id, f.target)),
                }
            }
        }
        if !content_problems.is_empty() {
            anyhow::bail!(
                "refusing to sign invalid live data files:\n  {}",
                content_problems.join("\n  ")
            );
        }
    }

    // Verify none of the live files we are about to sign mutated mid-hash (prevents signing torn writes).
    if !work.is_empty() {
        let post_snap = snapshot_live_files(dir).await;
        for info in &work {
            let sync_root = dir.join(&info.id);
            for f in info.sync.iter().filter(|f| f.live) {
                let p = sync_root.join(&f.path);
                if pre_snap.get(&p) != post_snap.get(&p) {
                    anyhow::bail!(
                        "live file {} changed while hashing for {}; aborting to avoid signing a partial write",
                        p.display(),
                        info.id
                    );
                }
            }
        }
    }

    let dir_owned = dir.to_path_buf();
    let key_owned = key.clone();
    let key_path_owned = key_path.clone();
    let public_owned = public.clone();
    let signed = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<(String, u64)>> {
        let mut signed = Vec::with_capacity(work.len());
        for mut info in work {
            let prev_high = info.data_release.unwrap_or(0).max(info.min_data_release.unwrap_or(0));
            let next_release = prev_high.saturating_add(1).max(1);
            info.data_release = Some(next_release);
            info.data_expires_at = expires_clean.clone();
            info.data_signature = None;
            let signature = addon_shared::sign_data(&info, &key_owned);
            let content = format_data_signature_file_with_expiry(next_release, &signature, expires_clean.as_deref());
            write_replacing(&dir_owned.join(format!("{}.data.sig", info.id)), content.as_bytes())?;
            info.data_signature = Some(signature);
            debug_assert_eq!(verify_data(&info, &verifying), Ok(()));
            signed.push((info.id, next_release));
        }
        if needs_server_data_pub && !same_key {
            write_replacing(&key_path_owned, format!("{public_owned}\n").as_bytes())?;
        }
        Ok(signed)
    })
    .await
    .context("data signing task failed")??;
    Ok(SignDataReport { signed, skipped })
}

fn validate_live_file_on_disk(file_path: &Path, target: &str) -> Result<(), String> {
    const MAX_LIVE_DATA_SIGN_BYTES: u64 = 16 * 1024 * 1024;
    let bytes = addon_shared::read_bounded_no_symlink(file_path, MAX_LIVE_DATA_SIGN_BYTES, "live data file")
        .map_err(|e| e.to_string())?;
    addon_shared::validate_live_data_bytes(target, &bytes)
}

fn acquire_data_sign_lock(dir: &Path) -> anyhow::Result<std::fs::File> {
    let lock_path = dir.join(".data-sign.lock");
    if let Ok(m) = std::fs::symlink_metadata(&lock_path) {
        if m.file_type().is_symlink() {
            anyhow::bail!("refusing to lock symlink {}", lock_path.display());
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;
    Ok(file)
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
        anyhow::bail!("there is no {CLIENT_DIR}/{CLIENT_RELEASE_FILE} in {}", dir.display());
    };
    let verifying = key.verifying_key();
    if opts.only_changed
        && opts.version.is_none()
        && opts.expires_at.is_none()
        && verify_client_release_at(&release, &verifying, now_unix_secs()).is_ok()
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

fn update_kdl_nodes(
    kdl_path: &Path,
    allow_missing: bool,
    updates: &[(&str, String)],
    validate: impl FnOnce(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut updated = match std::fs::read_to_string(kdl_path) {
        Ok(text) => text,
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", kdl_path.display())),
    };
    for (key, replacement) in updates {
        updated = set_top_level_kdl_node(&updated, key, replacement);
    }
    validate(&updated).with_context(|| format!("validating updated {}", kdl_path.display()))?;
    write_replacing(kdl_path, updated.as_bytes())
}

fn update_addon_kdl(
    kdl_path: &Path,
    id: &str,
    new_release: Option<u64>,
    new_version: Option<&str>,
    new_min_data_release: Option<u64>,
) -> anyhow::Result<()> {
    let mut updates = Vec::new();
    if let Some(ver) = new_version {
        updates.push(("version", format!("version {}", kdl_quote(ver))));
    }
    if let Some(rel) = new_release {
        updates.push(("release", format!("release {rel}")));
    }
    if let Some(min_dr) = new_min_data_release.filter(|&r| r > 0) {
        updates.push(("min-data-release", format!("min-data-release {min_dr}")));
    }
    update_kdl_nodes(kdl_path, true, &updates, |s| parse_config(s, id).map(|_| ()))
}

fn update_client_release_kdl(
    kdl_path: &Path,
    new_release: Option<u64>,
    new_version: Option<&str>,
    new_expires_at: Option<&str>,
) -> anyhow::Result<()> {
    let mut updates = Vec::new();
    if let Some(ver) = new_version {
        updates.push(("version", format!("version {}", kdl_quote(ver))));
    }
    if let Some(rel) = new_release {
        updates.push(("release", format!("release {rel}")));
    }
    if let Some(exp) = new_expires_at {
        updates.push(("expires-at", format!("expires-at {}", kdl_quote(exp))));
    }
    update_kdl_nodes(kdl_path, false, &updates, |s| {
        parse_client_release_config(s).map(|_| ())
    })
}

/// Replaces the first top-level `key` node (preserving comments/formatting) or appends `replacement`.
pub(crate) fn set_top_level_kdl_node(text: &str, key: &str, replacement: &str) -> String {
    addon_shared::config::set_kdl_top_level_node(text, key, replacement)
}

/// Replaces (or removes when `entries` is empty) all top-level `sync` blocks in KDL text.
pub(crate) fn set_top_level_kdl_sync_block(text: &str, entries: &[addon_shared::config::SyncConfigEntry]) -> String {
    addon_shared::config::set_kdl_sync_block(text, entries)
}

/// Atomically writes `path` via a unique sibling temp file (`sync_all` + `persist`), refusing symlinks.
pub(crate) fn write_replacing(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    write_atomic_with_mode(path, contents, false)
}

/// Atomically writes `path` (creating missing parent dirs and refusing symlinks), using mode `0o600`
/// when `private_mode` is true and `0o644` otherwise on Unix.
pub(crate) fn write_atomic_with_mode(path: &Path, contents: &[u8], private_mode: bool) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            anyhow::bail!("refusing to overwrite symlink {}", path.display());
        }
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".addon-server-")
        .tempfile_in(parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if private_mode { 0o600 } else { 0o644 };
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions for {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = private_mode;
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
