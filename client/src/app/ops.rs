//! Async server, install, update, sync, Discord login, and README/image operations.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

use addon_shared::{apply_lua_fallbacks, clean_rel_path, is_valid_github_repo, parse_public_key, AddonInfo};
use anyhow::{anyhow, bail, Context, Result};

use crate::{
    addons_txt,
    api::{normalize_url, Api, RemoteAddon},
    detected::{self, DetectedOrigin},
    installer,
    markdown::{self, ImageSource},
    settings::{ManagedAddon, Source, SourceKind, SyncedFile},
};

use super::deps::{install_missing_dependencies, sort_addons_txt_for};
use super::local::{install_local, refresh_local};
use super::rows::{cam_has_update, same_dir, same_publisher};
use super::*;
async fn fetch_source_list(
    api: &Api,
    source: &Source,
    token: Option<&str>,
    allow_http: bool,
) -> (Option<addon_shared::AuthInfo>, Result<Vec<RemoteAddon>>) {
    match source.kind {
        SourceKind::Signed => {
            let auth_info = api.auth_info(&source.url, token, allow_http).await.ok();
            let list = api
                .list_authed(&source.url, token, allow_http)
                .await
                .map(|addons| addons.into_iter().map(RemoteAddon::from_signed).collect());
            (auth_info, list)
        }
        SourceKind::Classic => (None, api.list_classic(&source.url).await),
    }
}

/// Generates a CSPRNG PKCE `(code_verifier, code_challenge)` pair (S256).
pub fn generate_pkce_pair() -> Result<(String, String)> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| anyhow!("generating PKCE random bytes: {e}"))?;
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

pub async fn begin_discord_login(
    shared: &Shared,
    api: &Api,
    source_url: &str,
) -> Result<(String, String, String)> {
    let allow_http = {
        let app = shared.lock().unwrap();
        app.check_url_allowed(source_url)?;
        app.settings.allow_http
    };
    let (verifier, challenge) = generate_pkce_pair()?;
    let start = api.start_discord_login(source_url, &challenge, allow_http).await?;
    Ok((start.login_id, verifier, start.auth_url))
}

/// Polls a pending PKCE Discord login once (`Ok(None)` pending, `Ok(Some(user))` signed in).
pub async fn poll_discord_login_once(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    login_id: &str,
    code_verifier: &str,
) -> Result<Option<addon_shared::AuthUser>> {
    let allow_http = shared.lock().unwrap().settings.allow_http;
    let resp = api
        .poll_discord_login(source_url, login_id, code_verifier, allow_http)
        .await?;
    match resp.status.as_str() {
        "pending" => Ok(None),
        "ok" => {
            let token = resp.token.context("server returned ok without a session token")?;
            let user = resp.user.context("server returned ok without a user profile")?;
            let mut app = shared.lock().unwrap();
            app.credentials.set(source_url, &token)?;
            let entry = app
                .source_auth
                .entry(source_url.to_string())
                .or_insert(addon_shared::AuthInfo {
                    enabled: true,
                    provider: Some("discord".into()),
                    status: Some("ok".into()),
                    ..addon_shared::AuthInfo::default()
                });
            entry.enabled = true;
            entry.user = Some(user.clone());
            entry.status = Some("ok".into());
            entry.message = None;
            Ok(Some(user))
        }
        "error" => bail!(
            "{}",
            resp.message
                .unwrap_or_else(|| "Discord sign-in failed.".into())
        ),
        other => bail!("unexpected Discord login status {other:?}"),
    }
}

pub(super) fn collect_sources(app: &App, include_orphans: bool) -> Vec<Source> {
    let mut sources: Vec<Source> = app.settings.sources.clone();
    if include_orphans {
        for m in app.settings.addons.iter().filter(|m| m.source.local_path().is_none()) {
            if !sources.iter().any(|s| s.url == m.source.url) {
                sources.push(m.source.clone());
            }
        }
    }
    sources
}

/// Fetches all `sources` concurrently, preserving their input order.
async fn fetch_all_sources(
    shared: &Shared,
    api: &Api,
    sources: &[Source],
) -> Result<Vec<(Source, Option<addon_shared::AuthInfo>, Result<Vec<RemoteAddon>, String>)>> {
    let mut tasks = tokio::task::JoinSet::new();
    for source in sources.iter().cloned() {
        let (allowed, token, allow_http) = {
            let app = shared.lock().unwrap();
            (
                app.check_url_allowed(&source.url),
                app.credentials.get(&source.url),
                app.settings.allow_http,
            )
        };
        let api = api.clone();
        tasks.spawn(async move {
            let (auth_info, result) = match allowed {
                Ok(()) => {
                    let (auth_info, res) = fetch_source_list(&api, &source, token.as_deref(), allow_http).await;
                    (auth_info, res.map_err(|e| format!("{e:#}")))
                }
                Err(e) => (None, Err(format!("{e:#}"))),
            };
            (source, auth_info, result)
        });
    }
    let mut results = Vec::with_capacity(sources.len());
    while let Some(done) = tasks.join_next().await {
        results.push(done.context("a refresh task failed")?);
    }
    results.sort_by_key(|(s, _, _)| sources.iter().position(|x| x.url == s.url));
    Ok(results)
}

pub async fn rescan_detected_async(shared: &Shared) {
    let (dir, cam_path, cache) = {
        let app = shared.lock().unwrap();
        (
            app.settings.default_install_dir.clone(),
            app.cam_managed_path.clone(),
            app.detected_cache.clone(),
        )
    };
    let found = match dir {
        Some(dir) => tokio::task::spawn_blocking(move || {
            let mut guard = cache.lock().unwrap();
            detected::scan_cached(&dir, cam_path.as_deref(), &mut guard)
        })
        .await
        .unwrap_or_default(),
        None => Vec::new(),
    };
    shared.lock().unwrap().detected = found;
}

/// Fetches the selected source's addon list.
pub async fn refresh(shared: &Shared, api: &Api) -> Result<String> {
    rescan_detected_async(shared).await;
    let sources = collect_sources(&shared.lock().unwrap(), false);
    let local = refresh_local(shared).await;
    if sources.is_empty() {
        let mut app = shared.lock().unwrap();
        app.last_refreshed = Some(std::time::Instant::now());
        let detected_count = app.detected_unmanaged().len();
        if local.is_empty() && detected_count == 0 {
            bail!("Add a source first (Settings → Sources), or install an addon from a zip file.");
        }
        if local.is_empty() {
            return Ok(format!(
                "Found {detected_count} addon{} in your addon folder.",
                if detected_count == 1 { "" } else { "s" }
            ));
        }
        return Ok(format!("Checked {} local addon{}.", local.len(), if local.len() == 1 { "" } else { "s" }));
    }
    let results = fetch_all_sources(shared, api, &sources).await?;
    let mut app = shared.lock().unwrap();
    app.last_refreshed = Some(std::time::Instant::now());
    app.readmes.clear();
    // Keep decoded icons across refreshes; evict only failed entries for retry.
    app.images
        .retain(|_, state| matches!(state, ImageState::Loading | ImageState::Loaded(Some(_))));
    let mut found = 0;
    let mut rejected = 0;
    let mut failed = Vec::new();
    for (source, auth_info, result) in results {
        app.apply_auth_info(&source, auth_info);
        match &result {
            Ok(list) => {
                found += list.len();
                rejected += list
                    .iter()
                    .filter(|a| matches!(app.trust(&source, &a.info), Trust::Rejected(_)))
                    .count();
            }
            Err(e) => failed.push(format!("{}: {e}", source.name)),
        }
        app.store_remote(&source.url, result);
    }
    let plural = |n: usize| if n == 1 { "" } else { "s" };
    let mut message = if sources.len() == 1 {
        format!("{} offers {found} addon{}.", sources[0].name, plural(found))
    } else {
        format!("{} sources offer {found} addon{}.", sources.len() - failed.len(), plural(found))
    };
    if rejected > 0 {
        message += &format!(" {rejected} of them can't be trusted and won't be installed.");
    }
    if failed.len() == sources.len() {
        bail!("{}", failed.join("; "));
    }
    if !failed.is_empty() {
        message += &format!(" Not reachable: {}.", failed.join("; "));
    }
    Ok(message)
}

pub async fn refresh_source(shared: &Shared, api: &Api, key: &str) -> Result<String> {
    if key == LOCAL_SECTION || key == DETECTED_SECTION {
        rescan_detected_async(shared).await;
        let local = refresh_local(shared).await;
        let mut app = shared.lock().unwrap();
        app.last_refreshed = Some(std::time::Instant::now());
        if key == LOCAL_SECTION {
            return Ok(format!(
                "Checked {} local addon{}.",
                local.len(),
                if local.len() == 1 { "" } else { "s" }
            ));
        }
        let n = app.detected_unmanaged().len();
        return Ok(format!(
            "Found {n} addon{} in your addon folder.",
            if n == 1 { "" } else { "s" }
        ));
    }
    let source = {
        let app = shared.lock().unwrap();
        app.source_by_url(key)
            .cloned()
            .ok_or_else(|| anyhow!("{key} is not a configured source."))?
    };
    let results = fetch_all_sources(shared, api, std::slice::from_ref(&source)).await?;
    let mut app = shared.lock().unwrap();
    app.last_refreshed = Some(std::time::Instant::now());
    let mut found = 0usize;
    let mut rejected = 0usize;
    for (src, auth_info, result) in results {
        app.apply_auth_info(&src, auth_info);
        match &result {
            Ok(list) => {
                found = list.len();
                rejected = list
                    .iter()
                    .filter(|a| matches!(app.trust(&src, &a.info), Trust::Rejected(_)))
                    .count();
            }
            Err(e) => {
                let err_msg = e.clone();
                app.store_remote(&src.url, result);
                bail!("{}: {err_msg}", src.name);
            }
        }
        app.store_remote(&src.url, result);
    }
    let mut msg = format!(
        "{} offers {found} addon{}.",
        source.name,
        if found == 1 { "" } else { "s" }
    );
    if rejected > 0 {
        msg += &format!(" {rejected} of them can't be trusted and won't be installed.");
    }
    Ok(msg)
}

/// Adds a source, pinning its publisher key (or auto-detecting Classic catalogs when key is empty).
pub async fn add_source(shared: &Shared, api: &Api, name: &str, url: &str, key: &str) -> Result<String> {
    let (url, allow_unsigned) = {
        let app = shared.lock().unwrap();
        let url = normalize_url(url)?;
        app.check_url_allowed(&url)?;
        (url, app.settings.allow_unsigned)
    };
    let (kind, key) = match key.trim() {
        "" => match api.publisher_key(&url).await {
            Ok(k) => (SourceKind::Signed, Some(k)),
            Err(e) => match api.probe_classic(&url).await {
                Ok(true) => (SourceKind::Classic, None),
                _ if allow_unsigned => (SourceKind::Signed, None),
                _ => {
                    return Err(e.context(
                        "could not get the publisher key from the server; paste the key the publisher gave you",
                    ))
                }
            },
        },
        typed => {
            if parse_public_key(typed).is_none() {
                bail!("{typed:?} is not a publisher key; it should look like ed25519:…");
            }
            (SourceKind::Signed, Some(typed.to_string()))
        }
    };
    shared.lock().unwrap().add_source_with_kind(name, &url, kind, key)
}

/// Adds a `classic-addon-manager` catalog source (e.g. `https://aac.gaijin.dev`).
pub async fn add_classic_source(shared: &Shared, api: &Api, name: &str, url: &str) -> Result<String> {
    let url = {
        let app = shared.lock().unwrap();
        let url = normalize_url(url)?;
        app.check_url_allowed(&url)?;
        url
    };
    if !api.probe_classic(&url).await? {
        bail!("{url} did not answer like a Classic Addon Manager catalog");
    }
    shared
        .lock()
        .unwrap()
        .add_source_with_kind(name, &url, SourceKind::Classic, None)
}


const MAX_SYNC_FILES_PER_ADDON_CLIENT: usize = 128;
const MAX_TOTAL_SYNC_BYTES_PER_ADDON: u64 = 128 * 1024 * 1024;
const MAX_CONCURRENT_SYNC_DOWNLOADS: usize = 2;

fn check_sync_bounds(addon_name: &str, files: &[&addon_shared::SyncFile]) -> Result<()> {
    if files.len() > MAX_SYNC_FILES_PER_ADDON_CLIENT {
        bail!(
            "{addon_name} asks to sync {} files, more than the {MAX_SYNC_FILES_PER_ADDON_CLIENT} allowed",
            files.len()
        );
    }
    let mut total: u64 = 0;
    for f in files {
        let per_file_limit = if f.live {
            crate::api::MAX_LIVE_SYNC_BYTES
        } else {
            crate::api::MAX_SYNC_BYTES
        };
        if f.size > per_file_limit {
            bail!(
                "{addon_name} synced file {} exceeds the {} MiB limit",
                f.path,
                per_file_limit / (1024 * 1024)
            );
        }
        total = total.saturating_add(f.size);
        if total > MAX_TOTAL_SYNC_BYTES_PER_ADDON {
            bail!(
                "{addon_name} synced files total more than the {} MiB allowed per addon",
                MAX_TOTAL_SYNC_BYTES_PER_ADDON / (1024 * 1024)
            );
        }
    }
    Ok(())
}

pub(crate) fn static_sync_out_of_date(m: &ManagedAddon, info: &AddonInfo) -> bool {
    info.sync
        .iter()
        .filter(|f| !f.live && !m.is_sync_disabled(&f.target))
        .any(|f| {
            !m.synced
                .iter()
                .any(|s| s.target.eq_ignore_ascii_case(&f.target) && s.sha256.eq_ignore_ascii_case(&f.sha256))
        })
}

/// True when an enabled `live=#true` synced file differs from what was last written.
pub(crate) fn live_sync_out_of_date(m: &ManagedAddon, info: &AddonInfo) -> bool {
    info.sync
        .iter()
        .filter(|f| f.live && !m.is_sync_disabled(&f.target))
        .any(|f| {
            !m.synced
                .iter()
                .any(|s| s.target.eq_ignore_ascii_case(&f.target) && s.sha256.eq_ignore_ascii_case(&f.sha256))
        })
}

/// What one call to [`apply`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Set when the zip was (re)installed: the version it replaced, if any.
    pub zip: Option<Option<String>>,
    pub synced_written: usize,
    pub synced_removed: usize,
}

impl Outcome {
    pub fn changed(&self) -> bool {
        self.zip.is_some() || self.synced_written > 0 || self.synced_removed > 0
    }

    pub(super) fn describe(&self, info: &AddonInfo, dest: &Path) -> String {
        let mut parts = Vec::new();
        match &self.zip {
            None => {}
            Some(None) => parts.push(format!("installed {} {} into {}", info.name, info.version, dest.display())),
            Some(Some(old)) if *old != info.version => {
                parts.push(format!("updated {} from {old} to {}", info.name, info.version))
            }
            Some(Some(_)) => parts.push(format!("reinstalled {} {}", info.name, info.version)),
        }
        let files = |n: usize| format!("{n} file{}", if n == 1 { "" } else { "s" });
        if self.synced_written > 0 {
            parts.push(format!("synced {}", files(self.synced_written)));
        }
        if self.synced_removed > 0 {
            parts.push(format!("removed {} no longer synced", files(self.synced_removed)));
        }
        if parts.is_empty() {
            return format!("{} is up to date.", info.name);
        }
        if self.zip.is_none() {
            parts[0] = format!("{}: {}", info.name, parts[0]);
        }
        let text = parts.join(", ");
        // Capital first letter (which may be any letter, not only a-z).
        let mut letters = text.chars();
        match letters.next() {
            Some(first) => first.to_uppercase().chain(letters).chain(['.']).collect(),
            None => text,
        }
    }
}

/// Installs or updates `remote` from `source`, syncing files and saving progress incrementally; refuses untrusted or downgraded releases.
pub async fn apply_remote(
    shared: &Shared,
    api: &Api,
    source: &Source,
    remote: &RemoteAddon,
    force_zip: bool,
) -> Result<Outcome> {
    apply_from(shared, api, source, remote, force_zip, None, None).await
}

/// Shared install/update core for remote downloads and local zips (`pre_scanned` skips re-scanning Lua).
pub(crate) async fn apply_from(
    shared: &Shared,
    api: &Api,
    source: &Source,
    remote: &RemoteAddon,
    force_zip: bool,
    local_zip: Option<Vec<u8>>,
    pre_scanned: Option<installer::ScannedArchive>,
) -> Result<Outcome> {
    let info = &remote.info;
    let mut outcome = Outcome::default();
    let (mut record, owned_by_others, other_paths, allow_http, auth_token) = {
        let app = shared.lock().unwrap();
        if local_zip.is_none() {
            app.check_url_allowed(&source.url)?;
            if let Trust::Rejected(why) = app.trust_uncached(source, info) {
                bail!("{} is {why}", info.name);
            }
            if source.kind == SourceKind::Classic && !remote.has_release {
                bail!("{} has no downloadable release on {}", info.name, source.name);
            }
        }
        let existing = app.settings.addon(&info.id).cloned();
        let pre_disabled = if existing.is_none() {
            app.pre_sync_disabled.get(&info.id).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        // Enforce anti-rollback for signed sources with the same publisher key.
        if let Some(m) = existing.as_ref().filter(|m| {
            local_zip.is_none()
                && source.kind == SourceKind::Signed
                && (m.source.url == source.url || same_publisher(&m.source, source))
        }) {
            match compare(m, info) {
                Change::Older => bail!(
                    "{} offers an older release ({}) than the one installed ({}); downgrades are not installed",
                    source.name,
                    info.release.unwrap_or_default(),
                    m.release.unwrap_or_default()
                ),
                Change::ChangedWithoutNewRelease => bail!(
                    "{}'s files changed on {} without a new release number, so it was not installed",
                    info.name,
                    source.name
                ),
                Change::Same | Change::Newer => {}
            }
        }
        let dest = match &existing {
            Some(m) => m.install_dir.clone(),
            None => app.settings.default_install_dir.clone().ok_or_else(|| {
                anyhow!("Choose an addon folder first (the box above the list), then press Save.")
            })?,
        };
        let (others, paths) = app.other_addon_ownership(&info.id, &dest);
        if info.path.is_empty() {
            bail!("{} has no folder (path)", info.name);
        }
        installer::check_addon_path(&info.path, &paths).with_context(|| info.name.clone())?;
        let token = app.credentials.get(&source.url);
        let record = existing.unwrap_or_else(|| ManagedAddon {
            id: info.id.clone(),
            name: info.name.clone(),
            alias: info.alias.clone(),
            description: info.description.clone(),
            long_description: info.long_description.clone(),
            version: String::new(),
            release: None,
            data_release: None,
            published_at: None,
            added_at: info.added_at.clone(),
            commit: None,
            path: info.path.clone(),
            tags: info.tags.clone(),
            keywords: info.keywords.clone(),
            dependencies: info.dependencies.clone(),
            author: info.author.clone(),
            repo: info.repo.clone(),
            branch: info.branch.clone(),
            icon: info.icon.clone(),
            warning: info.warning.clone(),
            library: info.library,
            kofi: info.kofi.clone(),
            downloads: info.downloads,
            like_percentage: info.like_percentage,
            votes: info.votes,
            disabled: false,
            sha256: String::new(),
            source: source.clone(),
            install_dir: dest,
            files: Vec::new(),
            synced: Vec::new(),
            sync_disabled: pre_disabled,
        });
        (record, others, paths, app.settings.allow_http, token)
    };
    let dest = record.install_dir.clone();
    let already_installed = !record.files.is_empty() || !record.synced.is_empty();
    if already_installed && !dest.is_dir() {
        // Maybe an unplugged drive: don't recreate the folder with half an addon in it.
        bail!(
            "the folder {} is not there, so {} was not updated",
            dest.display(),
            info.name
        );
    }
    let targets: Vec<String> = info
        .sync
        .iter()
        .filter(|f| !record.is_sync_disabled(&f.target))
        .map(|f| f.target.clone())
        .collect();
    for t in &targets {
        if clean_rel_path(t).as_deref() != Some(t.as_str()) {
            bail!("{}'s config asks to sync to an unsafe path: {t:?}", info.name);
        }
    }

    let zip_needed = force_zip
        || record.files.is_empty()
        || !record.sha256.eq_ignore_ascii_case(&info.sha256)
        || record.source.url != source.url
        || record.path != info.path
        || (source.kind == SourceKind::Classic && compare_remote(source, &record, remote) == Change::Newer);

    // Validate addons.txt before touching disk.
    {
        let d = dest.clone();
        tokio::task::spawn_blocking(move || addons_txt::check_readable(&d))
            .await
            .context("the addons.txt check failed")??;
    }

    {
        let (d, t, o, od) = (dest.clone(), targets.clone(), owned_by_others.clone(), other_paths.clone());
        let addon_path = info.path.clone();
        let zip_files = if zip_needed { Vec::new() } else { record.files.clone() };
        let mut ours: Vec<String> = record.synced.iter().map(|s| s.target.clone()).collect();
        if zip_needed {
            ours.extend(record.files.iter().cloned());
        }
        tokio::task::spawn_blocking(move || {
            installer::check_sync_targets(&d, &addon_path, &t, &zip_files, &ours, &o, &od, zip_needed)
        })
        .await
        .context("the sync task failed")??;
    }

    let mut effective_version = info.version.clone();
    let mut effective_sha256 = info.sha256.to_ascii_lowercase();
    let mut effective_published_at = info.published_at.clone();
    let mut effective_commit = info.commit.clone();
    let mut extracted_lua: Option<addon_shared::main_lua::MainLuaInfo> = None;

    if zip_needed {
        let was_installed = (!record.files.is_empty()).then(|| record.version.clone());
        let old_path = (!record.path.is_empty() && record.path != info.path).then(|| record.path.clone());
        let mut keep_synced: Vec<String> = record
            .synced
            .iter()
            .map(|s| s.target.clone())
            .filter(|t| targets.iter().any(|x| x.eq_ignore_ascii_case(t)))
            .collect();
        for t in &record.sync_disabled {
            if !keep_synced.iter().any(|k| k.eq_ignore_ascii_case(t)) {
                keep_synced.push(t.clone());
            }
        }
        let owned_paths = other_paths.clone();
        let reserved: std::collections::HashSet<String> = targets.iter().cloned().collect();
        let bytes = match local_zip {
            Some(bytes) => bytes,
            None if source.kind == SourceKind::Classic => {
                // Pin the resolved tag before downloading so "latest" can't shift mid-download.
                let rel = api.classic_release(&source.url, &info.id, "latest").await?;
                effective_version = rel.tag_name.clone();
                effective_sha256 = rel.sha256.clone();
                effective_published_at = rel.published_at.clone();
                if rel.commit.is_some() {
                    effective_commit = rel.commit.clone();
                }
                api.download_classic(&source.url, &info.id, &rel, allow_http).await?
            }
            None => {
                api.download_authed(&source.url, info, auth_token.as_deref(), allow_http)
                    .await?
            }
        };
        let mut pending = record.clone();
        pending.apply_metadata(info);
        pending.path = info.path.clone();
        pending.synced
            .retain(|s| targets.iter().any(|t| t.eq_ignore_ascii_case(&s.target)));
        pending.version = effective_version.clone();
        pending.published_at = effective_published_at.clone();
        pending.commit = effective_commit.clone();
        // Record `release` only after synced files succeed so failed syncs retry.
        pending.sha256 = effective_sha256.clone();
        pending.source = source.clone();

        let dest_for_task = dest.clone();
        let addon_path = info.path.clone();
        let old_path_for_task = old_path.clone();
        let shared_for_commit = shared.clone();
        let addon_name = info.name.clone();
        let was_fresh = was_installed.is_none();
        let keep_disabled = pending.disabled;
        let (files, lua_meta) = tokio::task::spawn_blocking(move || -> Result<_> {
            let scanned = match pre_scanned {
                Some(s) => s,
                None => installer::inspect_zip(&bytes)?,
            };
            let lua_meta = scanned.main_lua().clone();
            apply_lua_fallbacks(
                &mut pending.author,
                &mut pending.version,
                &mut pending.description,
                &lua_meta,
            );
            let commit = |unpacked: &[String]| -> Result<()> {
                if keep_disabled {
                    if let Some(old) = old_path_for_task.as_deref() {
                        let _ = addons_txt::remove(&dest_for_task, old);
                    }
                } else {
                    match old_path_for_task.as_deref() {
                        Some(old) => addons_txt::replace(&dest_for_task, old, &addon_path)?,
                        None => addons_txt::add(&dest_for_task, &addon_path)?,
                    }
                }
                let mut to_save = pending.clone();
                to_save.files = unpacked.to_vec();
                if let Err(e) = save_record(&shared_for_commit, &to_save) {
                    // Roll back addons.txt (best effort); the installer will roll back the folder.
                    if !keep_disabled {
                        if let Some(old) = old_path_for_task.as_deref() {
                            let _ = addons_txt::replace(&dest_for_task, &addon_path, old);
                        } else if was_fresh {
                            let _ = addons_txt::remove(&dest_for_task, &addon_path);
                        }
                    }
                    return Err(e.context(format!("{addon_name} was installed, but")));
                }
                Ok(())
            };
            let files = installer::install_scanned(
                &bytes,
                scanned,
                &dest_for_task,
                &addon_path,
                old_path_for_task.as_deref(),
                &keep_synced,
                &owned_paths,
                &reserved,
                Some(&commit),
            )?;
            Ok((files, lua_meta))
        })
        .await
        .context("the install task failed")??;

        if let Some(old) = old_path {
            let d = dest.clone();
            let _ = tokio::task::spawn_blocking(move || installer::uninstall_dir(&d, &old)).await;
        }

        if effective_version.trim().is_empty() {
            if let Some(ref v) = lua_meta.version {
                effective_version = v.clone();
            }
        }
        extracted_lua = Some(lua_meta);
        record.files = files;
        record.path = info.path.clone();
        record.synced
            .retain(|s| targets.iter().any(|t| t.eq_ignore_ascii_case(&s.target)));
        record.version = effective_version;
        record.published_at = effective_published_at;
        record.commit = effective_commit;
        record.sha256 = effective_sha256;
        record.source = source.clone();
        outcome.zip = Some(was_installed);
    }

    let result = sync_files(
        api,
        source,
        info,
        auth_token.as_deref(),
        allow_http,
        &mut record,
        &owned_by_others,
        &other_paths,
        &mut outcome,
    )
    .await;
    record.apply_metadata(info);
    if let Some(lua_meta) = &extracted_lua {
        apply_lua_fallbacks(
            &mut record.author,
            &mut record.version,
            &mut record.description,
            lua_meta,
        );
    }
    if !zip_needed {
        if info.published_at.is_some() {
            record.published_at = info.published_at.clone();
        }
        if info.commit.is_some() {
            record.commit = info.commit.clone();
        }
    }
    if result.is_ok() {
        record.release = info.release;
        // Preserve monotonic `data_release` high-water mark (including publisher-signed `min_data_release` floor)
        // even if live files are temporarily removed.
        let floor = info.data_release.into_iter().chain(info.min_data_release).max();
        if let Some(dr) = floor {
            record.data_release = Some(record.data_release.unwrap_or(0).max(dr));
        }
    }
    record.source = source.clone();
    save_record(shared, &record)?;
    result?;
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
async fn sync_files(
    api: &Api,
    source: &Source,
    info: &AddonInfo,
    auth_token: Option<&str>,
    allow_http: bool,
    record: &mut ManagedAddon,
    owned_by_others: &HashMap<String, String>,
    other_paths: &HashMap<String, String>,
    outcome: &mut Outcome,
) -> Result<()> {
    let dest = record.install_dir.clone();
    let active: Vec<&addon_shared::SyncFile> = info
        .sync
        .iter()
        .filter(|f| !record.is_sync_disabled(&f.target))
        .collect();
    check_sync_bounds(&info.name, &active)?;
    let targets: Vec<String> = active.iter().map(|f| f.target.clone()).collect();
    {
        let (dest, targets, zip_files, owned, owned_dirs) = (
            dest.clone(),
            targets.clone(),
            record.files.clone(),
            owned_by_others.clone(),
            other_paths.clone(),
        );
        let addon_path = record.path.clone();
        let previously: Vec<String> = record.synced.iter().map(|s| s.target.clone()).collect();
        tokio::task::spawn_blocking(move || {
            installer::check_sync_targets(&dest, &addon_path, &targets, &zip_files, &previously, &owned, &owned_dirs, false)
        })
        .await
        .context("the sync task failed")??;
    }
    let mut stale_files: Vec<addon_shared::SyncFile> = Vec::new();
    for file in &active {
        let (d, t, s) = (dest.clone(), file.target.clone(), file.sha256.clone());
        let stale = tokio::task::spawn_blocking(move || installer::needs_sync(&d, &t, &s))
            .await
            .context("the sync task failed")?;
        if stale {
            stale_files.push((*file).clone());
        } else {
            record.synced.retain(|s| !s.target.eq_ignore_ascii_case(&file.target));
            record.synced.push(SyncedFile {
                target: file.target.clone(),
                sha256: file.sha256.to_ascii_lowercase(),
            });
        }
    }
    if !stale_files.is_empty() {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SYNC_DOWNLOADS));
        let mut downloads = tokio::task::JoinSet::new();
        for file in stale_files {
            let sem = sem.clone();
            let api = api.clone();
            let url = source.url.clone();
            let addon_id = info.id.clone();
            let tok = auth_token.map(str::to_string);
            downloads.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let res = api
                    .download_synced_authed(&url, &addon_id, &file, tok.as_deref(), allow_http)
                    .await;
                (file, res)
            });
        }
        let mut first_err: Option<anyhow::Error> = None;
        while let Some(done) = downloads.join_next().await {
            let (file, res) = done.context("a sync download task failed")?;
            let bytes = match res {
                Ok(b) => b,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
            };
            let (d, t, is_live) = (dest.clone(), file.target.clone(), file.live);
            tokio::task::spawn_blocking(move || -> Result<()> {
                if is_live {
                    addon_shared::validate_live_data_bytes(&t, &bytes)
                        .map_err(|why| anyhow::anyhow!("Refusing to write live synced file {t}: {why}"))?;
                }
                installer::write_synced(&d, &t, &bytes)
            })
            .await
            .context("the sync task failed")??;
            outcome.synced_written += 1;
            record.synced.retain(|s| !s.target.eq_ignore_ascii_case(&file.target));
            record.synced.push(SyncedFile {
                target: file.target.clone(),
                sha256: file.sha256.to_ascii_lowercase(),
            });
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }
    // Files the config no longer syncs (excluding files the user opted out of syncing).
    let dropped: Vec<String> = record
        .synced
        .iter()
        .map(|s| s.target.clone())
        .filter(|t| !targets.iter().any(|x| x.eq_ignore_ascii_case(t)) && !record.is_sync_disabled(t))
        .collect();
    if !dropped.is_empty() {
        let d = dest.clone();
        let to_remove = dropped.clone();
        let failed = tokio::task::spawn_blocking(move || installer::remove_files(&d, &to_remove))
            .await
            .context("the sync task failed")?;
        let failed_paths: Vec<String> = failed.iter().map(|(p, _)| p.clone()).collect();
        let disabled = &record.sync_disabled;
        record.synced.retain(|s| {
            targets.iter().any(|x| x.eq_ignore_ascii_case(&s.target))
                || disabled.iter().any(|d| d.eq_ignore_ascii_case(&s.target))
                || failed_paths.iter().any(|f| f.eq_ignore_ascii_case(&s.target))
        });
        outcome.synced_removed += dropped.len() - failed.len();
        if let Some((path, err)) = failed.first() {
            bail!("could not delete {path}, which {} no longer syncs: {err}", info.name);
        }
    }
    // Prune opt-out entries the server no longer offers at all.
    record
        .sync_disabled
        .retain(|t| info.sync.iter().any(|f| f.target.eq_ignore_ascii_case(t)));
    record.synced.sort_by(|a, b| a.target.cmp(&b.target));
    Ok(())
}

fn save_record(shared: &Shared, record: &ManagedAddon) -> Result<()> {
    let mut app = shared.lock().unwrap();
    app.settings.upsert_addon(record.clone());
    app.pre_sync_disabled.remove(&record.id);
    app.save()
}


pub async fn install(shared: &Shared, api: &Api, source_url: &str, id: &str) -> Result<String> {
    if let Some(zip) = source_url.strip_prefix("file://") {
        return install_local(shared, api, zip).await;
    }
    if source_url.starts_with("https://github.com/")
        && shared.lock().unwrap().source_by_url(source_url).is_none()
    {
        let folder = shared
            .lock()
            .unwrap()
            .settings
            .addon(id)
            .map(|m| m.path.clone())
            .unwrap_or_default();
        return super::local::install_github(shared, api, source_url, "", &folder).await;
    }
    let (source, catalog, remote, force, target_dir) = {
        let app = shared.lock().unwrap();
        let source = app
            .source_by_url(source_url)
            .cloned()
            .ok_or_else(|| anyhow!("{source_url} is no longer a source."))?;
        let catalog = match app.remote.get(source_url) {
            Some(Ok(list)) => list.clone(),
            _ => Vec::new(),
        };
        let remote = catalog
            .iter()
            .find(|a| a.info.id == id)
            .cloned()
            .ok_or_else(|| anyhow!("{} does not offer {id}; press Refresh.", source.name))?;
        // Pressing the button on an up-to-date addon means "Reinstall".
        let existing = app.settings.addon(id);
        let force = existing
            .is_some_and(|m| m.source.url == source.url && compare_remote(&source, m, &remote) == Change::Same);
        let target_dir = existing
            .map(|m| m.install_dir.clone())
            .or_else(|| app.settings.default_install_dir.clone());
        (source, catalog, remote, force, target_dir)
    };
    let installed_deps = if let Some(dest) = target_dir.as_deref() {
        install_missing_dependencies(shared, api, &source, &remote, &catalog, dest).await?
    } else {
        Vec::new()
    };
    let outcome = apply_remote(shared, api, &source, &remote, force).await?;
    let dest = shared.lock().unwrap().settings.addon(id).map(|m| m.install_dir.clone()).unwrap_or_default();
    sort_addons_txt_for(shared, &dest).await;
    rescan_detected_async(shared).await;
    let mut msg = outcome.describe(&remote.info, &dest);
    if !installed_deps.is_empty() {
        let label = if installed_deps.len() == 1 { "dependency" } else { "dependencies" };
        let trimmed = msg.trim_end_matches('.');
        msg = format!("{trimmed} (also installed {} {label}: {}).", installed_deps.len(), installed_deps.join(", "));
    }
    Ok(msg)
}

/// Refreshes all sources and local zips and returns pending updates without installing.
pub async fn preview_updates(shared: &Shared, api: &Api) -> Result<(Vec<PendingUpdate>, Vec<String>)> {
    let (sources, addons) = {
        let mut app = shared.lock().unwrap();
        app.readmes.clear();
        (collect_sources(&app, true), app.settings.addons.clone())
    };
    let fetched = fetch_all_sources(shared, api, &sources).await?;
    shared.lock().unwrap().last_refreshed = Some(std::time::Instant::now());
    let mut pending = Vec::new();
    let mut warnings = Vec::new();
    for (source_entry, auth_info, res) in fetched {
        let url = source_entry.url.clone();
        shared.lock().unwrap().apply_auth_info(&source_entry, auth_info);
        let list = match res {
            Ok(list) => list,
            Err(e) => {
                shared.lock().unwrap().store_remote(&url, Err(e.clone()));
                warnings.push(format!("{}: {e}", source_entry.name));
                continue;
            }
        };
        shared.lock().unwrap().store_remote(&url, Ok(list.clone()));
        for m in addons.iter().filter(|m| m.source.url == url) {
            let Some(remote) = list.iter().find(|a| a.info.id == m.id) else {
                continue;
            };
            let (source, trusted) = {
                let app = shared.lock().unwrap();
                let source = app.source_for(&m.source);
                let trusted = !matches!(app.trust(&source, &remote.info), Trust::Rejected(_));
                (source, trusted)
            };
            if !trusted || (source.kind == SourceKind::Classic && !remote.has_release) {
                continue;
            }
            if compare_remote(&source, m, remote) == Change::Newer {
                let zip_needed = !m.sha256.eq_ignore_ascii_case(&remote.info.sha256)
                    || m.path != remote.info.path
                    || (source.kind == SourceKind::Classic && m.version != remote.info.version);
                let (download_size, summary, release_notes) = if zip_needed {
                    let notes_raw = remote
                        .info
                        .release_notes
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let summary = notes_raw
                        .and_then(first_changelog_line)
                        .or_else(|| first_changelog_line(&remote.info.long_description))
                        .unwrap_or_else(|| "New release".into());
                    let release_notes = notes_raw
                        .map(|n| truncate_notes(n, 4000))
                        .unwrap_or_default();
                    (remote.info.size, summary, release_notes)
                } else {
                    let changed_sync: Vec<&addon_shared::SyncFile> = remote
                        .info
                        .sync
                        .iter()
                        .filter(|f| !m.is_sync_disabled(&f.target))
                        .filter(|f| {
                            !m.synced
                                .iter()
                                .any(|s| s.target == f.target && s.sha256.eq_ignore_ascii_case(&f.sha256))
                        })
                        .collect();
                    let sync_bytes: u64 = changed_sync.iter().map(|f| f.size).fold(0u64, u64::saturating_add);
                    let summary = if changed_sync.iter().any(|f| f.live) {
                        "Live data updated".into()
                    } else {
                        "Synced files changed".into()
                    };
                    (sync_bytes, summary, String::new())
                };
                pending.push(PendingUpdate {
                    id: m.id.clone(),
                    name: remote.info.name.clone(),
                    source_name: source.name.clone(),
                    old_version: m.version.clone(),
                    new_version: remote.info.version.clone(),
                    size: download_size,
                    summary,
                    release_notes,
                    sync_only: !zip_needed,
                });
            }
        }
        // Also include Classic Addon Manager (CAM) unmanaged addons that have an update available.
        if source_entry.kind == SourceKind::Classic {
            let cam_matches: Vec<(RemoteAddon, String)> = {
                let app = shared.lock().unwrap();
                let source = app.source_for(&source_entry);
                let unmanaged = app.detected_unmanaged();
                list.iter()
                    .filter(|remote| {
                        remote.has_release
                            && !addons.iter().any(|m| m.id == remote.info.id)
                            && !matches!(app.trust(&source, &remote.info), Trust::Rejected(_))
                    })
                    .filter_map(|remote| {
                        let d = unmanaged.iter().find(|d| {
                            d.folder.eq_ignore_ascii_case(&remote.info.path)
                                || d.folder.eq_ignore_ascii_case(&remote.info.id)
                        })?;
                        let DetectedOrigin::ClassicManager(cam) = &d.origin else {
                            return None;
                        };
                        cam_has_update(cam, remote).then(|| (remote.clone(), cam.version.clone()))
                    })
                    .collect()
            };
            for (remote, old_ver) in cam_matches {
                let notes_raw = remote
                    .info
                    .release_notes
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let summary = notes_raw
                    .and_then(first_changelog_line)
                    .or_else(|| first_changelog_line(&remote.info.long_description))
                    .unwrap_or_else(|| "New release".into());
                let release_notes = notes_raw
                    .map(|n| truncate_notes(n, 4000))
                    .unwrap_or_default();
                pending.push(PendingUpdate {
                    id: remote.info.id.clone(),
                    name: remote.info.name.clone(),
                    source_name: source_entry.name.clone(),
                    old_version: old_ver,
                    new_version: remote.info.version.clone(),
                    size: remote.info.size,
                    summary,
                    release_notes,
                    sync_only: false,
                });
            }
        }
    }
    for (record, read) in refresh_local(shared).await {
        if let Ok((info, Some(_))) = read {
            let why = local_change(&record, &info).unwrap_or("Local zip changed");
            pending.push(PendingUpdate {
                id: record.id.clone(),
                name: info.name.clone(),
                source_name: "This computer".into(),
                old_version: record.version.clone(),
                new_version: info.version.clone(),
                size: info.size,
                summary: why.to_string(),
                release_notes: info
                    .release_notes
                    .as_deref()
                    .map(|n| truncate_notes(n, 4000))
                    .unwrap_or_default(),
                sync_only: false,
            });
        }
    }
    rescan_detected_async(shared).await;
    pending.sort_by_key(|p| p.name.to_lowercase());
    Ok((pending, warnings))
}

fn truncate_notes(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let cut: String = trimmed.chars().take(max_chars).collect();
        format!("{}…", cut.trim_end())
    }
}

fn first_changelog_line(text: &str) -> Option<String> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("---"))?;
    let clean = line.trim_start_matches(['#', '-', '*', '>', ' ']).trim();
    if clean.is_empty() {
        return None;
    }
    let truncated: String = clean.chars().take(140).collect();
    Some(if clean.chars().count() > 140 { format!("{truncated}…") } else { truncated })
}

#[cfg(test)]
pub async fn update_all(shared: &Shared, api: &Api) -> Result<String> {
    update_selected(shared, api, None).await
}

/// Updates all installed addons, or only those in `selected_ids`.
pub async fn update_selected(
    shared: &Shared,
    api: &Api,
    selected_ids: Option<&std::collections::HashSet<String>>,
) -> Result<String> {
    update_selected_inner(shared, api, selected_ids, false).await
}

/// Silently syncs changed synced files for an installed addon without updating its zip.
/// - When the installed zip already matches the server, syncs all active `info.sync` files
///   (and prunes files the server no longer syncs).
/// - When a newer zip update is pending, still syncs any changed active `live=#true` files
///   without advancing the addon's installed zip/release metadata.
async fn sync_files_only(
    shared: &Shared,
    api: &Api,
    source: &Source,
    remote: &RemoteAddon,
    m: &ManagedAddon,
) -> Result<Outcome> {
    if source.kind != SourceKind::Signed {
        return Ok(Outcome::default());
    }
    let info = &remote.info;
    if info.sync.is_empty() && m.synced.is_empty() {
        return Ok(Outcome::default());
    }
    let (mut record, owned_by_others, other_paths, allow_http, auth_token) = {
        let app = shared.lock().unwrap();
        app.check_url_allowed(&source.url)?;
        if let Trust::Rejected(why) = app.trust_uncached(source, info) {
            bail!("{} is {why}", info.name);
        }
        let Some(existing) = app.settings.addon(&m.id).cloned() else {
            return Ok(Outcome::default());
        };
        if existing.source.url != source.url {
            return Ok(Outcome::default());
        }
        match compare(&existing, info) {
            Change::Older | Change::ChangedWithoutNewRelease => return Ok(Outcome::default()),
            Change::Same | Change::Newer => {}
        }
        let (others, paths) = app.other_addon_ownership(&existing.id, &existing.install_dir);
        let token = app.credentials.get(&source.url);
        (existing, others, paths, app.settings.allow_http, token)
    };
    if !record.install_dir.is_dir() {
        return Ok(Outcome::default());
    }
    let zip_needed = record.files.is_empty()
        || !record.sha256.eq_ignore_ascii_case(&info.sha256)
        || record.path != info.path;

    let mut outcome = Outcome::default();
    if !zip_needed {
        sync_files(
            api,
            source,
            info,
            auth_token.as_deref(),
            allow_http,
            &mut record,
            &owned_by_others,
            &other_paths,
            &mut outcome,
        )
        .await?;
        record.release = info.release;
        let floor = info.data_release.into_iter().chain(info.min_data_release).max();
        if let Some(dr) = floor {
            record.data_release = Some(record.data_release.unwrap_or(0).max(dr));
        }
        record.source = source.clone();
        let changed_meta = outcome.changed()
            || shared.lock().unwrap().settings.addon(&record.id).is_some_and(|cur| {
                cur.release != record.release
                    || cur.data_release != record.data_release
                    || cur.synced != record.synced
            });
        if changed_meta {
            save_record(shared, &record)?;
        }
        return Ok(outcome);
    }

    // A newer zip is pending: only refresh already-installed `live=#true` files silently,
    // never introducing brand-new live files from an unapproved/uninstalled release.
    let live_files: Vec<addon_shared::SyncFile> = info
        .sync
        .iter()
        .filter(|f| {
            f.live
                && !record.is_sync_disabled(&f.target)
                && record
                    .synced
                    .iter()
                    .any(|s| s.target.eq_ignore_ascii_case(&f.target))
        })
        .cloned()
        .collect();
    if live_files.is_empty() {
        return Ok(Outcome::default());
    }
    let live_refs: Vec<&addon_shared::SyncFile> = live_files.iter().collect();
    check_sync_bounds(&info.name, &live_refs)?;
    let dest = record.install_dir.clone();
    let targets: Vec<String> = live_files.iter().map(|f| f.target.clone()).collect();
    for t in &targets {
        if clean_rel_path(t).as_deref() != Some(t.as_str()) {
            bail!("{}'s config asks to sync to an unsafe path: {t:?}", info.name);
        }
    }
    {
        let (dest, targets, zip_files, owned, owned_dirs) = (
            dest.clone(),
            targets.clone(),
            record.files.clone(),
            owned_by_others.clone(),
            other_paths.clone(),
        );
        let addon_path = record.path.clone();
        let previously: Vec<String> = record.synced.iter().map(|s| s.target.clone()).collect();
        tokio::task::spawn_blocking(move || {
            installer::check_sync_targets(&dest, &addon_path, &targets, &zip_files, &previously, &owned, &owned_dirs, false)
        })
        .await
        .context("the sync task failed")??;
    }
    let mut stale_files = Vec::new();
    for file in &live_files {
        let (d, t, s) = (dest.clone(), file.target.clone(), file.sha256.clone());
        let stale = tokio::task::spawn_blocking(move || installer::needs_sync(&d, &t, &s))
            .await
            .context("the sync task failed")?;
        if stale {
            stale_files.push(file.clone());
        } else {
            record.synced.retain(|s| !s.target.eq_ignore_ascii_case(&file.target));
            record.synced.push(SyncedFile {
                target: file.target.clone(),
                sha256: file.sha256.to_ascii_lowercase(),
            });
        }
    }
    if !stale_files.is_empty() {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SYNC_DOWNLOADS));
        let mut downloads = tokio::task::JoinSet::new();
        for file in stale_files {
            let sem = sem.clone();
            let api = api.clone();
            let url = source.url.clone();
            let addon_id = info.id.clone();
            let tok = auth_token.clone();
            downloads.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let res = api
                    .download_synced_authed(&url, &addon_id, &file, tok.as_deref(), allow_http)
                    .await;
                (file, res)
            });
        }
        let mut first_err: Option<anyhow::Error> = None;
        while let Some(done) = downloads.join_next().await {
            let (file, res) = done.context("a sync download task failed")?;
            let bytes = match res {
                Ok(b) => b,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                    continue;
                }
            };
            let (d, t, is_live) = (dest.clone(), file.target.clone(), file.live);
            tokio::task::spawn_blocking(move || -> Result<()> {
                if is_live {
                    addon_shared::validate_live_data_bytes(&t, &bytes)
                        .map_err(|why| anyhow::anyhow!("Refusing to write live synced file {t}: {why}"))?;
                }
                installer::write_synced(&d, &t, &bytes)
            })
            .await
            .context("the sync task failed")??;
            outcome.synced_written += 1;
            record.synced.retain(|s| !s.target.eq_ignore_ascii_case(&file.target));
            record.synced.push(SyncedFile {
                target: file.target.clone(),
                sha256: file.sha256.to_ascii_lowercase(),
            });
        }
        if let Some(err) = first_err {
            record.synced.sort_by(|a, b| a.target.cmp(&b.target));
            let _ = save_record(shared, &record);
            return Err(err);
        }
    }
    record.synced.sort_by(|a, b| a.target.cmp(&b.target));
    if let Some(dr) = info.data_release {
        record.data_release = Some(record.data_release.unwrap_or(0).max(dr));
    }
    let changed_meta = outcome.changed()
        || shared.lock().unwrap().settings.addon(&record.id).is_some_and(|cur| {
            cur.data_release != record.data_release || cur.synced != record.synced
        });
    if changed_meta {
        save_record(shared, &record)?;
    }
    Ok(outcome)
}

/// Silently syncs all changed synced files across currently fetched signed sources without prompting.
pub async fn sync_all_changed_files(shared: &Shared, api: &Api) -> (Vec<String>, Vec<String>) {
    let jobs: Vec<(Source, RemoteAddon, ManagedAddon)> = {
        let app = shared.lock().unwrap();
        app.settings
            .addons
            .iter()
            .filter_map(|m| {
                let source = app.source_for(&m.source);
                if source.kind != SourceKind::Signed {
                    return None;
                }
                let Ok(list) = app.remote.get(&m.source.url)? else {
                    return None;
                };
                let remote = list.iter().find(|r| r.info.id == m.id)?.clone();
                if remote.info.sync.is_empty() && m.synced.is_empty() {
                    return None;
                }
                Some((source, remote, m.clone()))
            })
            .collect()
    };
    let mut changes = Vec::new();
    let mut errors = Vec::new();
    for (source, remote, m) in jobs {
        match sync_files_only(shared, api, &source, &remote, &m).await {
            Ok(outcome) if outcome.changed() => {
                changes.push(outcome.describe(&remote.info, &m.install_dir));
            }
            Ok(_) => {}
            Err(e) => errors.push(format!("{}: {e:#}", m.name)),
        }
    }
    (changes, errors)
}

/// Background update pass that respects per-source poll floors, `Retry-After` backoff, and per-server
/// `auto_update` (synced files always update automatically; addon zips auto-install only when enabled on that server).
pub async fn background_update_check(shared: &Shared, api: &Api) -> Result<String> {
    update_selected_inner(shared, api, None, true).await
}

async fn update_selected_inner(
    shared: &Shared,
    api: &Api,
    selected_ids: Option<&std::collections::HashSet<String>>,
    background: bool,
) -> Result<String> {
    let (sources, addons) = {
        let mut app = shared.lock().unwrap();
        let now = std::time::Instant::now();
        app.last_check = Some(now);
        let all_sources = collect_sources(&app, true);
        let due_sources: Vec<Source> = if background {
            all_sources
                .into_iter()
                .filter(|s| app.source_background_poll_due(s, api))
                .collect()
        } else {
            all_sources
        };
        if !background || !due_sources.is_empty() {
            app.last_refreshed = Some(now);
            app.readmes.clear();
            app.images
                .retain(|_, state| matches!(state, ImageState::Loading | ImageState::Loaded(Some(_))));
        }
        (due_sources, app.settings.addons.clone())
    };
    let fetched = if sources.is_empty() {
        Vec::new()
    } else {
        fetch_all_sources(shared, api, &sources).await?
    };
    let mut changes = Vec::new();
    let mut errors = Vec::new();
    for (source_entry, auth_info, res) in fetched {
        let url = source_entry.url.clone();
        shared.lock().unwrap().apply_auth_info(&source_entry, auth_info);
        let list = match res {
            Ok(list) => list,
            Err(e) => {
                shared.lock().unwrap().store_remote(&url, Err(e.clone()));
                errors.push(e);
                continue;
            }
        };
        shared.lock().unwrap().store_remote(&url, Ok(list.clone()));
        let mut dirs_to_sort: Vec<PathBuf> = Vec::new();
        for m in addons.iter().filter(|m| m.source.url == url) {
            if selected_ids.is_some_and(|ids| !ids.contains(&m.id)) {
                continue;
            }
            let Some(remote) = list.iter().find(|a| a.info.id == m.id) else {
                continue; // No longer offered: leave it alone.
            };
            // Use the source as it is in Settings now (its key or auto_update flag may have changed).
            let source = shared.lock().unwrap().source_for(&m.source);
            if source.kind == SourceKind::Classic && !remote.has_release {
                continue;
            }
            if background && !source.auto_update {
                // Per-server addon auto-updating is off: still sync changed files silently without asking.
                match sync_files_only(shared, api, &source, remote, m).await {
                    Ok(outcome) if outcome.changed() => {
                        changes.push(outcome.describe(&remote.info, &m.install_dir));
                    }
                    Ok(_) => {}
                    Err(e) => errors.push(format!("{}: {e:#}", m.name)),
                }
                continue;
            }
            if compare_remote(&source, m, remote) == Change::Newer && !remote.info.dependencies.is_empty() {
                if let Err(e) = install_missing_dependencies(shared, api, &source, remote, &list, &m.install_dir).await {
                    errors.push(format!("{}: {e:#}", m.name));
                    continue;
                }
            }
            match apply_remote(shared, api, &source, remote, false).await {
                Ok(outcome) if outcome.changed() => {
                    changes.push(outcome.describe(&remote.info, &m.install_dir));
                    if !dirs_to_sort.iter().any(|d| same_dir(d, &m.install_dir)) {
                        dirs_to_sort.push(m.install_dir.clone());
                    }
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("{}: {e:#}", m.name)),
            }
        }
        // Also update Classic Addon Manager (CAM) unmanaged addons that have an update available
        // (in background mode, only when auto-update is enabled for the Classic catalog).
        if source_entry.kind == SourceKind::Classic {
            let (source, cam_updates): (Source, Vec<(RemoteAddon, PathBuf)>) = {
                let app = shared.lock().unwrap();
                let source = app.source_for(&source_entry);
                if background && !source.auto_update {
                    (source, Vec::new())
                } else {
                    let unmanaged = app.detected_unmanaged();
                    let matches = list
                        .iter()
                        .filter(|remote| {
                            remote.has_release
                                && selected_ids.is_none_or(|ids| ids.contains(&remote.info.id))
                                && !addons.iter().any(|m| m.id == remote.info.id)
                                && !matches!(app.trust(&source, &remote.info), Trust::Rejected(_))
                        })
                        .filter_map(|remote| {
                            let d = unmanaged.iter().find(|d| {
                                d.folder.eq_ignore_ascii_case(&remote.info.path)
                                    || d.folder.eq_ignore_ascii_case(&remote.info.id)
                            })?;
                            let DetectedOrigin::ClassicManager(cam) = &d.origin else {
                                return None;
                            };
                            cam_has_update(cam, remote).then(|| (remote.clone(), d.install_dir.clone()))
                        })
                        .collect();
                    (source, matches)
                }
            };
            for (remote, install_dir) in cam_updates {
                if !remote.info.dependencies.is_empty() {
                    if let Err(e) =
                        install_missing_dependencies(shared, api, &source, &remote, &list, &install_dir).await
                    {
                        errors.push(format!("{}: {e:#}", remote.info.name));
                        continue;
                    }
                }
                match apply_remote(shared, api, &source, &remote, false).await {
                    Ok(outcome) if outcome.changed() => {
                        changes.push(outcome.describe(&remote.info, &install_dir));
                        if !dirs_to_sort.iter().any(|d| same_dir(d, &install_dir)) {
                            dirs_to_sort.push(install_dir);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => errors.push(format!("{}: {e:#}", remote.info.name)),
                }
            }
        }
        for dir in dirs_to_sort {
            sort_addons_txt_for(shared, &dir).await;
        }
    }
    // Addons installed from local zips: reinstall on explicit update; in background only refresh their status.
    for (record, read) in refresh_local(shared).await {
        if background || selected_ids.is_some_and(|ids| !ids.contains(&record.id)) {
            continue;
        }
        // Unreadable zips are shown in the list; unchanged ones need nothing.
        let Ok((info, Some(bytes))) = read else { continue };
        let remote = RemoteAddon::from_signed(info.clone());
        match apply_from(shared, api, &record.source, &remote, true, Some(bytes), None).await {
            Ok(outcome) => changes.push(outcome.describe(&info, &record.install_dir)),
            Err(e) => errors.push(format!("{}: {e:#}", record.name)),
        }
    }
    rescan_detected_async(shared).await;
    let summary = if changes.is_empty() {
        "Everything is up to date.".to_string()
    } else {
        changes.join(" ")
    };
    if errors.is_empty() {
        Ok(summary)
    } else {
        let done = if changes.is_empty() { String::new() } else { format!("{summary} ") };
        bail!("{done}Problems: {}", errors.join("; "))
    }
}

/// Toggles an installed addon in `addons.txt` while keeping its files and `.data/` intact.
pub async fn set_enabled(shared: &Shared, id: &str, enabled: bool) -> Result<String> {
    let (managed, detected_opt, dependents) = {
        let app = shared.lock().unwrap();
        let managed = app.settings.addon(id).cloned();
        let detected = if managed.is_none() {
            app.find_detected_unmanaged(id)
                .or_else(|| {
                    app.remote
                        .values()
                        .flatten()
                        .flatten()
                        .find(|r| r.info.id == id && !r.info.path.is_empty())
                        .and_then(|r| app.find_detected_unmanaged(&r.info.path))
                })
                .cloned()
        } else {
            None
        };
        let folder = managed
            .as_ref()
            .map(|m| m.path.as_str())
            .filter(|p| !p.is_empty())
            .or_else(|| detected.as_ref().map(|d| d.folder.as_str()))
            .unwrap_or("");
        let dependents = if !enabled {
            app.installed_dependents(id, folder)
        } else {
            Vec::new()
        };
        (managed, detected, dependents)
    };

    let (dir, folder, display_name, is_managed) = match (managed, detected_opt) {
        (Some(m), _) => {
            if m.path.is_empty() {
                bail!("{} has no recorded folder, so it can't be toggled in addons.txt.", m.name);
            }
            (m.install_dir, m.path, m.name, true)
        }
        (None, Some(d)) => {
            let display = match &d.origin {
                DetectedOrigin::ClassicManager(cam) if !cam.alias.trim().is_empty() => cam.alias.trim().to_string(),
                _ => d
                    .lua_meta()
                    .and_then(|l| l.name.clone())
                    .unwrap_or_else(|| d.folder.replace('_', " ")),
            };
            (d.install_dir, d.folder, display, false)
        }
        (None, None) => bail!("{id} is not installed."),
    };

    if !dir.is_dir() {
        bail!("The folder {} is not there, so {} was not changed.", dir.display(), display_name);
    }

    let dir_for_task = dir.clone();
    let folder_for_task = folder.clone();
    let display_for_task = display_name.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        addons_txt::check_readable(&dir_for_task).context("checking addons.txt")?;
        if enabled {
            let status = addon_shared::main_lua::inspect_addon_dir(&dir_for_task.join(&folder_for_task));
            if let Some(problem) = status.problem() {
                bail!(
                    "Cannot enable {display_for_task}: {problem}. Fix or reinstall it first so ArcheAge Classic can load addons safely."
                );
            }
            addons_txt::add(&dir_for_task, &folder_for_task).context("updating addons.txt")?;
        } else {
            addons_txt::remove(&dir_for_task, &folder_for_task).context("updating addons.txt")?;
        }
        Ok(())
    })
    .await
    .context("the addons.txt update failed")??;

    if is_managed {
        let mut app = shared.lock().unwrap();
        if let Some(m) = app.settings.addons.iter_mut().find(|a| a.id == id) {
            m.disabled = !enabled;
        }
        app.save()?;
    }
    if enabled {
        sort_addons_txt_for(shared, &dir).await;
    }
    rescan_detected_async(shared).await;

    if enabled {
        Ok(format!("Enabled {display_name}."))
    } else if dependents.is_empty() {
        Ok(format!("Disabled {display_name} (files kept on disk)."))
    } else {
        Ok(format!(
            "Disabled {display_name} (note: {} depend{} on it).",
            dependents.join(", "),
            if dependents.len() == 1 { "s" } else { "" }
        ))
    }
}

/// Toggles per-file syncing for `target` (pre-install preference, opt-out keeping local copy, or immediate re-sync).
pub async fn set_file_sync(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    id: &str,
    target: &str,
    enabled: bool,
) -> Result<String> {
    let sync_job = {
        let mut app = shared.lock().unwrap();
        let Some(mut m) = app.settings.addon(id).cloned() else {
            let entry = app.pre_sync_disabled.entry(id.to_string()).or_default();
            if enabled {
                entry.retain(|t| t != target);
                if entry.is_empty() {
                    app.pre_sync_disabled.remove(id);
                }
                return Ok(format!("Will sync {target} when installed."));
            } else {
                if !entry.iter().any(|t| t == target) {
                    entry.push(target.to_string());
                    entry.sort();
                }
                return Ok(format!("Will skip syncing {target} when installed."));
            }
        };

        if !enabled {
            m.set_sync_disabled(target, true);
            m.synced.retain(|s| !s.target.eq_ignore_ascii_case(target));
            let on_disk = m.install_dir.join(target).is_file();
            app.settings.upsert_addon(m);
            app.save()?;
            return Ok(if on_disk {
                format!("Stopped syncing {target} (kept local copy on disk).")
            } else {
                format!("Stopped syncing {target}.")
            });
        }

        // Re-enabling sync on an installed addon: verify trust live (uncached) before syncing.
        let src_url = if !m.source.url.is_empty() { m.source.url.as_str() } else { source_url };
        let source = app.source_for(&m.source);
        let remote_file = app
            .remote
            .get(src_url)
            .and_then(|r| r.as_ref().ok())
            .and_then(|list| list.iter().find(|r| r.info.id == id))
            .filter(|r| !matches!(app.trust_uncached(&source, &r.info), Trust::Rejected(_)))
            .and_then(|r| {
                r.info
                    .sync
                    .iter()
                    .find(|f| f.target.eq_ignore_ascii_case(target))
                    .map(|f| (r.info.clone(), f.clone()))
            });

        let Some((info, sync_file)) = remote_file else {
            m.set_sync_disabled(target, false);
            app.settings.upsert_addon(m);
            app.save()?;
            return Ok(format!("Enabled syncing for {target} (will sync on next update)."));
        };

        if source.kind == SourceKind::Signed
            && (m.source.url == source.url || same_publisher(&m.source, &source))
        {
            match compare(&m, &info) {
                Change::Older => bail!(
                    "{} offers an older release than the one installed; refusing to sync {target}",
                    source.name
                ),
                Change::ChangedWithoutNewRelease => bail!(
                    "{}'s files changed on {} without a new release number; refusing to sync {target}",
                    info.name,
                    source.name
                ),
                Change::Same | Change::Newer => {}
            }
        }

        app.check_url_allowed(&source.url)?;
        let (owned_by_others, other_paths) = app.other_addon_ownership(id, &m.install_dir);
        let auth_token = app.credentials.get(&source.url);
        let allow_http = app.settings.allow_http;
        (source, info, sync_file, m, owned_by_others, other_paths, auth_token, allow_http)
    };

    let (source, info, sync_file, m, owned_by_others, other_paths, auth_token, allow_http) = sync_job;
    let dest = m.install_dir.clone();
    if !dest.is_dir() {
        bail!("The folder {} is not there, so {target} was not synced.", dest.display());
    }
    if clean_rel_path(target).as_deref() != Some(target) {
        bail!("{}'s config asks to sync to an unsafe path: {target:?}", info.name);
    }
    {
        let (d, t, zip_files, o, od) = (
            dest.clone(),
            vec![target.to_string()],
            m.files.clone(),
            owned_by_others,
            other_paths,
        );
        let addon_path = m.path.clone();
        // The user explicitly opted back in to syncing `target`, so allow overwriting
        // any local copy left behind while syncing was disabled.
        let mut previously: Vec<String> = m.synced.iter().map(|s| s.target.clone()).collect();
        if !previously.iter().any(|p| p == target) {
            previously.push(target.to_string());
        }
        tokio::task::spawn_blocking(move || {
            installer::check_sync_targets(&d, &addon_path, &t, &zip_files, &previously, &o, &od, false)
        })
        .await
        .context("the sync task failed")??;
    }

    let (d, t, sha) = (dest.clone(), target.to_string(), sync_file.sha256.clone());
    let stale = tokio::task::spawn_blocking(move || installer::needs_sync(&d, &t, &sha))
        .await
        .context("the sync task failed")?;
    if stale {
        let bytes = api
            .download_synced_authed(&source.url, &info.id, &sync_file, auth_token.as_deref(), allow_http)
            .await?;
        let (d, t, is_live) = (dest.clone(), target.to_string(), sync_file.live);
        tokio::task::spawn_blocking(move || -> Result<()> {
            if is_live {
                addon_shared::validate_live_data_bytes(&t, &bytes)
                    .map_err(|why| anyhow::anyhow!("Refusing to write live synced file {t}: {why}"))?;
            }
            installer::write_synced(&d, &t, &bytes)
        })
        .await
        .context("the sync task failed")??;
    }

    {
        let mut app = shared.lock().unwrap();
        if let Some(record) = app.settings.addons.iter_mut().find(|a| a.id == id) {
            record.set_sync_disabled(target, false);
            record.synced.retain(|s| !s.target.eq_ignore_ascii_case(target));
            record.synced.push(SyncedFile {
                target: sync_file.target.clone(),
                sha256: sync_file.sha256.to_ascii_lowercase(),
            });
            record.synced.sort_by(|a, b| a.target.cmp(&b.target));
            if let Some(remote_data_rel) = info.data_release {
                if !live_sync_out_of_date(record, &info) {
                    record.data_release = Some(record.data_release.unwrap_or(0).max(remote_data_rel));
                }
            }
        }
        app.save()?;
    }
    rescan_detected_async(shared).await;

    Ok(if stale {
        format!("Synced {target} from {}.", source.name)
    } else {
        format!("Enabled syncing for {target} (already up to date).")
    })
}

/// Removes a managed or detected addon from `addons.txt` and disk.
pub async fn remove(shared: &Shared, id: &str) -> Result<String> {
    let (managed, detected_opt) = {
        let app = shared.lock().unwrap();
        let managed = app.settings.addon(id).cloned();
        let detected = if managed.is_none() {
            app.find_detected_unmanaged(id)
                .or_else(|| {
                    app.remote
                        .values()
                        .flatten()
                        .flatten()
                        .find(|r| r.info.id == id && !r.info.path.is_empty())
                        .and_then(|r| app.find_detected_unmanaged(&r.info.path))
                })
                .cloned()
        } else {
            None
        };
        (managed, detected)
    };

    if let Some(d) = detected_opt {
        let dir = d.install_dir.clone();
        if !dir.is_dir() {
            bail!("The folder {} is not there, so nothing was removed.", dir.display());
        }
        let folder = d.folder.clone();
        let dir_for_task = dir.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            addons_txt::check_readable(&dir_for_task).context("checking addons.txt")?;
            installer::uninstall_dir(&dir_for_task, &folder)?;
            addons_txt::remove(&dir_for_task, &folder).context("updating addons.txt")?;
            Ok(())
        })
        .await
        .context("the removal task failed")??;
        sort_addons_txt_for(shared, &dir).await;
        rescan_detected_async(shared).await;
        let display = match &d.origin {
            DetectedOrigin::ClassicManager(cam) if !cam.alias.trim().is_empty() => cam.alias.trim().to_string(),
            _ => d.folder.replace('_', " "),
        };
        return Ok(format!("Removed {display}."));
    }

    let addon = managed.ok_or_else(|| anyhow!("{id} is not installed."))?;
    let dir = addon.install_dir.clone();
    if !dir.is_dir() {
        // Maybe an unplugged drive: keep the record rather than forget files
        // that are still somewhere.
        bail!(
            "The folder {} is not there, so nothing was removed. If it is gone for good, \
             delete the addon {id:?} entry from {} while the app is closed.",
            dir.display(),
            shared.lock().unwrap().settings_path.display()
        );
    }
    if !addon.path.is_empty() {
        let addon_path = addon.path.clone();
        let dir_for_task = dir.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            addons_txt::check_readable(&dir_for_task).context("checking addons.txt")?;
            installer::uninstall_dir(&dir_for_task, &addon_path)?;
            addons_txt::remove(&dir_for_task, &addon_path).context("updating addons.txt")?;
            Ok(())
        })
        .await
        .context("the removal task failed")??;
        {
            let mut app = shared.lock().unwrap();
            app.settings.remove_addon(id);
            app.save()?;
        }
        sort_addons_txt_for(shared, &dir).await;
        rescan_detected_async(shared).await;
        return Ok(format!("Removed {}.", addon.name));
    }
    // Legacy record without a `path`: fall back to removing individual files.
    let files: Vec<String> = addon.all_files().cloned().collect();
    let failed = tokio::task::spawn_blocking(move || installer::uninstall(&dir, &files))
        .await
        .context("the removal task failed")?;
    if failed.is_empty() {
        {
            let mut app = shared.lock().unwrap();
            app.settings.remove_addon(id);
            app.save()?;
        }
        rescan_detected_async(shared).await;
        Ok(format!("Removed {}.", addon.name))
    } else {
        // Keep managing whatever is left so it can be removed later.
        let (first, err) = &failed[0];
        let message = format!(
            "Could not delete {} file{} of {} (first: {first}: {err}).",
            failed.len(),
            if failed.len() == 1 { "" } else { "s" },
            addon.name
        );
        let left: Vec<String> = failed.into_iter().map(|(f, _)| f).collect();
        let mut remaining = addon.clone();
        remaining.files.retain(|f| left.contains(f));
        remaining.synced.retain(|s| left.contains(&s.target));
        {
            let mut app = shared.lock().unwrap();
            app.settings.upsert_addon(remaining);
            app.save()?;
        }
        rescan_detected_async(shared).await;
        Err(anyhow!(message))
    }
}

/// Normalizes a GitHub `(repo, branch)` cache key (empty branch defaults to `"main"`).
pub(crate) fn readme_cache_key(repo: &str, branch: &str) -> (String, String) {
    let repo = repo.trim().trim_matches('/').to_string();
    let branch = match branch.trim() {
        "" => "main".to_string(),
        b => b.to_string(),
    };
    (repo, branch)
}

pub fn begin_readme_fetch(shared: &Shared, repo: &str, branch: &str) -> Option<(String, String, String)> {
    let repo = repo.trim().trim_matches('/');
    if !is_valid_github_repo(repo) {
        return None;
    }
    let key = readme_cache_key(repo, branch);
    let mut app = shared.lock().unwrap();
    if app.readmes.contains_key(&key) {
        return None;
    }
    app.readmes.insert(key.clone(), ReadmeState::Loading);
    Some((app.github_raw_url.clone(), key.0, key.1))
}

pub async fn finish_readme_fetch(shared: &Shared, api: &Api, raw_base: &str, repo: &str, branch: &str) {
    let key = readme_cache_key(repo, branch);
    let fetched = api.github_readme_from(raw_base, &key.0, &key.1).await.ok().flatten();
    shared.lock().unwrap().readmes.insert(key, ReadmeState::Loaded(fetched));
}

pub fn readme_targets_for(shared: &Shared, source_url: &str, id: &str) -> (String, String, Vec<ImageSource>) {
    shared
        .lock()
        .unwrap()
        .single_card_readme_targets(source_url, id)
}

#[cfg(test)]
pub fn icon_targets(shared: &Shared) -> Vec<ImageSource> {
    let app = shared.lock().unwrap();
    let mut seen: std::collections::HashSet<ImageSource> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for item in app.items() {
        if let Item::Addon(r) = item {
            if let Some(src) = r.icon_source {
                if !app.images.contains_key(&src) && seen.insert(src.clone()) {
                    out.push(src);
                }
            }
        }
    }
    out
}

pub fn begin_image_fetches(shared: &Shared, sources: Vec<ImageSource>) -> Vec<ImageSource> {
    let mut app = shared.lock().unwrap();
    let mut to_fetch = Vec::new();
    for src in sources {
        if app.images.contains_key(&src) {
            continue;
        }
        if app.images.len() >= MAX_CACHED_IMAGES {
            // Evict finished entries before adding more so memory stays bounded.
            app.images.retain(|_, v| matches!(v, ImageState::Loading));
        }
        if app.images.len() >= MAX_CACHED_IMAGES {
            break;
        }
        app.images.insert(src.clone(), ImageState::Loading);
        to_fetch.push(src);
    }
    to_fetch
}

pub async fn finish_image_fetch(shared: &Shared, api: &Api, source: ImageSource) {
    finish_image_fetch_inner(shared, api, source, false).await;
}

pub async fn finish_icon_fetch(shared: &Shared, api: &Api, source: ImageSource) {
    finish_image_fetch_inner(shared, api, source, true).await;
}

async fn finish_image_fetch_inner(shared: &Shared, api: &Api, source: ImageSource, is_icon: bool) {
    let decoded = match &source {
        ImageSource::Local { base_dir, rel } => {
            let base = base_dir.clone();
            let rel = rel.clone();
            tokio::task::spawn_blocking(move || {
                if is_icon {
                    markdown::load_local_icon(&base, &rel)
                } else {
                    markdown::load_local_image(&base, &rel)
                }
            })
            .await
            .ok()
            .flatten()
        }
        ImageSource::Remote(url) => {
            let (allowed_hosts, allow_http, auth_token) = {
                let app = shared.lock().unwrap();
                // Attach a source's Discord Bearer token ONLY for addon icon fetches matching that
                // source's full origin + base path prefix (`/api/addons/<id>/icon`), never for
                // third-party README images or sibling subpaths on shared hosts.
                let tok = if is_icon {
                    reqwest::Url::parse(url).ok().and_then(|img_u| {
                        let img_path = img_u.path();
                        app.settings.sources.iter().find_map(|s| {
                            let src_u = reqwest::Url::parse(&s.url).ok()?;
                            let base_path = src_u.path().trim_end_matches('/');
                            let icon_prefix = format!("{base_path}/api/addons/");
                            if src_u.scheme() == img_u.scheme()
                                && src_u
                                    .host_str()
                                    .zip(img_u.host_str())
                                    .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                                && src_u.port_or_known_default() == img_u.port_or_known_default()
                                && img_path.starts_with(&icon_prefix)
                                && img_path.ends_with("/icon")
                            {
                                app.credentials.get(&s.url)
                            } else {
                                None
                            }
                        })
                    })
                } else {
                    None
                };
                (app.allowed_image_hosts(), app.allow_http_images(), tok)
            };
            match api
                .fetch_image(url, &allowed_hosts, allow_http, auth_token.as_deref())
                .await
            {
                Ok(bytes) => tokio::task::spawn_blocking(move || {
                    if is_icon {
                        markdown::decode_icon(&bytes)
                    } else {
                        markdown::decode_image(&bytes)
                    }
                })
                .await
                .ok()
                .flatten(),
                Err(_) => None,
            }
        }
    };
    shared
        .lock()
        .unwrap()
        .images
        .insert(source, ImageState::Loaded(decoded.map(Arc::new)));
}
