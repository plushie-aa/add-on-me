//! Async server, install, update, sync, Discord login, and README/image operations.

mod auth;
mod install;
mod media;
mod sync;

pub use auth::*;
pub use install::*;
pub use media::*;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};
pub use sync::*;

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

/// Fetches all `sources` concurrently, preserving their input order.
async fn fetch_all_sources(
    shared: &Shared,
    api: &Api,
    sources: &[Source],
) -> Result<Vec<(Source, Option<addon_shared::AuthInfo>, Result<Vec<RemoteAddon>, String>)>> {
    let mut tasks = tokio::task::JoinSet::new();
    for source in sources.iter().cloned() {
        let (allowed, token, allow_http) = {
            let app = shared.lock_or_recover();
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
        let app = shared.lock_or_recover();
        (
            app.settings.default_install_dir.clone(),
            app.cam_managed_path.clone(),
            app.detected_cache.clone(),
        )
    };
    let found = match dir {
        Some(dir) => tokio::task::spawn_blocking(move || {
            let mut guard = cache.lock_or_recover();
            detected::scan_cached(&dir, cam_path.as_deref(), &mut guard)
        })
        .await
        .unwrap_or_default(),
        None => Vec::new(),
    };
    shared.lock_or_recover().detected = found;
}

/// Fetches the selected source's addon list.
pub async fn refresh(shared: &Shared, api: &Api) -> Result<String> {
    rescan_detected_async(shared).await;
    let sources = collect_sources(&shared.lock_or_recover(), false);
    let local = refresh_local(shared).await;
    if sources.is_empty() {
        let mut app = shared.lock_or_recover();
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
        return Ok(format!(
            "Checked {} local addon{}.",
            local.len(),
            if local.len() == 1 { "" } else { "s" }
        ));
    }
    let results = fetch_all_sources(shared, api, &sources).await?;
    let mut app = shared.lock_or_recover();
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
        format!(
            "{} sources offer {found} addon{}.",
            sources.len() - failed.len(),
            plural(found)
        )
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
        let mut app = shared.lock_or_recover();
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
        let app = shared.lock_or_recover();
        app.source_by_url(key)
            .cloned()
            .ok_or_else(|| anyhow!("{key} is not a configured source."))?
    };
    let results = fetch_all_sources(shared, api, std::slice::from_ref(&source)).await?;
    let mut app = shared.lock_or_recover();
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
        let app = shared.lock_or_recover();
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
    shared.lock_or_recover().add_source_with_kind(name, &url, kind, key)
}

/// Adds a `classic-addon-manager` catalog source (e.g. `https://aac.gaijin.dev`).
pub async fn add_classic_source(shared: &Shared, api: &Api, name: &str, url: &str) -> Result<String> {
    let url = {
        let app = shared.lock_or_recover();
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

fn save_record(shared: &Shared, record: &ManagedAddon) -> Result<()> {
    let mut app = shared.lock_or_recover();
    app.settings.upsert_addon(record.clone());
    app.pre_sync_disabled.remove(&record.id);
    app.save()
}
