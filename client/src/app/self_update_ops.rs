//! Async operations for configuring, checking, and applying signed app self-updates.

use std::path::PathBuf;

use addon_shared::parse_public_key;
use anyhow::{bail, Context, Result};

use crate::{
    api::{normalize_url, parse_github_release_repo, Api},
    self_update::{self, CheckOutcome, CURRENT_VERSION},
};

use super::Shared;
pub async fn configure_self_update(shared: &Shared, api: &Api, url: &str, key: &str) -> Result<String> {
    if url.trim().is_empty() {
        let mut app = shared.lock().unwrap();
        app.settings.self_update.url = None;
        if !app.self_update_key_locked() {
            app.settings.self_update.key = None;
        }
        app.available_app_update = None;
        app.app_update_dismissed = false;
        app.app_update_status = String::new();
        app.last_app_update_check = None;
        app.save()?;
        return Ok("App update server cleared.".into());
    }
    let (url, github_repo, github_web_url, baked_keys) = {
        let app = shared.lock().unwrap();
        let normalized = normalize_url(url)?;
        app.check_self_update_url_allowed(&normalized)?;
        let github_repo = parse_github_release_repo(&normalized);
        let canonical = match &github_repo {
            Some(repo) => format!("https://github.com/{repo}"),
            None => normalized,
        };
        (
            canonical,
            github_repo,
            app.github_web_url.clone(),
            app.baked_update_keys.clone(),
        )
    };
    let pinned_key = if !baked_keys.is_empty() {
        let typed = key.trim();
        let joined = baked_keys.join(", ");
        if !typed.is_empty() && typed != joined && !baked_keys.iter().any(|k| k == typed) {
            bail!("the app-update publisher key is compiled into this binary and cannot be changed");
        }
        baked_keys[0].clone()
    } else {
        match key.trim() {
            "" => match &github_repo {
                Some(repo) => api
                    .github_client_publisher_key(&github_web_url, repo)
                    .await
                    .context(
                        "could not get the publisher key from GitHub Releases; paste the key the publisher gave you",
                    )?,
                None => api.client_publisher_key(&url).await.context(
                    "could not get the publisher key from the app update server; paste the key the publisher gave you",
                )?,
            },
            typed => {
                if parse_public_key(typed).is_none() {
                    bail!("{typed:?} is not a publisher key; it should look like ed25519:…");
                }
                typed.to_string()
            }
        }
    };
    {
        let mut app = shared.lock().unwrap();
        app.settings.self_update.url = Some(url.clone());
        app.settings.self_update.key = Some(pinned_key.clone());
        app.available_app_update = None;
        app.app_update_dismissed = false;
        app.app_update_status = String::new();
        app.last_app_update_check = None;
        app.save()?;
    }
    Ok(format!(
        "Saved app update source {url}. Pinned key: {pinned_key}."
    ))
}

/// Checks the configured self-update source (`addon-server` or GitHub Releases)
/// for a newer signed release.
pub async fn check_app_update(shared: &Shared, api: &Api) -> Result<String> {
    let (url, github_web_url, keys, min_release, token, allow_http) = {
        let app = shared.lock().unwrap();
        let Some(url) = app.settings.self_update.url.clone() else {
            bail!("no app update source is configured (set one in Settings → Installing → App updates)");
        };
        app.check_self_update_url_allowed(&url)?;
        let keys = app.effective_self_update_keys();
        if keys.is_empty() {
            bail!("the app update source has no pinned publisher key; set one in Settings → Installing → App updates");
        }
        let token = app.credentials.get(&url);
        (
            url,
            app.github_web_url.clone(),
            keys.join(", "),
            app.effective_min_release(),
            token,
            app.settings.allow_http,
        )
    };
    let target = addon_shared::current_target();
    let fetched = match parse_github_release_repo(&url) {
        Some(repo) => api.github_client_release(&github_web_url, &repo).await,
        None => api.client_release_authed(&url, token.as_deref(), allow_http).await,
    };
    let result = match fetched {
        Ok(None) => Ok(CheckOutcome::UpToDate),
        Ok(Some(release)) => {
            self_update::evaluate_release(&release, &keys, CURRENT_VERSION, min_release, &target)
        }
        Err(e) => Err(e),
    };

    let mut app = shared.lock().unwrap();
    app.last_app_update_check = Some(std::time::Instant::now());
    match result {
        Ok(CheckOutcome::UpToDate) => {
            app.available_app_update = None;
            let msg = format!("add on me {CURRENT_VERSION} is up to date.");
            app.app_update_status = msg.clone();
            Ok(msg)
        }
        Ok(CheckOutcome::NoTargetForPlatform { version, target }) => {
            app.available_app_update = None;
            let msg = format!("Version {version} is published, but has no build for {target}.");
            app.app_update_status = msg.clone();
            Ok(msg)
        }
        Ok(CheckOutcome::Available(update)) => {
            let changed = app
                .available_app_update
                .as_ref()
                .is_none_or(|prev| prev.release != update.release || prev.version != update.version);
            if changed {
                app.app_update_dismissed = false;
            }
            let msg = format!("Update available: add on me v{}.", update.version);
            app.app_update_status = msg.clone();
            app.available_app_update = Some(update);
            Ok(msg)
        }
        Err(e) => {
            app.available_app_update = None;
            app.app_update_status = format!("{e:#}");
            Err(e)
        }
    }
}

/// Re-verifies the signed release, downloads the platform binary, checks its
/// exact size, SHA-256, and native executable header, atomically replaces
/// `exe_path`, and records the new minimum release number in `settings.kdl`.
///
/// Returns `(replaced_path, expected_sha256, status_message)` so the caller can
/// re-verify the on-disk SHA-256 right before spawning the updated executable.
pub async fn apply_app_update(shared: &Shared, api: &Api, exe_path: PathBuf) -> Result<(PathBuf, String, String)> {
    let (url, github_web_url, keys, min_release, token, allow_http) = {
        let app = shared.lock().unwrap();
        if let Some(reason) = &app.save_blocked {
            bail!("{reason}");
        }
        let Some(url) = app.settings.self_update.url.clone() else {
            bail!("no app update source is configured");
        };
        app.check_self_update_url_allowed(&url)?;
        let keys = app.effective_self_update_keys();
        if keys.is_empty() {
            bail!("the app update source has no pinned publisher key");
        }
        let token = app.credentials.get(&url);
        (
            url,
            app.github_web_url.clone(),
            keys.join(", "),
            app.effective_min_release(),
            token,
            app.settings.allow_http,
        )
    };
    let target = addon_shared::current_target();
    let github_repo = parse_github_release_repo(&url);
    let release = match &github_repo {
        Some(repo) => api
            .github_client_release(&github_web_url, repo)
            .await?
            .context("GitHub Releases no longer offers a signed client release")?,
        None => api
            .client_release_authed(&url, token.as_deref(), allow_http)
            .await?
            .context("the app update server no longer offers a release")?,
    };
    let update = match self_update::evaluate_release(&release, &keys, CURRENT_VERSION, min_release, &target)? {
        CheckOutcome::Available(u) => u,
        CheckOutcome::UpToDate => bail!("add on me {CURRENT_VERSION} is already up to date."),
        CheckOutcome::NoTargetForPlatform { version, target } => {
            bail!("add on me {version} has no build for {target}.")
        }
    };

    let bytes = match &github_repo {
        Some(repo) => {
            api.github_download_client_binary(&github_web_url, repo, &update.version, &update.target)
                .await?
        }
        None => {
            api.download_client_binary_authed(&url, &update.target, token.as_deref(), allow_http)
                .await?
        }
    };
    self_update::verify_executable_format(&bytes, &update.target.target)?;
    let expected_sha = update.target.sha256.clone();
    let expected_target = update.target.target.clone();
    let replaced = tokio::task::spawn_blocking(move || {
        self_update::replace_executable_for_target(&exe_path, &bytes, &expected_target)
    })
    .await
    .context("the app update task failed")??;

    {
        let mut app = shared.lock().unwrap();
        app.settings.self_update.min_release = app.settings.self_update.min_release.max(update.release);
        app.available_app_update = None;
        app.app_update_dismissed = false;
        app.app_update_status = format!("Updated to v{}. Restarting…", update.version);
        app.save()?;
    }
    Ok((
        replaced,
        expected_sha,
        format!("Updated add on me to v{}. Restarting…", update.version),
    ))
}

