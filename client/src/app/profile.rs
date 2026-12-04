//! Shareable KDL addon profile import.

use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::{api::Api, settings::SourceKind};

use super::ops::{add_classic_source, add_source, install, refresh, set_enabled};
use super::Shared;

/// Summary of what importing a `.kdl` profile will do, shown for explicit user
/// confirmation before adding any remote sources or installing addons.
///
/// Holds the already-parsed [`AddonProfile`] so confirming the dialog imports
/// the exact contents the user reviewed without re-reading from disk (no TOCTOU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileImportPreview {
    pub path: PathBuf,
    pub items: Vec<String>,
    pub has_unpinned_sources: bool,
    pub(crate) profile: crate::settings::AddonProfile,
}

/// Loads and validates a `.kdl` addon profile without modifying settings or
/// contacting any servers, returning a human-readable preview for user review.
pub async fn preview_import_profile(shared: &Shared, path: PathBuf) -> Result<ProfileImportPreview> {
    let read_path = path.clone();
    let profile = tokio::task::spawn_blocking(move || crate::settings::AddonProfile::load(&read_path))
        .await
        .context("reading the addon profile failed")??;

    let app = shared.lock().unwrap();
    let mut items = Vec::new();
    let mut has_unpinned_sources = false;

    for src in &profile.sources {
        let already = app
            .settings
            .sources
            .iter()
            .any(|s| s.url.eq_ignore_ascii_case(&src.url));
        if already {
            continue;
        }
        if let Err(e) = app.check_url_allowed(&src.url) {
            items.push(format!("Skip source {} ({}): {e:#}", src.name, src.url));
            continue;
        }
        match src.kind {
            SourceKind::Classic => {
                has_unpinned_sources = true;
                items.push(format!("Add Classic catalog source: {} ({})", src.name, src.url));
            }
            SourceKind::Signed => {
                if let Some(key) = src.key.as_deref().filter(|k| !k.trim().is_empty()) {
                    let short: String = key.chars().take(24).collect();
                    items.push(format!("Add signed source: {} ({}, key {short}…)", src.name, src.url));
                } else {
                    has_unpinned_sources = true;
                    items.push(format!(
                        "⚠ Add unpinned source: {} ({}) — no publisher key pinned; will trust the key advertised by the server",
                        src.name, src.url
                    ));
                }
            }
        }
    }

    for entry in &profile.addons {
        let existing = app.settings.addon(&entry.id);
        match existing {
            None => {
                let mut extras = Vec::new();
                if entry.disabled {
                    extras.push("disabled".to_string());
                }
                if !entry.sync_disabled.is_empty() {
                    extras.push(format!("{} sync opt-out(s)", entry.sync_disabled.len()));
                }
                let suffix = if extras.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", extras.join(", "))
                };
                items.push(format!(
                    "Install addon: {} (from {}){suffix}",
                    entry.id, entry.source_url
                ));
            }
            Some(cur) => {
                let mut changes = Vec::new();
                if cur.disabled != entry.disabled {
                    changes.push(if entry.disabled { "disable" } else { "enable" });
                }
                if cur.sync_disabled != entry.sync_disabled {
                    changes.push("update per-file sync opt-outs");
                }
                if !changes.is_empty() {
                    items.push(format!("Update addon {}: {}", entry.id, changes.join(", ")));
                }
            }
        }
    }

    if items.is_empty() {
        items.push("All sources, addons, and settings in this profile already match your setup.".into());
    }

    Ok(ProfileImportPreview {
        path,
        items,
        has_unpinned_sources,
        profile,
    })
}

/// Imports a `.kdl` profile that was already parsed and reviewed in
/// [`preview_import_profile`] without re-reading the file from disk.
pub async fn import_reviewed_profile(
    shared: &Shared,
    api: &Api,
    preview: ProfileImportPreview,
) -> Result<String> {
    import_parsed_profile(shared, api, preview.profile).await
}

/// Imports a confirmed `.kdl` profile from disk: adds missing sources, refreshes
/// their lists, installs missing addons, and restores disabled states and
/// per-file sync opt-outs.
#[cfg_attr(not(test), allow(dead_code))]
pub async fn import_profile(shared: &Shared, api: &Api, path: PathBuf) -> Result<String> {
    let profile = tokio::task::spawn_blocking(move || crate::settings::AddonProfile::load(&path))
        .await
        .context("reading the addon profile failed")??;
    import_parsed_profile(shared, api, profile).await
}

async fn import_parsed_profile(
    shared: &Shared,
    api: &Api,
    profile: crate::settings::AddonProfile,
) -> Result<String> {

    // 1. Validate and add missing sources.
    let mut added_sources = 0usize;
    let mut notes = Vec::new();
    for src in &profile.sources {
        let already = shared
            .lock()
            .unwrap()
            .settings
            .sources
            .iter()
            .any(|s| s.url.eq_ignore_ascii_case(&src.url));
        if already {
            continue;
        }
        let check = shared.lock().unwrap().check_url_allowed(&src.url);
        if let Err(e) = check {
            notes.push(format!("skipped source {}: {e:#}", src.name));
            continue;
        }
        let res = match src.kind {
            SourceKind::Classic => add_classic_source(shared, api, &src.name, &src.url).await,
            SourceKind::Signed => {
                let key = src.key.as_deref().unwrap_or("");
                add_source(shared, api, &src.name, &src.url, key).await
            }
        };
        match res {
            Ok(_) => added_sources += 1,
            Err(e) => notes.push(format!("source {}: {e:#}", src.name)),
        }
    }

    // 2. Refresh so all configured sources' addon lists are available.
    if !shared.lock().unwrap().settings.sources.is_empty() {
        let _ = refresh(shared, api).await;
    }

    // 3. Install missing addons and apply disabled + sync-disabled states.
    let mut installed_count = 0usize;
    let mut updated_state = 0usize;
    for entry in &profile.addons {
        // Pre-seed per-file sync opt-outs so install respects them from the start.
        {
            let mut app = shared.lock().unwrap();
            if let Some(existing) = app.settings.addons.iter_mut().find(|a| a.id == entry.id) {
                if existing.sync_disabled != entry.sync_disabled {
                    existing.sync_disabled = entry.sync_disabled.clone();
                    for target in &entry.sync_disabled {
                        existing.synced.retain(|s| s.target != *target);
                    }
                    let _ = app.save();
                    updated_state += 1;
                }
            } else if !entry.sync_disabled.is_empty() {
                app.pre_sync_disabled
                    .insert(entry.id.clone(), entry.sync_disabled.clone());
            }
        }

        let (already_installed, resolved_source_url) = {
            let app = shared.lock().unwrap();
            let resolved = app
                .settings
                .sources
                .iter()
                .find(|s| s.url.eq_ignore_ascii_case(&entry.source_url))
                .map(|s| s.url.clone())
                .unwrap_or_else(|| entry.source_url.clone());
            (app.settings.addon(&entry.id).is_some(), resolved)
        };
        if !already_installed {
            match install(shared, api, &resolved_source_url, &entry.id).await {
                Ok(_) => installed_count += 1,
                Err(e) => {
                    notes.push(format!("{}: {e:#}", entry.id));
                    continue;
                }
            }
        }

        let current_disabled = shared
            .lock()
            .unwrap()
            .settings
            .addon(&entry.id)
            .map(|m| m.disabled);
        if let Some(cur) = current_disabled {
            if cur != entry.disabled {
                if let Err(e) = set_enabled(shared, &entry.id, !entry.disabled).await {
                    notes.push(format!("{} toggle: {e:#}", entry.id));
                } else {
                    updated_state += 1;
                }
            }
        }
    }

    let mut summary = format!(
        "Imported profile: added {added_sources} source{}, installed {installed_count} addon{}",
        if added_sources == 1 { "" } else { "s" },
        if installed_count == 1 { "" } else { "s" },
    );
    if updated_state > 0 {
        summary += &format!(", updated {updated_state} setting{}", if updated_state == 1 { "" } else { "s" });
    }
    summary.push('.');
    if !notes.is_empty() {
        summary += &format!(" Notes: {}", notes.join("; "));
    }
    Ok(summary)
}

