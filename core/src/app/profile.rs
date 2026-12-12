//! Shareable KDL addon profile import.

use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::{api::Api, settings::SourceKind, RwLockExt};

use super::ops::{add_classic_source, add_source, install, refresh, set_enabled};
use super::Shared;

/// Parsed profile preview held until confirmation so import uses the reviewed snapshot (no TOCTOU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileImportPreview {
    pub path: PathBuf,
    pub items: Vec<String>,
    pub has_unpinned_sources: bool,
    pub(crate) profile: crate::settings::AddonProfile,
}

/// Loads and validates a `.kdl` profile without mutating settings or making network calls.
pub async fn preview_import_profile(shared: &Shared, path: PathBuf) -> Result<ProfileImportPreview> {
    let read_path = path.clone();
    let profile = tokio::task::spawn_blocking(move || crate::settings::AddonProfile::load(&read_path))
        .await
        .context("reading the addon profile failed")??;

    let app = shared.read_or_recover();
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
        let source_known = app
            .settings
            .sources
            .iter()
            .any(|s| s.url.eq_ignore_ascii_case(&entry.source_url))
            || profile
                .sources
                .iter()
                .any(|s| s.url.eq_ignore_ascii_case(&entry.source_url));
        let is_direct_github = crate::api::parse_github_url(&entry.source_url, "").is_ok();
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
                if is_direct_github {
                    has_unpinned_sources = true;
                    items.push(format!(
                        "⚠ Install unsigned GitHub addon: {} (from {}){suffix}",
                        entry.id, entry.source_url
                    ));
                } else if !source_known {
                    has_unpinned_sources = true;
                    items.push(format!(
                        "⚠ Install addon from unlisted source: {} (from {}){suffix}",
                        entry.id, entry.source_url
                    ));
                } else {
                    items.push(format!(
                        "Install addon: {} (from {}){suffix}",
                        entry.id, entry.source_url
                    ));
                }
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

/// Imports a previously reviewed [`ProfileImportPreview`] without re-reading from disk.
pub async fn import_reviewed_profile(shared: &Shared, api: &Api, preview: ProfileImportPreview) -> Result<String> {
    import_parsed_profile(shared, api, preview.profile).await
}

#[cfg_attr(not(test), allow(dead_code))]
pub async fn import_profile(shared: &Shared, api: &Api, path: PathBuf) -> Result<String> {
    let profile = tokio::task::spawn_blocking(move || crate::settings::AddonProfile::load(&path))
        .await
        .context("reading the addon profile failed")??;
    import_parsed_profile(shared, api, profile).await
}

async fn import_parsed_profile(shared: &Shared, api: &Api, profile: crate::settings::AddonProfile) -> Result<String> {
    let mut added_sources = 0usize;
    let mut notes = Vec::new();
    for src in &profile.sources {
        let already = shared
            .read_or_recover()
            .settings
            .sources
            .iter()
            .any(|s| s.url.eq_ignore_ascii_case(&src.url));
        if already {
            continue;
        }
        let check = shared.read_or_recover().check_url_allowed(&src.url);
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

    if !shared.read_or_recover().settings.sources.is_empty() {
        let _ = refresh(shared, api).await;
    }

    let mut installed_count = 0usize;
    let mut updated_state = 0usize;
    for entry in &profile.addons {
        let (already_installed, resolved_source_url, effective_id) = {
            let mut app = shared.write_or_recover();
            let resolved = app
                .settings
                .sources
                .iter()
                .find(|s| s.url.eq_ignore_ascii_case(&entry.source_url))
                .map(|s| s.url.clone())
                .unwrap_or_else(|| entry.source_url.clone());
            let derived_id = if app.source_by_url(&resolved).is_none() {
                crate::api::parse_github_url(&resolved, "")
                    .ok()
                    .map(|gh| super::local::github_addon_id(&gh.repo_name))
                    .filter(|id| !id.is_empty())
                    .unwrap_or_else(|| entry.id.clone())
            } else {
                entry.id.clone()
            };
            if let Some(existing) = app
                .settings
                .addons
                .iter_mut()
                .find(|a| a.id == entry.id || a.id == derived_id)
            {
                if existing.sync_disabled != entry.sync_disabled {
                    existing.sync_disabled = entry.sync_disabled.clone();
                    for target in &entry.sync_disabled {
                        existing.synced.retain(|s| !s.target.eq_ignore_ascii_case(target));
                    }
                    if let Err(e) = app.save() {
                        notes.push(format!("{} save: {e:#}", entry.id));
                    } else {
                        updated_state += 1;
                    }
                }
            } else if !entry.sync_disabled.is_empty() {
                app.pre_sync_disabled
                    .insert(derived_id.clone(), entry.sync_disabled.clone());
            }
            let installed = app.settings.addon(&entry.id).is_some() || app.settings.addon(&derived_id).is_some();
            (installed, resolved, derived_id)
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

        let lookup_id = {
            let app = shared.read_or_recover();
            if app.settings.addon(&entry.id).is_some() {
                entry.id.as_str()
            } else {
                effective_id.as_str()
            }
        };
        let current_disabled = shared.read_or_recover().settings.addon(lookup_id).map(|m| m.disabled);
        if let Some(cur) = current_disabled {
            if cur != entry.disabled {
                if let Err(e) = set_enabled(shared, lookup_id, !entry.disabled).await {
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
        summary += &format!(
            ", updated {updated_state} setting{}",
            if updated_state == 1 { "" } else { "s" }
        );
    }
    summary.push('.');
    if !notes.is_empty() {
        summary += &format!(" Notes: {}", notes.join("; "));
    }
    Ok(summary)
}
