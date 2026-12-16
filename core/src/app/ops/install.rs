use super::*;

/// Returns `true` when `dest/old` exists on disk and refers to a different directory than `dest/new`.
/// Uses filesystem identity (device + inode on Unix, canonical path on Windows) rather than ASCII
/// case folding so case-only renames migrate `.data/` and remove the old folder on case-sensitive
/// filesystems without clobbering the newly installed directory on case-insensitive filesystems.
fn dirs_are_distinct(dest: &Path, old: &str, new: &str) -> bool {
    if old.is_empty() || old == new {
        return false;
    }
    let old_path = dest.join(old);
    let Ok(old_meta) = std::fs::symlink_metadata(&old_path) else {
        return false;
    };
    let new_path = dest.join(new);
    let Ok(new_meta) = std::fs::symlink_metadata(&new_path) else {
        return true;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (old_meta.dev(), old_meta.ino()) != (new_meta.dev(), new_meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = (old_meta, new_meta);
        match (std::fs::canonicalize(&old_path), std::fs::canonicalize(&new_path)) {
            (Ok(a), Ok(b)) => a != b,
            _ => !old.eq_ignore_ascii_case(new),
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

/// Validates source URL transport, signature trust, and anti-rollback before touching dependencies or disk.
fn preflight_remote_trust_and_rollback(app: &App, source: &Source, remote: &RemoteAddon) -> Result<()> {
    let info = &remote.info;
    app.check_url_allowed(&source.url)?;
    if let Trust::Rejected(why) = app.trust_uncached(source, info) {
        bail!("{} is {why}", info.name);
    }
    if source.kind == SourceKind::Classic && !remote.has_release {
        bail!("{} has no downloadable release on {}", info.name, source.name);
    }
    if let Some(m) = app.settings.addon(&info.id).filter(|m| {
        source.kind == SourceKind::Signed && (m.source.url == source.url || same_publisher(&m.source, source))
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
    Ok(())
}

struct InstallPlan {
    record: ManagedAddon,
    owned_by_others: HashMap<String, String>,
    other_paths: HashMap<String, String>,
    allow_http: bool,
    auth_token: Option<String>,
    targets: Vec<String>,
    zip_needed: bool,
}

struct AcquiredArchive {
    spool: crate::spool::Spool,
    version: String,
    sha256: String,
    published_at: Option<String>,
    commit: Option<String>,
}

/// Validates trust, destination paths, `addons.txt`, and sync targets before touching disk.
async fn prepare_install_plan(
    shared: &Shared,
    source: &Source,
    remote: &RemoteAddon,
    force_zip: bool,
    has_local_zip: bool,
) -> Result<InstallPlan> {
    let info = &remote.info;
    let (record, owned_by_others, other_paths, allow_http, auth_token) = {
        let app = shared.read_or_recover();
        if !has_local_zip {
            preflight_remote_trust_and_rollback(&app, source, remote)?;
        }
        let existing = app.settings.addon(&info.id).cloned();
        let pre_disabled = if existing.is_none() {
            app.pre_sync_disabled.get(&info.id).cloned().unwrap_or_default()
        } else {
            Vec::new()
        };
        let dest =
            match &existing {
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
        let record = existing.unwrap_or_else(|| {
            let mut m = ManagedAddon::from_info(info, source.clone(), dest, Vec::new(), Vec::new());
            m.sync_disabled = pre_disabled;
            m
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
        let (d, t, o, od) = (dest, targets.clone(), owned_by_others.clone(), other_paths.clone());
        let addon_path = info.path.clone();
        let zip_files = if zip_needed { Vec::new() } else { record.files.clone() };
        let mut ours: Vec<String> = record.synced.iter().map(|s| s.target.clone()).collect();
        if zip_needed {
            ours.extend(record.files.iter().cloned());
        }
        tokio::task::spawn_blocking(move || {
            installer::check_sync_targets(&installer::SyncTargetsCheck {
                dest: &d,
                addon_path: &addon_path,
                targets: &t,
                zip_files: &zip_files,
                previously_synced: &ours,
                owned_by_others: &o,
                other_paths: &od,
                replacing_folder: zip_needed,
            })
        })
        .await
        .context("the sync task failed")??;
    }

    Ok(InstallPlan {
        record,
        owned_by_others,
        other_paths,
        allow_http,
        auth_token,
        targets,
        zip_needed,
    })
}

/// Acquires and hash-verifies the addon zip from a local spool, Classic catalog release, or signed server.
async fn acquire_archive_spool(
    api: &Api,
    source: &Source,
    info: &AddonInfo,
    auth_token: Option<&str>,
    allow_http: bool,
    local_zip: Option<crate::spool::Spool>,
) -> Result<AcquiredArchive> {
    let mut version = info.version.clone();
    let mut sha256 = info.sha256.to_ascii_lowercase();
    let mut published_at = info.published_at.clone();
    let mut commit = info.commit.clone();

    let spool = match local_zip {
        Some(spool) => spool,
        None if source.kind == SourceKind::Classic => {
            // Pin the resolved tag before downloading so "latest" can't shift mid-download.
            let rel = api.classic_release(&source.url, &info.id, "latest").await?;
            version = rel.tag_name.clone();
            sha256 = rel.sha256.clone();
            published_at = rel.published_at.clone();
            if rel.commit.is_some() {
                commit = rel.commit.clone();
            }
            api.download_classic_spool(&source.url, &info.id, &rel, allow_http)
                .await?
        }
        None => {
            api.download_authed_spool(&source.url, info, auth_token, allow_http)
                .await?
        }
    };

    Ok(AcquiredArchive {
        spool,
        version,
        sha256,
        published_at,
        commit,
    })
}

/// Downloads, extracts, migrates `.data/`, updates `addons.txt`, and saves the updated addon record.
#[allow(clippy::too_many_arguments)]
async fn extract_and_commit_zip(
    shared: &Shared,
    api: &Api,
    source: &Source,
    info: &AddonInfo,
    plan: &mut InstallPlan,
    local_zip: Option<crate::spool::Spool>,
    pre_scanned: Option<installer::ScannedArchive>,
    outcome: &mut Outcome,
) -> Result<addon_shared::main_lua::MainLuaInfo> {
    let dest = plan.record.install_dir.clone();
    let was_installed = (!plan.record.files.is_empty()).then(|| plan.record.version.clone());
    let old_path = (!plan.record.path.is_empty() && plan.record.path != info.path).then(|| plan.record.path.clone());
    // Check filesystem identity so case-only renames migrate `.data/` and remove the old folder
    // on case-sensitive filesystems without deleting the new folder on case-insensitive ones.
    let old_dir_distinct = old_path
        .as_deref()
        .is_some_and(|old| dirs_are_distinct(&dest, old, &info.path));
    let mut keep_synced: Vec<String> = plan
        .record
        .synced
        .iter()
        .map(|s| s.target.clone())
        .filter(|t| plan.targets.iter().any(|x| x.eq_ignore_ascii_case(t)))
        .collect();
    for t in &plan.record.sync_disabled {
        if !keep_synced.iter().any(|k| k.eq_ignore_ascii_case(t)) {
            keep_synced.push(t.clone());
        }
    }
    let owned_paths = plan.other_paths.clone();
    let reserved: std::collections::HashSet<String> = plan.targets.iter().cloned().collect();

    let AcquiredArchive {
        mut spool,
        mut version,
        sha256,
        published_at,
        commit,
    } = acquire_archive_spool(
        api,
        source,
        info,
        plan.auth_token.as_deref(),
        plan.allow_http,
        local_zip,
    )
    .await?;

    let mut pending = plan.record.clone();
    pending.apply_metadata(info);
    pending.path = info.path.clone();
    pending
        .synced
        .retain(|s| plan.targets.iter().any(|t| t.eq_ignore_ascii_case(&s.target)));
    pending.version = version.clone();
    pending.published_at = published_at.clone();
    pending.commit = commit.clone();
    // Record `release` only after synced files succeed so failed syncs retry.
    pending.sha256 = sha256.clone();
    pending.source = source.clone();

    let dest_for_task = dest.clone();
    let addon_path = info.path.clone();
    let old_path_for_task = old_path.clone();
    let old_prev_dir_for_task = old_dir_distinct.then(|| old_path.clone()).flatten();
    let shared_for_commit = shared.clone();
    let addon_name = info.name.clone();
    let was_fresh = was_installed.is_none();
    let keep_disabled = pending.disabled;
    let (files, lua_meta) = tokio::task::spawn_blocking(move || -> Result<_> {
        let scanned = match pre_scanned {
            Some(s) => s,
            None => installer::inspect_zip_reader(&mut spool)?,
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
        let files = installer::install_scanned_reader(
            &mut spool,
            scanned,
            installer::InstallOptions {
                dest: &dest_for_task,
                addon_path: &addon_path,
                previous_path: old_prev_dir_for_task.as_deref(),
                keep_synced: &keep_synced,
                other_paths: &owned_paths,
                reserved: &reserved,
                commit: Some(&commit),
            },
        )?;
        Ok((files, lua_meta))
    })
    .await
    .context("the install task failed")??;

    if old_dir_distinct {
        if let Some(old) = old_path {
            let d = dest.clone();
            let _ = tokio::task::spawn_blocking(move || installer::uninstall_dir(&d, &old)).await;
        }
    }

    if version.trim().is_empty() {
        if let Some(ref v) = lua_meta.version {
            version = v.clone();
        }
    }
    plan.record.files = files;
    plan.record.path = info.path.clone();
    plan.record
        .synced
        .retain(|s| plan.targets.iter().any(|t| t.eq_ignore_ascii_case(&s.target)));
    plan.record.version = version;
    plan.record.published_at = published_at;
    plan.record.commit = commit;
    plan.record.sha256 = sha256;
    plan.record.source = source.clone();
    outcome.zip = Some(was_installed);
    Ok(lua_meta)
}

/// Reconciles server-synced files, applies final metadata/release state, and persists the addon record.
async fn reconcile_synced_and_finalize(
    shared: &Shared,
    api: &Api,
    source: &Source,
    info: &AddonInfo,
    plan: &mut InstallPlan,
    extracted_lua: Option<addon_shared::main_lua::MainLuaInfo>,
    outcome: &mut Outcome,
) -> Result<()> {
    let result = sync_files(
        &SyncFilesCtx {
            api,
            source,
            info,
            auth_token: plan.auth_token.as_deref(),
            allow_http: plan.allow_http,
            owned_by_others: &plan.owned_by_others,
            other_paths: &plan.other_paths,
        },
        &mut plan.record,
        outcome,
    )
    .await;
    plan.record.apply_metadata(info);
    if let Some(lua_meta) = &extracted_lua {
        apply_lua_fallbacks(
            &mut plan.record.author,
            &mut plan.record.version,
            &mut plan.record.description,
            lua_meta,
        );
    }
    if !plan.zip_needed {
        if info.published_at.is_some() {
            plan.record.published_at = info.published_at.clone();
        }
        if info.commit.is_some() {
            plan.record.commit = info.commit.clone();
        }
    }
    if result.is_ok() {
        plan.record.release = info.release;
        // Preserve monotonic `data_release` high-water mark (including publisher-signed `min_data_release` floor)
        // even if live files are temporarily removed.
        let floor = info.data_release.into_iter().chain(info.min_data_release).max();
        if let Some(dr) = floor {
            plan.record.data_release = Some(plan.record.data_release.unwrap_or(0).max(dr));
        }
    }
    plan.record.source = source.clone();
    save_record(shared, &plan.record)?;
    result
}

/// Shared install/update core for remote downloads and local zips (`pre_scanned` skips re-scanning Lua).
pub(crate) async fn apply_from(
    shared: &Shared,
    api: &Api,
    source: &Source,
    remote: &RemoteAddon,
    force_zip: bool,
    local_zip: Option<crate::spool::Spool>,
    pre_scanned: Option<installer::ScannedArchive>,
) -> Result<Outcome> {
    let info = &remote.info;
    let mut outcome = Outcome::default();
    let mut plan = prepare_install_plan(shared, source, remote, force_zip, local_zip.is_some()).await?;
    let extracted_lua = if plan.zip_needed {
        Some(
            extract_and_commit_zip(
                shared,
                api,
                source,
                info,
                &mut plan,
                local_zip,
                pre_scanned,
                &mut outcome,
            )
            .await?,
        )
    } else {
        None
    };
    reconcile_synced_and_finalize(shared, api, source, info, &mut plan, extracted_lua, &mut outcome).await?;
    Ok(outcome)
}

pub async fn install(shared: &Shared, api: &Api, source_url: &str, id: &str) -> Result<String> {
    if let Some(zip) = source_url.strip_prefix("file://") {
        return install_local(shared, api, zip).await;
    }
    if crate::api::parse_github_url(source_url, "").is_ok()
        && shared.read_or_recover().source_by_url(source_url).is_none()
    {
        let folder = shared
            .read_or_recover()
            .settings
            .addon(id)
            .map(|m| m.path.clone())
            .unwrap_or_default();
        return super::local::install_github(shared, api, source_url, "", &folder).await;
    }
    let (source, catalog, remote, force, target_dir) = {
        let app = shared.read_or_recover();
        let source = app
            .source_by_url(source_url)
            .cloned()
            .ok_or_else(|| anyhow!("{source_url} is no longer a source."))?;
        let list = match app.remote.get(source_url) {
            Some(Ok(list)) => list.as_slice(),
            _ => &[],
        };
        let remote = list
            .iter()
            .find(|a| a.info.id == id)
            .cloned()
            .ok_or_else(|| anyhow!("{} does not offer {id}; press Refresh.", source.name))?;
        let catalog = if remote.info.dependencies.is_empty() {
            Vec::new()
        } else {
            list.to_vec()
        };
        // Validate the root addon's transport, signature trust, and anti-rollback BEFORE installing dependencies.
        preflight_remote_trust_and_rollback(&app, &source, &remote)?;
        // Pressing the button on an up-to-date addon means "Reinstall".
        let existing = app.settings.addon(id);
        let force =
            existing.is_some_and(|m| m.source.url == source.url && compare_remote(&source, m, &remote) == Change::Same);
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
    let dest = shared
        .read_or_recover()
        .settings
        .addon(id)
        .map(|m| m.install_dir.clone())
        .unwrap_or_default();
    sort_addons_txt_for(shared, &dest).await;
    rescan_detected_async(shared).await;
    let mut msg = outcome.describe(&remote.info, &dest);
    if !installed_deps.is_empty() {
        let label = if installed_deps.len() == 1 {
            "dependency"
        } else {
            "dependencies"
        };
        let trimmed = msg.trim_end_matches('.');
        msg = format!(
            "{trimmed} (also installed {} {label}: {}).",
            installed_deps.len(),
            installed_deps.join(", ")
        );
    }
    Ok(msg)
}

/// Refreshes all sources and local zips and returns pending updates without installing.
pub async fn preview_updates(shared: &Shared, api: &Api) -> Result<(Vec<PendingUpdate>, Vec<String>)> {
    let (sources, addons) = {
        let app = shared.read_or_recover();
        app.media.write_or_recover().clear_readmes();
        (collect_sources(&app, true), app.settings.addons.clone())
    };
    let fetched = fetch_all_sources(shared, api, &sources).await?;
    shared.write_or_recover().last_refreshed = Some(std::time::Instant::now());
    let mut pending = Vec::new();
    let mut warnings = Vec::new();
    for (source_entry, auth_info, res) in fetched {
        let url = source_entry.url.clone();
        shared.write_or_recover().apply_auth_info(&source_entry, auth_info);
        let list = match res {
            Ok(list) => list,
            Err(e) => {
                shared.write_or_recover().store_remote(&url, Err(e.clone()));
                warnings.push(format!("{}: {e}", source_entry.name));
                continue;
            }
        };
        shared.write_or_recover().store_remote(&url, Ok(list.clone()));
        for m in addons.iter().filter(|m| m.source.url == url) {
            let Some(remote) = list.iter().find(|a| a.info.id == m.id) else {
                continue;
            };
            let (source, trusted) = {
                let app = shared.read_or_recover();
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
                    let (summary, release_notes) = release_summary_and_notes(&remote.info);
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
                let app = shared.read_or_recover();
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
                let (summary, release_notes) = release_summary_and_notes(&remote.info);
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

fn release_summary_and_notes(info: &AddonInfo) -> (String, String) {
    let notes_raw = info.release_notes.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let summary = notes_raw
        .and_then(first_changelog_line)
        .or_else(|| first_changelog_line(&info.long_description))
        .unwrap_or_else(|| "New release".into());
    let release_notes = notes_raw.map(|n| truncate_notes(n, 4000)).unwrap_or_default();
    (summary, release_notes)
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
    Some(if clean.chars().count() > 140 {
        format!("{truncated}…")
    } else {
        truncated
    })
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
        let mut app = shared.write_or_recover();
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
            app.media.write_or_recover().clear_on_refresh();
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
        shared.write_or_recover().apply_auth_info(&source_entry, auth_info);
        let list = match res {
            Ok(list) => list,
            Err(e) => {
                shared.write_or_recover().store_remote(&url, Err(e.clone()));
                errors.push(e);
                continue;
            }
        };
        shared.write_or_recover().store_remote(&url, Ok(list.clone()));
        let mut dirs_to_sort: Vec<PathBuf> = Vec::new();
        for m in addons.iter().filter(|m| m.source.url == url) {
            if selected_ids.is_some_and(|ids| !ids.contains(&m.id)) {
                continue;
            }
            let Some(remote) = list.iter().find(|a| a.info.id == m.id) else {
                continue; // No longer offered: leave it alone.
            };
            // Use the source as it is in Settings now (its key or auto_update flag may have changed).
            let source = shared.read_or_recover().source_for(&m.source);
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
                if let Err(e) = preflight_remote_trust_and_rollback(&shared.read_or_recover(), &source, remote) {
                    errors.push(format!("{}: {e:#}", m.name));
                    continue;
                }
                if let Err(e) = install_missing_dependencies(shared, api, &source, remote, &list, &m.install_dir).await
                {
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
                let app = shared.read_or_recover();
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
    shared.write_or_recover().finish_bundled_auth_check_for(&sources);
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
        let done = if changes.is_empty() {
            String::new()
        } else {
            format!("{summary} ")
        };
        bail!("{done}Problems: {}", errors.join("; "))
    }
}

fn find_trusted_detected_unmanaged<'a>(app: &'a App, id: &str) -> Option<&'a crate::detected::DetectedAddon> {
    if let Some(d) = app.find_detected_unmanaged(id) {
        return Some(d);
    }
    for source in &app.settings.sources {
        let Some(Ok(list)) = app.remote.get(&source.url) else {
            continue;
        };
        if let Some(r) = list.iter().find(|r| r.info.id == id && !r.info.path.is_empty()) {
            if matches!(app.trust(source, &r.info), Trust::Rejected(_)) {
                continue;
            }
            if let Some(d) = app.find_detected_unmanaged(&r.info.path) {
                return Some(d);
            }
        }
    }
    None
}

/// Toggles an installed addon in `addons.txt` while keeping its files and `.data/` intact.
pub async fn set_enabled(shared: &Shared, id: &str, enabled: bool) -> Result<String> {
    let (managed, detected_opt, dependents) = {
        let app = shared.read_or_recover();
        let managed = app.settings.addon(id).cloned();
        if managed.is_some() {
            if let Some(why) = &app.save_blocked {
                bail!("{why}");
            }
        }
        let detected = if managed.is_none() {
            find_trusted_detected_unmanaged(&app, id).cloned()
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
                bail!(
                    "{} has no recorded folder, so it can't be toggled in addons.txt.",
                    m.name
                );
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
        bail!(
            "The folder {} is not there, so {} was not changed.",
            dir.display(),
            display_name
        );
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
        let mut app = shared.write_or_recover();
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

/// Enables or disables all managed addons (and detected unmanaged addons) in a single pass.
pub async fn set_all_enabled(shared: &Shared, enabled: bool) -> Result<String> {
    let (managed_targets, detected_targets) = {
        let app = shared.read_or_recover();
        if let Some(why) = &app.save_blocked {
            bail!("{why}");
        }
        let managed: Vec<(String, String, PathBuf, String)> = app
            .settings
            .addons
            .iter()
            .filter(|m| m.disabled == enabled && !m.path.is_empty())
            .map(|m| (m.id.clone(), m.name.clone(), m.install_dir.clone(), m.path.clone()))
            .collect();
        let detected: Vec<(String, PathBuf, String)> = app
            .detected_unmanaged()
            .into_iter()
            .filter(|d| d.in_addons_txt != enabled)
            .map(|d| (d.folder.clone(), d.install_dir.clone(), d.folder.clone()))
            .collect();
        (managed, detected)
    };
    if managed_targets.is_empty() && detected_targets.is_empty() {
        return Ok(if enabled {
            "All installed addons are already enabled.".into()
        } else {
            "All installed addons are already disabled.".into()
        });
    }

    let managed_for_task = managed_targets.clone();
    let detected_for_task = detected_targets.clone();
    let (changed_managed_ids, changed_count, skipped, touched_dirs) = tokio::task::spawn_blocking(move || {
        let mut changed_ids = Vec::new();
        let mut changed_count = 0usize;
        let mut skipped: Vec<String> = Vec::new();
        let mut touched_dirs: Vec<PathBuf> = Vec::new();
        let mut mark_dir = |d: &Path| {
            if !touched_dirs.iter().any(|existing| existing == d) {
                touched_dirs.push(d.to_path_buf());
            }
        };

        for (id, name, dir, folder) in managed_for_task {
            if !dir.is_dir() {
                skipped.push(format!("{name}: folder missing"));
                continue;
            }
            if let Err(e) = addons_txt::check_readable(&dir) {
                skipped.push(format!("{name}: {e:#}"));
                continue;
            }
            if enabled {
                let status = addon_shared::main_lua::inspect_addon_dir(&dir.join(&folder));
                if let Some(problem) = status.problem() {
                    skipped.push(format!("{name}: {problem}"));
                    continue;
                }
                if let Err(e) = addons_txt::add(&dir, &folder) {
                    skipped.push(format!("{name}: {e:#}"));
                    continue;
                }
            } else if let Err(e) = addons_txt::remove(&dir, &folder) {
                skipped.push(format!("{name}: {e:#}"));
                continue;
            }
            changed_ids.push(id);
            changed_count += 1;
            mark_dir(&dir);
        }

        for (display, dir, folder) in detected_for_task {
            if !dir.is_dir() || addons_txt::check_readable(&dir).is_err() {
                continue;
            }
            if enabled {
                let status = addon_shared::main_lua::inspect_addon_dir(&dir.join(&folder));
                if let Some(problem) = status.problem() {
                    skipped.push(format!("{display}: {problem}"));
                    continue;
                }
                if addons_txt::add(&dir, &folder).is_err() {
                    continue;
                }
            } else if addons_txt::remove(&dir, &folder).is_err() {
                continue;
            }
            changed_count += 1;
            mark_dir(&dir);
        }

        (changed_ids, changed_count, skipped, touched_dirs)
    })
    .await
    .context("bulk enable/disable task failed")?;

    if !changed_managed_ids.is_empty() {
        let mut app = shared.write_or_recover();
        for m in &mut app.settings.addons {
            if changed_managed_ids.iter().any(|id| id == &m.id) {
                m.disabled = !enabled;
            }
        }
        app.save()?;
    }
    if enabled {
        for dir in &touched_dirs {
            sort_addons_txt_for(shared, dir).await;
        }
    }
    rescan_detected_async(shared).await;

    let verb = if enabled { "Enabled" } else { "Disabled" };
    let plural = if changed_count == 1 { "" } else { "s" };
    if skipped.is_empty() {
        Ok(format!("{verb} {changed_count} addon{plural}."))
    } else if changed_count == 0 {
        bail!("Could not change addons: {}", skipped.join("; "));
    } else {
        Ok(format!(
            "{verb} {changed_count} addon{plural} (skipped {}: {}).",
            skipped.len(),
            skipped.join("; ")
        ))
    }
}

async fn remove_addon_dir(dir: PathBuf, folder: String) -> Result<()> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        addons_txt::check_readable(&dir).context("checking addons.txt")?;
        installer::uninstall_dir(&dir, &folder)?;
        addons_txt::remove(&dir, &folder).context("updating addons.txt")?;
        Ok(())
    })
    .await
    .context("the removal task failed")?
}

/// Removes a managed or detected addon from `addons.txt` and disk.
pub async fn remove(shared: &Shared, id: &str) -> Result<String> {
    let (managed, detected_opt) = {
        let app = shared.read_or_recover();
        let managed = app.settings.addon(id).cloned();
        if managed.is_some() {
            if let Some(why) = &app.save_blocked {
                bail!("{why}");
            }
        }
        let detected = if managed.is_none() {
            find_trusted_detected_unmanaged(&app, id).cloned()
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
        remove_addon_dir(dir.clone(), d.folder.clone()).await?;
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
            shared.read_or_recover().settings_path.display()
        );
    }
    if !addon.path.is_empty() {
        remove_addon_dir(dir.clone(), addon.path.clone()).await?;
        {
            let mut app = shared.write_or_recover();
            app.settings.remove_addon(id);
            app.local.remove(id);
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
            let mut app = shared.write_or_recover();
            app.settings.remove_addon(id);
            app.local.remove(id);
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
            let mut app = shared.write_or_recover();
            app.settings.upsert_addon(remaining);
            app.save()?;
        }
        rescan_detected_async(shared).await;
        Err(anyhow!(message))
    }
}

/// Installs every trusted, installable, not-yet-installed addon offered by `source_url`.
pub async fn install_all_from_source(shared: &Shared, api: &Api, source_url: &str) -> Result<String> {
    let (source_name, ids, before_installed): (String, Vec<String>, std::collections::HashSet<String>) = {
        let app = shared.read_or_recover();
        if let Some(msg) = &app.save_blocked {
            bail!("{msg}");
        }
        if app.settings.default_install_dir.is_none() {
            bail!("Choose an addon folder first (the box above the list), then press Save.");
        }
        let source = app
            .source_by_url(source_url)
            .cloned()
            .ok_or_else(|| anyhow!("that source is no longer configured"))?;
        app.check_url_allowed(&source.url)?;
        let list = app
            .remote
            .get(source_url)
            .and_then(|r| r.as_ref().ok())
            .ok_or_else(|| anyhow!("refresh {} before installing its addons", source.name))?;
        let trusts = app.trust_for_list(&source, list);
        let unmanaged_folders: std::collections::HashSet<String> = app
            .detected_unmanaged()
            .into_iter()
            .map(|d| d.folder.to_ascii_lowercase())
            .collect();
        let has_unmanaged = |s: &str| !s.is_empty() && unmanaged_folders.contains(&s.to_ascii_lowercase());
        let mut seen = std::collections::HashSet::new();
        let ids: Vec<String> = list
            .iter()
            .zip(trusts.iter())
            .filter(|(r, t)| {
                r.has_release
                    && !matches!(t, Trust::Rejected(_))
                    && app.settings.addon(&r.info.id).is_none()
                    && !has_unmanaged(&r.info.path)
                    && !has_unmanaged(&r.info.id)
                    && seen.insert(r.info.id.as_str())
            })
            .map(|(r, _)| r.info.id.clone())
            .collect();
        let before_installed: std::collections::HashSet<String> =
            app.settings.addons.iter().map(|a| a.id.clone()).collect();
        (source.name, ids, before_installed)
    };
    shared.write_or_recover().dismiss_bundled_install_banner();
    if ids.is_empty() {
        return Ok(format!("All addons from {source_name} are already installed."));
    }
    let mut errors = Vec::new();
    for id in ids {
        if shared.read_or_recover().settings.addon(&id).is_some() {
            continue; // already pulled in as a dependency of an earlier addon
        }
        if let Err(e) = install(shared, api, source_url, &id).await {
            errors.push(format!("{id}: {e:#}"));
        }
    }
    let installed_count = shared
        .read_or_recover()
        .settings
        .addons
        .iter()
        .filter(|a| !before_installed.contains(&a.id))
        .count();
    if !errors.is_empty() && installed_count == 0 {
        bail!("Could not install addons from {source_name}: {}", errors.join("; "));
    }
    let plural = if installed_count == 1 { "" } else { "s" };
    if errors.is_empty() {
        Ok(format!("Installed {installed_count} addon{plural} from {source_name}."))
    } else {
        Ok(format!(
            "Installed {installed_count} addon{plural} from {source_name} ({} failed: {}).",
            errors.len(),
            errors.join("; ")
        ))
    }
}
