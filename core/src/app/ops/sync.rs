use super::*;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncDiffState {
    Same,
    /// At least one enabled synced file is not yet recorded in `m.synced` (e.g., re-enabled opt-out).
    Missing,
    /// At least one already-synced file's expected SHA-256 differs from what is recorded.
    HashMismatch,
}

fn classify_sync_diff(m: &ManagedAddon, info: &AddonInfo, live: bool) -> SyncDiffState {
    let mut missing = false;
    for f in info
        .sync
        .iter()
        .filter(|f| f.live == live && !m.is_sync_disabled(&f.target))
    {
        match m.synced.iter().find(|s| s.target.eq_ignore_ascii_case(&f.target)) {
            Some(s) if !s.sha256.eq_ignore_ascii_case(&f.sha256) => return SyncDiffState::HashMismatch,
            Some(_) => {}
            None => missing = true,
        }
    }
    if missing {
        SyncDiffState::Missing
    } else {
        SyncDiffState::Same
    }
}

pub(crate) fn static_sync_diff(m: &ManagedAddon, info: &AddonInfo) -> SyncDiffState {
    classify_sync_diff(m, info, false)
}

pub(crate) fn live_sync_diff(m: &ManagedAddon, info: &AddonInfo) -> SyncDiffState {
    classify_sync_diff(m, info, true)
}

/// True when an enabled `live=#true` synced file differs from what was last written.
pub(crate) fn live_sync_out_of_date(m: &ManagedAddon, info: &AddonInfo) -> bool {
    live_sync_diff(m, info) != SyncDiffState::Same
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

    pub(crate) fn describe(&self, info: &AddonInfo, dest: &Path) -> String {
        let mut parts = Vec::new();
        match &self.zip {
            None => {}
            Some(None) => parts.push(format!(
                "installed {} {} into {}",
                info.name,
                info.version,
                dest.display()
            )),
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

pub(super) struct SyncFilesCtx<'a> {
    pub api: &'a Api,
    pub source: &'a Source,
    pub info: &'a AddonInfo,
    pub auth_token: Option<&'a str>,
    pub allow_http: bool,
    pub owned_by_others: &'a HashMap<String, String>,
    pub other_paths: &'a HashMap<String, String>,
}

/// Shared bounded download, live-data validation, and disk write loop for synced files.
/// Updates `record.synced` and `outcome.synced_written` for every file successfully written
/// before returning the first encountered error, so callers can always persist partial progress.
async fn download_and_write_synced_files(
    ctx: &SyncFilesCtx<'_>,
    stale_files: Vec<addon_shared::SyncFile>,
    record: &mut ManagedAddon,
    outcome: &mut Outcome,
) -> Result<()> {
    if stale_files.is_empty() {
        return Ok(());
    }
    let dest = record.install_dir.clone();
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SYNC_DOWNLOADS));
    let mut downloads = tokio::task::JoinSet::new();
    for file in stale_files {
        let sem = sem.clone();
        let api = ctx.api.clone();
        let url = ctx.source.url.clone();
        let addon_id = ctx.info.id.clone();
        let tok = ctx.auth_token.map(str::to_string);
        let allow_http = ctx.allow_http;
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
        let (file, res) = match done {
            Ok(pair) => pair,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(anyhow::Error::from(e).context("a sync download task failed"));
                }
                continue;
            }
        };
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
        let write_res = tokio::task::spawn_blocking(move || -> Result<()> {
            if is_live {
                addon_shared::validate_live_data_bytes(&t, &bytes)
                    .map_err(|why| anyhow::anyhow!("Refusing to write live synced file {t}: {why}"))?;
            }
            installer::write_synced(&d, &t, &bytes)
        })
        .await
        .context("the sync task failed");
        match write_res {
            Ok(Ok(())) => {
                outcome.synced_written += 1;
                record.synced.retain(|s| !s.target.eq_ignore_ascii_case(&file.target));
                record.synced.push(SyncedFile {
                    target: file.target.clone(),
                    sha256: file.sha256.to_ascii_lowercase(),
                });
            }
            Ok(Err(e)) | Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

pub(super) async fn sync_files(ctx: &SyncFilesCtx<'_>, record: &mut ManagedAddon, outcome: &mut Outcome) -> Result<()> {
    let (info, owned_by_others, other_paths) = (ctx.info, ctx.owned_by_others, ctx.other_paths);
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
            installer::check_sync_targets(&installer::SyncTargetsCheck {
                dest: &dest,
                addon_path: &addon_path,
                targets: &targets,
                zip_files: &zip_files,
                previously_synced: &previously,
                owned_by_others: &owned,
                other_paths: &owned_dirs,
                replacing_folder: false,
            })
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
    download_and_write_synced_files(ctx, stale_files, record, outcome).await?;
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

/// Silently syncs changed synced files for an installed addon without updating its zip.
/// - When the installed zip already matches the server, syncs all active `info.sync` files
///   (and prunes files the server no longer syncs).
/// - When a newer zip update is pending, still syncs any changed active `live=#true` files
///   without advancing the addon's installed zip/release metadata.
pub(super) async fn sync_files_only(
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
        let app = shared.read_or_recover();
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
    let zip_needed =
        record.files.is_empty() || !record.sha256.eq_ignore_ascii_case(&info.sha256) || record.path != info.path;

    let mut outcome = Outcome::default();
    let ctx = SyncFilesCtx {
        api,
        source,
        info,
        auth_token: auth_token.as_deref(),
        allow_http,
        owned_by_others: &owned_by_others,
        other_paths: &other_paths,
    };
    if !zip_needed {
        if let Err(err) = sync_files(&ctx, &mut record, &mut outcome).await {
            if outcome.changed() {
                record.synced.sort_by(|a, b| a.target.cmp(&b.target));
                let _ = save_record(shared, &record);
            }
            return Err(err);
        }
        record.release = info.release;
        let floor = info.data_release.into_iter().chain(info.min_data_release).max();
        if let Some(dr) = floor {
            record.data_release = Some(record.data_release.unwrap_or(0).max(dr));
        }
        record.source = source.clone();
        let changed_meta = outcome.changed()
            || shared.read_or_recover().settings.addon(&record.id).is_some_and(|cur| {
                cur.release != record.release || cur.data_release != record.data_release || cur.synced != record.synced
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
                && record.synced.iter().any(|s| s.target.eq_ignore_ascii_case(&f.target))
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
            installer::check_sync_targets(&installer::SyncTargetsCheck {
                dest: &dest,
                addon_path: &addon_path,
                targets: &targets,
                zip_files: &zip_files,
                previously_synced: &previously,
                owned_by_others: &owned,
                other_paths: &owned_dirs,
                replacing_folder: false,
            })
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
    if let Err(err) = download_and_write_synced_files(&ctx, stale_files, &mut record, &mut outcome).await {
        if outcome.changed() {
            record.synced.sort_by(|a, b| a.target.cmp(&b.target));
            let _ = save_record(shared, &record);
        }
        return Err(err);
    }
    record.synced.sort_by(|a, b| a.target.cmp(&b.target));
    if let Some(dr) = info.data_release {
        record.data_release = Some(record.data_release.unwrap_or(0).max(dr));
    }
    let changed_meta = outcome.changed()
        || shared
            .read_or_recover()
            .settings
            .addon(&record.id)
            .is_some_and(|cur| cur.data_release != record.data_release || cur.synced != record.synced);
    if changed_meta {
        save_record(shared, &record)?;
    }
    Ok(outcome)
}

/// Silently syncs all changed synced files across currently fetched signed sources without prompting.
pub async fn sync_all_changed_files(shared: &Shared, api: &Api) -> (Vec<String>, Vec<String>) {
    let jobs: Vec<(Source, RemoteAddon, ManagedAddon)> = {
        let app = shared.read_or_recover();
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

/// Toggles per-file syncing for `target` (pre-install preference, opt-out keeping local copy, or immediate re-sync).
pub async fn set_file_sync(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    id: &str,
    target: &str,
    enabled: bool,
) -> Result<String> {
    let target = clean_rel_path(target)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("Unsafe synced file path: {target:?}"))?;
    let target = target.as_str();
    let sync_job = {
        let mut app = shared.write_or_recover();
        let Some(mut m) = app.settings.addon(id).cloned() else {
            let entry = app.pre_sync_disabled.entry(id.to_string()).or_default();
            if enabled {
                entry.retain(|t| !t.eq_ignore_ascii_case(target));
                if entry.is_empty() {
                    app.pre_sync_disabled.remove(id);
                }
                return Ok(format!("Will sync {target} when installed."));
            } else {
                if !entry.iter().any(|t| t.eq_ignore_ascii_case(target)) {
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
        let src_url = if !m.source.url.is_empty() {
            m.source.url.as_str()
        } else {
            source_url
        };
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

        if source.kind == SourceKind::Signed && (m.source.url == source.url || same_publisher(&m.source, &source)) {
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
        (
            source,
            info,
            sync_file,
            m,
            owned_by_others,
            other_paths,
            auth_token,
            allow_http,
        )
    };

    let (source, info, sync_file, m, owned_by_others, other_paths, auth_token, allow_http) = sync_job;
    let canonical_target = sync_file.target.as_str();
    let dest = m.install_dir.clone();
    if !dest.is_dir() {
        bail!(
            "The folder {} is not there, so {canonical_target} was not synced.",
            dest.display()
        );
    }
    if clean_rel_path(canonical_target).as_deref() != Some(canonical_target) {
        bail!(
            "{}'s config asks to sync to an unsafe path: {canonical_target:?}",
            info.name
        );
    }
    {
        let (d, t, zip_files, o, od) = (
            dest.clone(),
            vec![canonical_target.to_string()],
            m.files.clone(),
            owned_by_others,
            other_paths,
        );
        let addon_path = m.path.clone();
        // The user explicitly opted back in to syncing `canonical_target`, so allow overwriting
        // any local copy left behind while syncing was disabled.
        let mut previously: Vec<String> = m.synced.iter().map(|s| s.target.clone()).collect();
        if !previously.iter().any(|p| p.eq_ignore_ascii_case(canonical_target)) {
            previously.push(canonical_target.to_string());
        }
        tokio::task::spawn_blocking(move || {
            installer::check_sync_targets(&installer::SyncTargetsCheck {
                dest: &d,
                addon_path: &addon_path,
                targets: &t,
                zip_files: &zip_files,
                previously_synced: &previously,
                owned_by_others: &o,
                other_paths: &od,
                replacing_folder: false,
            })
        })
        .await
        .context("the sync task failed")??;
    }

    let (d, t, sha) = (dest.clone(), canonical_target.to_string(), sync_file.sha256.clone());
    let stale = tokio::task::spawn_blocking(move || installer::needs_sync(&d, &t, &sha))
        .await
        .context("the sync task failed")?;
    if stale {
        let bytes = api
            .download_synced_authed(&source.url, &info.id, &sync_file, auth_token.as_deref(), allow_http)
            .await?;
        let (d, t, is_live) = (dest.clone(), canonical_target.to_string(), sync_file.live);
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
        let mut app = shared.write_or_recover();
        if let Some(record) = app.settings.addons.iter_mut().find(|a| a.id == id) {
            record.set_sync_disabled(canonical_target, false);
            record
                .synced
                .retain(|s| !s.target.eq_ignore_ascii_case(canonical_target));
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
