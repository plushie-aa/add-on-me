use super::*;

pub(super) fn find_tracked_addon_ci(st: &PersistedState, raw_id: &str) -> Option<(String, PublishedAddonRecord)> {
    if let Some(rec) = st.addons.get(raw_id) {
        return Some((raw_id.to_string(), rec.clone()));
    }
    st.addons
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(raw_id))
        .map(|(k, v)| (k.clone(), v.clone()))
}

/// Looks up a tracked addon by ID, rejecting mismatched ASCII casing.
pub(super) fn require_exact_tracked_addon(
    st: &PersistedState,
    addon_id: &str,
) -> Result<Option<PublishedAddonRecord>, PublishError> {
    match find_tracked_addon_ci(st, addon_id) {
        Some((canon, addon)) => {
            if canon != addon_id {
                return Err(PublishError::bad_request(format!(
                    "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
                )));
            }
            Ok(Some(addon))
        }
        None => Ok(None),
    }
}

/// Verifies an on-disk catalog addon exists with exact canonical casing.
pub(super) fn require_exact_disk_addon(catalog_dir: &Path, addon_id: &str) -> Result<(), PublishError> {
    let Some(canon) = resolve_disk_addon_id(catalog_dir, addon_id) else {
        return Err(PublishError::not_found(format!(
            "Catalog addon {addon_id:?} not found."
        )));
    };
    if canon != addon_id {
        return Err(PublishError::bad_request(format!(
            "Addon ID casing ({addon_id:?}) must match canonical ID ({canon:?})."
        )));
    }
    Ok(())
}

/// Async wrapper for `require_exact_disk_addon` on `spawn_blocking`.
pub(super) async fn require_exact_disk_addon_async(catalog_dir: PathBuf, addon_id: &str) -> Result<(), PublishError> {
    let raw = addon_id.to_string();
    tokio::task::spawn_blocking(move || require_exact_disk_addon(&catalog_dir, &raw))
        .await
        .map_err(|e| PublishError::internal(e.into()))?
}

/// Persists a verified action signature and prunes expired/excess replay-cache entries.
pub(super) fn record_replay_sig(tx: &mut DbTx<'_>, sig_key: &str, now_ts: i64) -> anyhow::Result<()> {
    tx.put_replay_sig(sig_key, now_ts)?;
    tx.prune_replay_sigs(
        now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
        MAX_REPLAY_ENTRIES,
    )?;
    Ok(())
}

pub(super) fn resolve_disk_addon_id(catalog_dir: &Path, raw_id: &str) -> Option<String> {
    let entries = std::fs::read_dir(catalog_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("zip") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.eq_ignore_ascii_case(raw_id) {
            return Some(stem.to_string());
        }
    }
    None
}

pub(super) fn verify_publisher_key_matches(
    catalog_dir: &Path,
    expected_vk: ed25519_dalek::VerifyingKey,
) -> Result<(), PublishError> {
    let pub_path = catalog_dir.join(crate::PUBLISHER_KEY_FILE);
    if let Some(pub_bytes) = read_no_symlink(&pub_path).map_err(PublishError::internal)? {
        let pub_text = std::str::from_utf8(&pub_bytes)
            .map_err(|e| PublishError::internal(anyhow::anyhow!("invalid publisher.pub UTF-8: {e}")))?;
        if parse_public_key(pub_text) != Some(expected_vk) {
            return Err(PublishError::internal(anyhow::anyhow!(
                "{} does not match --publish-key",
                pub_path.display()
            )));
        }
    }
    Ok(())
}

pub(super) struct CatalogAddonOverlay {
    pub(super) sync_files: Vec<PublishedSyncFileSummary>,
    pub(super) require_auth: bool,
    pub(super) require_roles: Vec<String>,
    pub(super) warning: String,
}

pub(super) fn read_catalog_addon_overlay(catalog_dir: &Path, addon_id: &str) -> Option<CatalogAddonOverlay> {
    let kdl_path = catalog_dir.join(format!("{addon_id}.kdl"));
    let text = match read_no_symlink(&kdl_path) {
        Ok(Some(b)) if b.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(b).ok()?,
        _ => return None,
    };
    let cfg = addon_shared::config::parse_config(&text, addon_id).ok()?;
    Some(CatalogAddonOverlay {
        sync_files: sync_summaries_from_config(catalog_dir, addon_id, &cfg.sync),
        require_auth: cfg.require_auth || !cfg.require_roles.is_empty(),
        require_roles: cfg.require_roles,
        warning: cfg.warning.unwrap_or_default(),
    })
}

pub(super) fn scan_untracked_catalog_addons(
    catalog_dir: &Path,
    seen_ids: &HashSet<String>,
) -> Vec<PublishedAddonSummary> {
    let Ok(entries) = std::fs::read_dir(catalog_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("zip") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_id(id) || seen_ids.iter().any(|s| s.eq_ignore_ascii_case(id)) {
            continue;
        }
        let kdl_path = catalog_dir.join(format!("{id}.kdl"));
        let kdl_text = match read_no_symlink(&kdl_path) {
            Ok(Some(b)) if b.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(b).unwrap_or_default(),
            _ => String::new(),
        };
        let Ok(cfg) = addon_shared::config::parse_config(&kdl_text, id) else {
            continue;
        };
        let sync_files = sync_summaries_from_config(catalog_dir, id, &cfg.sync);
        let require_auth = cfg.require_auth || !cfg.require_roles.is_empty();
        out.push(PublishedAddonSummary {
            id: id.to_string(),
            name: cfg.name.unwrap_or_else(|| id.to_string()),
            version: cfg.version.unwrap_or_default(),
            release: cfg.release.unwrap_or(0),
            path: cfg.path,
            author: cfg.author.unwrap_or_default(),
            description: cfg.description.unwrap_or_default(),
            repo: cfg.repo.unwrap_or_default(),
            branch: cfg.branch.unwrap_or_default(),
            tags: cfg.tags,
            keywords: cfg.keywords,
            dependencies: cfg.dependencies,
            library: cfg.library,
            kofi: cfg.kofi.unwrap_or_default(),
            owner_id: String::new(),
            owner_name: "Server catalog".into(),
            is_owner: false,
            is_collaborator: false,
            collaborators: Vec::new(),
            pending_collaborators: Vec::new(),
            sync_files,
            require_auth,
            require_roles: cfg.require_roles,
            warning: cfg.warning.unwrap_or_default(),
        });
    }
    out
}

pub(super) fn remove_dir_no_symlink(dir: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dir.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("refusing to remove symlink directory {}", dir.display());
    }
    if !meta.is_dir() {
        remove_no_symlink(dir)?;
        return Ok(());
    }
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let m = std::fs::symlink_metadata(&p)?;
        if m.file_type().is_symlink() || !m.is_dir() {
            let _ = std::fs::remove_file(&p);
        } else {
            remove_dir_no_symlink(&p)?;
        }
    }
    let _ = std::fs::remove_dir(dir);
    Ok(())
}

pub(super) fn archive_live_release(dir: &Path, history_dir: &Path, id: &str, release: u64) -> anyhow::Result<()> {
    let live_zip = dir.join(format!("{id}.zip"));
    let live_kdl = dir.join(format!("{id}.kdl"));
    if !copy_atomic_no_symlink(
        &live_zip,
        &history_dir.join(format!("r{release}.zip")),
        true,
        MAX_PUBLISH_READ_BYTES,
    )? {
        return Ok(());
    }
    if let Some(kb) = read_no_symlink(&live_kdl)? {
        write_atomic_file(&history_dir.join(format!("r{release}.kdl")), &kb, true)?;
    }
    // Prune older snapshots beyond MAX_HISTORY_PER_ADDON.
    let mut releases: Vec<u64> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(history_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if let Some(num) = s.strip_prefix('r').and_then(|rest| rest.strip_suffix(".zip")) {
                if let Ok(n) = num.parse::<u64>() {
                    releases.push(n);
                }
            }
        }
    }
    releases.sort_unstable();
    while releases.len() > MAX_HISTORY_PER_ADDON {
        let oldest = releases.remove(0);
        let _ = remove_no_symlink(&history_dir.join(format!("r{oldest}.zip")));
        let _ = remove_no_symlink(&history_dir.join(format!("r{oldest}.kdl")));
    }
    Ok(())
}

pub(super) fn read_history_entries(history_dir: &Path, addon_id: &str) -> anyhow::Result<Vec<AddonHistoryEntry>> {
    let rd = match std::fs::read_dir(history_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", history_dir.display())),
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(num) = s.strip_prefix('r').and_then(|rest| rest.strip_suffix(".zip")) else {
            continue;
        };
        let Ok(release) = num.parse::<u64>() else {
            continue;
        };
        let zip_path = entry.path();
        let Ok((size, sha256)) = stream_sha256_no_symlink(&zip_path) else {
            continue;
        };
        let kdl_path = history_dir.join(format!("r{release}.kdl"));
        let version = read_no_symlink(&kdl_path)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| addon_shared::config::parse_config(&t, addon_id).ok())
            .and_then(|c| c.version)
            .unwrap_or_default();
        let archived_at = std::fs::symlink_metadata(&zip_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| format_utc_timestamp_secs(d.as_secs() as i64))
            .unwrap_or_default();
        out.push(AddonHistoryEntry {
            release,
            version,
            zip_size: size,
            zip_sha256: sha256,
            archived_at,
        });
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.release));
    Ok(out)
}

pub(super) struct BuildKdlOptions<'a> {
    pub(super) existing: Option<&'a Config>,
    pub(super) new_icon_uploaded: bool,
    pub(super) min_data_release: Option<u64>,
    pub(super) sync_override: Option<&'a [SyncConfigEntry]>,
    pub(super) data_key_override: Option<&'a str>,
}

pub(super) fn build_addon_kdl(r: &PublishedAddonRecord, opts: &BuildKdlOptions<'_>) -> String {
    let existing = opts.existing;
    let new_icon_uploaded = opts.new_icon_uploaded;
    let min_data_release = opts.min_data_release;
    let mut out = String::new();
    out.push_str(&format!("name {}\n", kdl_quote(&r.name)));
    if let Some(alias) = existing.and_then(|c| c.alias.as_deref()) {
        out.push_str(&format!("alias {}\n", kdl_quote(alias)));
    }
    out.push_str(&format!("version {}\n", kdl_quote(&r.version)));
    out.push_str(&format!("release {}\n", r.release));
    out.push_str(&format!("path {}\n", kdl_quote(&r.path)));
    if !r.author.is_empty() {
        out.push_str(&format!("author {}\n", kdl_quote(&r.author)));
    }
    if !r.description.is_empty() {
        out.push_str(&format!("description {}\n", kdl_quote(&r.description)));
    }
    if !r.long_description.is_empty() {
        out.push_str(&format!("long-description {}\n", kdl_quote(&r.long_description)));
    }
    if !r.release_notes.is_empty() {
        out.push_str(&format!("release-notes {}\n", kdl_quote(&r.release_notes)));
    }
    if !r.repo.is_empty() {
        out.push_str(&format!("repo {}\n", kdl_quote(&r.repo)));
    }
    if !r.branch.is_empty() {
        out.push_str(&format!("branch {}\n", kdl_quote(&r.branch)));
    }
    if r.library {
        out.push_str("library #true\n");
    }
    if let Some(ref kofi) = r.kofi {
        out.push_str(&format!("kofi {}\n", kdl_quote(kofi)));
    }
    if !r.tags.is_empty() {
        let list = r.tags.iter().map(|t| kdl_quote(t)).collect::<Vec<_>>().join(" ");
        out.push_str(&format!("tags {list}\n"));
    }
    if !r.dependencies.is_empty() {
        let list = r
            .dependencies
            .iter()
            .map(|d| kdl_quote(d))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&format!("dependencies {list}\n"));
    }
    if !r.keywords.is_empty() {
        let list = r.keywords.iter().map(|k| kdl_quote(k)).collect::<Vec<_>>().join(" ");
        out.push_str(&format!("keywords {list}\n"));
    }
    // Preserve operator-managed KDL policies and metadata across author updates.
    if let Some(cfg) = existing {
        if !new_icon_uploaded {
            if let Some(ref icon) = cfg.icon {
                out.push_str(&format!("icon {}\n", kdl_quote(icon)));
            }
        }
        if let Some(ref warning) = cfg.warning {
            out.push_str(&format!("warning {}\n", kdl_quote(warning)));
        }
        if let Some(ref added_at) = cfg.added_at {
            out.push_str(&format!("added-at {}\n", kdl_quote(added_at)));
        }
        if let Some(data_key) = opts.data_key_override.or(cfg.data_key.as_deref()) {
            out.push_str(&format!("data-key {}\n", kdl_quote(data_key)));
        }
        if let Some(min_dr) = min_data_release.or(cfg.min_data_release).filter(|&r| r > 0) {
            out.push_str(&format!("min-data-release {min_dr}\n"));
        }
        if cfg.require_auth {
            out.push_str("require-auth #true\n");
        }
        if !cfg.require_roles.is_empty() {
            let list = cfg
                .require_roles
                .iter()
                .map(|role| kdl_quote(role))
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&format!("require-roles {list}\n"));
        }
    } else {
        if let Some(data_key) = opts.data_key_override {
            out.push_str(&format!("data-key {}\n", kdl_quote(data_key)));
        }
        if let Some(min_dr) = min_data_release.filter(|&r| r > 0) {
            out.push_str(&format!("min-data-release {min_dr}\n"));
        }
    }
    let sync_slice: &[SyncConfigEntry] = opts
        .sync_override
        .or_else(|| existing.map(|c| c.sync.as_slice()))
        .unwrap_or(&[]);
    if !sync_slice.is_empty() {
        out.push_str("sync {\n");
        for entry in sync_slice {
            out.push_str(&format!("    file {}", kdl_quote(&entry.path)));
            if entry.target != entry.path {
                out.push_str(&format!(" to={}", kdl_quote(&entry.target)));
            }
            if entry.live {
                out.push_str(" live=#true");
            }
            out.push('\n');
        }
        out.push_str("}\n");
    }
    out
}

pub(super) fn validate_tags(items: &[String]) -> Result<Vec<String>, PublishError> {
    let mut out = Vec::new();
    for raw in items {
        let t = raw.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if t.len() > 32 || !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(PublishError::bad_request(format!(
                "Invalid tag {raw:?}: tags must be 1–32 ASCII letters, digits, '-' or '_'."
            )));
        }
        if !out.contains(&t) {
            out.push(t);
        }
        if out.len() >= 16 {
            break;
        }
    }
    Ok(out)
}

pub(super) fn clean_keywords(items: &[String], max_items: usize, max_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let t = sanitize_single_line(item, max_len).to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if !out.contains(&t) {
            out.push(t);
        }
        if out.len() >= max_items {
            break;
        }
    }
    out
}

pub(super) fn clean_string_list(items: &[String], max_items: usize, max_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let t = item.trim();
        if t.is_empty() || t.len() > max_len {
            continue;
        }
        if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
        if out.len() >= max_items {
            break;
        }
    }
    out
}

pub(super) fn sweep_orphaned_staged_files(staged_dir: &Path, submissions: &[StoredSubmission]) {
    let active: HashSet<&str> = submissions
        .iter()
        .filter(|s| s.status == "pending")
        .map(|s| s.submission_id.as_str())
        .collect();
    let active_sync: HashSet<&str> = submissions
        .iter()
        .filter(|s| s.status == "pending" && !s.sync_files.is_empty())
        .map(|s| s.submission_id.as_str())
        .collect();
    let Ok(rd) = std::fs::read_dir(staged_dir) else {
        return;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let keep = active
            .iter()
            .any(|id| s == format!("{id}.zip") || s.starts_with(&format!("{id}.icon.")))
            || active_sync.iter().any(|id| s == format!("{id}_sync"));
        if !keep {
            let p = entry.path();
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => {}
                Ok(m) if m.is_dir() => {
                    let _ = remove_dir_no_symlink(&p);
                }
                Ok(_) => {
                    let _ = remove_no_symlink(&p);
                }
                Err(_) => {}
            }
        }
    }
}

pub(super) async fn remove_files_best_effort(paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        for p in paths {
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => {}
                Ok(m) if m.is_dir() => {
                    let _ = remove_dir_no_symlink(&p);
                }
                Ok(_) => {
                    let _ = remove_no_symlink(&p);
                }
                Err(_) => {}
            }
        }
    })
    .await;
}

pub(super) fn remove_no_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(()),
        Ok(_) => std::fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(super) fn append_private_line(path: &Path, line: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to append to symlink {}", path.display());
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("opening audit log {}", path.display()))?;
    file.write_all(line)?;
    Ok(())
}

pub(super) const MAX_PUBLISH_READ_BYTES: u64 = 32 * 1024 * 1024;

pub(crate) fn read_no_symlink(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    read_no_symlink_bounded(path, MAX_PUBLISH_READ_BYTES)
}

pub(crate) fn read_no_symlink_bounded(path: &Path, max_bytes: u64) -> anyhow::Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
    }
    let bytes = addon_shared::read_bounded_no_symlink(path, max_bytes, "file")?;
    Ok(Some(bytes))
}

pub(super) fn write_atomic_file(path: &Path, bytes: &[u8], private_mode: bool) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink {}", path.display());
        }
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".publish-tmp-")
        .tempfile_in(parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if private_mode { 0o600 } else { 0o644 };
        tmp.as_file().set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    tmp.as_file_mut().write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("saving {}", path.display()))?;
    Ok(())
}

pub(super) fn random_hex(num_bytes: usize) -> anyhow::Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    Ok(hex::encode(buf))
}

pub(super) fn is_safe_hex_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn open_regular_no_symlink(path: &Path) -> anyhow::Result<Option<(std::fs::File, u64)>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("{} is a symlink or not a regular file", path.display());
    }
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let opened_meta = file.metadata().with_context(|| format!("stating {}", path.display()))?;
    if !opened_meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            bail!("{} changed while opening", path.display());
        }
    }
    Ok(Some((file, opened_meta.len())))
}

pub(super) fn copy_atomic_no_symlink(
    src: &Path,
    dst: &Path,
    private_mode: bool,
    max_bytes: u64,
) -> anyhow::Result<bool> {
    let Some((file, len)) = open_regular_no_symlink(src)? else {
        return Ok(false);
    };
    if len > max_bytes {
        bail!(
            "{} exceeds maximum allowed copy size ({max_bytes} bytes)",
            src.display()
        );
    }
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(dst) {
        if meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink {}", dst.display());
        }
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".publish-tmp-")
        .tempfile_in(parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if private_mode { 0o600 } else { 0o644 };
        tmp.as_file().set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = private_mode;
    let mut bounded = file.take(max_bytes.saturating_add(1));
    let copied = std::io::copy(&mut bounded, tmp.as_file_mut())
        .with_context(|| format!("copying {} to {}", src.display(), dst.display()))?;
    if copied > max_bytes {
        bail!(
            "{} grew beyond maximum allowed copy size ({max_bytes} bytes)",
            src.display()
        );
    }
    tmp.as_file().sync_all()?;
    tmp.persist(dst)
        .map_err(|e| e.error)
        .with_context(|| format!("saving {}", dst.display()))?;
    Ok(true)
}

pub(super) fn stream_sha256_no_symlink(path: &Path) -> anyhow::Result<(u64, String)> {
    let (mut file, _) =
        open_regular_no_symlink(path)?.ok_or_else(|| anyhow::anyhow!("{} not found", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

pub(crate) fn is_reserved_addon_id(id: &str) -> bool {
    let low = id.to_ascii_lowercase();
    matches!(low.as_str(), "client" | "publisher" | "data" | "_unpublished" | "icon")
        || low.ends_with(".data")
        || path_segment_problem(id).is_some()
}

pub(super) fn catalog_has_id_or_path_collision(dir: &Path, id: &str, folder: &str) -> anyhow::Result<Option<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading catalog dir {}", dir.display())),
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().is_none() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.eq_ignore_ascii_case(id) {
                    return Ok(Some(format!("Addon ID {id:?} is already taken on this server.")));
                }
            }
            continue;
        }
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let is_addon_artifact_ext = ext.eq_ignore_ascii_case("zip")
            || ext.eq_ignore_ascii_case("sig")
            || ext.eq_ignore_ascii_case("md")
            || ICON_EXTENSIONS
                .iter()
                .any(|icon_ext| ext.eq_ignore_ascii_case(icon_ext));
        if is_addon_artifact_ext && stem.eq_ignore_ascii_case(id) {
            return Ok(Some(format!("Addon ID {id:?} is already taken on this server.")));
        }
        if ext.eq_ignore_ascii_case("zip")
            && !dir.join(format!("{stem}.kdl")).exists()
            && stem.eq_ignore_ascii_case(folder)
        {
            return Ok(Some(format!(
                "In-game folder {folder:?} is already used by addon {stem:?} on this server."
            )));
        }
        if ext.eq_ignore_ascii_case("kdl") {
            if stem.eq_ignore_ascii_case(id) {
                return Ok(Some(format!("Addon ID {id:?} is already taken on this server.")));
            }
            if let Ok(Some(bytes)) = read_no_symlink_bounded(&path, crate::MAX_KDL_BYTES) {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    if let Ok(cfg) = addon_shared::config::parse_config(text, stem) {
                        if !cfg.path.is_empty() && cfg.path.eq_ignore_ascii_case(folder) {
                            return Ok(Some(format!(
                                "In-game folder {folder:?} is already used by addon {stem:?} on this server."
                            )));
                        }
                    }
                }
            }
        }
    }
    Ok(None)
}

pub(super) fn canonical_sig_key(user_id: &str, sig_b64: &str) -> Result<String, PublishError> {
    let raw = B64
        .decode(sig_b64.trim())
        .map_err(|_| PublishError::bad_request("Malformed signature."))?;
    Ok(format!("{user_id}:{}", hex::encode(raw)))
}

pub(super) fn sanitize_single_line(s: &str, max_chars: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

pub(super) fn sanitize_multiline(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in s.trim().chars() {
        if ch.is_control() && !matches!(ch, '\n' | '\t') {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

pub(super) fn is_valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/') || owner.is_empty() || name.is_empty() || owner.len() > 64 || name.len() > 100 {
        return false;
    }
    let ok = |part: &str| {
        !matches!(part, "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    ok(owner) && ok(name)
}

pub(super) fn is_valid_branch(branch: &str) -> bool {
    if branch.is_empty()
        || branch.len() > 128
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.contains("..")
    {
        return false;
    }
    branch
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

pub(super) fn is_valid_kofi(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= 64
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(super) fn prune_history<T>(items: &mut Vec<T>, max_len: usize, can_drop: impl Fn(&T) -> bool) -> Vec<T> {
    let mut dropped = Vec::new();
    while items.len() > max_len {
        if let Some(pos) = items.iter().position(&can_drop) {
            dropped.push(items.remove(pos));
        } else {
            break;
        }
    }
    dropped
}

pub(super) fn dir_total_bytes(dir: &Path, skip_dir: Option<&Path>) -> u64 {
    fn walk(dir: &Path, skip_dir: Option<&Path>, depth: usize, acc: &mut u64) {
        if depth > 8 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if let Some(skip) = skip_dir {
                if path == skip {
                    continue;
                }
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                *acc = acc.saturating_add(meta.len());
            } else if meta.is_dir() {
                walk(&path, skip_dir, depth + 1, acc);
            }
        }
    }
    let mut total = 0u64;
    walk(dir, skip_dir, 0, &mut total);
    total
}
