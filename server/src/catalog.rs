//! Addon directory scanning, metadata & signature loading, and hash/listing caches.

use std::{
    collections::{HashMap, HashSet},
    fs::Metadata,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use addon_shared::config::{parse_client_release_config, parse_config, parse_data_signature_file, Config};
use addon_shared::{
    clean_rel_path, has_live_sync, icon_path, is_valid_id, parse_public_key, verify, verify_client_release,
    verify_data, AddonInfo, ClientRelease, ClientTarget, SyncFile,
};
use anyhow::Context;
use sha2::{Digest, Sha256};

use crate::{
    auth::{AccessPolicy, DiscordAuth},
    publish::PublishService,
    routes::ApiError,
    CLIENT_DIR, CLIENT_PUBLISHER_KEY_FILE, CLIENT_RELEASE_FILE, CLIENT_SIGNATURE_FILE, DATA_KEY_FILE,
    MAX_KDL_BYTES, MAX_SIG_BYTES, PUBLISHER_KEY_FILE,
};

/// How long a cached listing is reused without re-scanning (still validated by directory/file stamps).
pub(crate) const LIST_CACHE_TTL: Duration = Duration::from_secs(2);
/// Upper bound on cached file SHA-256 entries so memory stays bounded.
const MAX_HASH_CACHE_ENTRIES: usize = 4_096;
/// Maximum size accepted for a server-hosted addon icon (2 MiB).
pub(crate) const MAX_ICON_BYTES: u64 = 2 * 1024 * 1024;
/// Standard icon file extensions auto-discovered for an addon (in priority order).
pub(crate) const ICON_EXTENSIONS: &[&str] = &["png", "webp", "jpg", "jpeg"];
pub(crate) struct CachedListing {
    pub(crate) built_at: Instant,
    pub(crate) dir_stamp: FileStamp,
    pub(crate) file_stamps: Arc<Vec<(PathBuf, FileStamp)>>,
    pub(crate) addons: Vec<(AddonInfo, AccessPolicy)>,
    /// Pre-serialized JSON body and ETag for unauthenticated/public listings
    /// (`state.auth.is_none()`), avoiding per-request JSON serialization & SHA-256.
    pub(crate) public_json: Option<(axum::body::Bytes, axum::http::HeaderValue)>,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) dir: Arc<PathBuf>,
    /// Optional Discord-synced auth & granular per-addon role gating.
    pub(crate) auth: Option<Arc<DiscordAuth>>,
    /// Optional per-server addon publishing & moderator review service.
    pub(crate) publish: Option<Arc<PublishService>>,
    /// SHA-256 of each served file, remembered until the file changes.
    hashes: Arc<Mutex<HashMap<PathBuf, CachedHash>>>,
    /// Per-path async locks so concurrent cache misses coalesce into one hash.
    hash_locks: Arc<tokio::sync::Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>>,
    /// Signature warnings already logged, so each is logged only once.
    warned: Arc<Mutex<HashSet<String>>>,
    /// Short-TTL / stamp-validated cache for `GET /api/addons`.
    pub(crate) listing_cache: Arc<Mutex<Option<Arc<CachedListing>>>>,
    /// Serializes cache-miss directory scans to avoid thundering herds.
    pub(crate) listing_build: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self::with_options(dir, None, None)
    }

    pub(crate) fn with_options(
        dir: PathBuf,
        auth: Option<Arc<DiscordAuth>>,
        publish: Option<Arc<PublishService>>,
    ) -> Self {
        AppState {
            dir: Arc::new(dir),
            auth,
            publish,
            hashes: Arc::default(),
            hash_locks: Arc::default(),
            warned: Arc::default(),
            listing_cache: Arc::default(),
            listing_build: Arc::default(),
        }
    }

    /// Logs `message` unless a message with the same `key` was logged before.
    fn warn_once(&self, key: String, message: impl FnOnce() -> String) {
        let mut warned = self.warned.lock().unwrap();
        if warned.len() > 10_000 {
            warned.clear();
        }
        if warned.insert(key) {
            eprintln!("{}", message());
        }
    }
}

#[derive(Clone)]
struct CachedHash {
    stamp: FileStamp,
    sha256: String,
}

/// What has to stay the same for a cached hash to still be valid. On Unix the
/// inode and change time are included, so a zip replaced by one of the same
/// size and modification time (`cp -p`, `touch -r`) is still noticed.
#[derive(Clone, PartialEq)]
pub(crate) struct FileStamp {
    modified: Option<SystemTime>,
    size: u64,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl FileStamp {
    pub(crate) fn of(meta: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        FileStamp {
            modified: meta.modified().ok(),
            size: meta.len(),
            #[cfg(unix)]
            inode: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
        }
    }
}


pub(crate) fn policy_of(config: &Config) -> AccessPolicy {
    AccessPolicy {
        require_auth: config.require_auth,
        require_roles: config.require_roles.clone(),
    }
}


pub(crate) async fn try_cached_listing(state: &AppState) -> Option<Arc<CachedListing>> {
    let entry = state.listing_cache.lock().unwrap().clone()?;
    if entry.built_at.elapsed() >= LIST_CACHE_TTL {
        return None;
    }
    let dir = state.dir.clone();
    let expected_dir = entry.dir_stamp.clone();
    let stamps = entry.file_stamps.clone();
    let valid = tokio::task::spawn_blocking(move || {
        let Ok(dir_meta) = std::fs::metadata(&*dir) else {
            return false;
        };
        if FileStamp::of(&dir_meta) != expected_dir {
            return false;
        }
        for (path, expected) in stamps.iter() {
            let Ok(meta) = std::fs::metadata(path) else {
                return false;
            };
            if FileStamp::of(&meta) != *expected {
                return false;
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    valid.then_some(entry)
}

pub(crate) async fn collect_listing_stamps(state: &AppState, addons: &[AddonInfo]) -> Vec<(PathBuf, FileStamp)> {
    let mut watched = Vec::with_capacity(1 + addons.len() * 16);
    watched.push(state.dir.join(DATA_KEY_FILE));
    for info in addons {
        watched.push(state.dir.join(format!("{}.zip", info.id)));
        watched.push(state.dir.join(format!("{}.kdl", info.id)));
        watched.push(state.dir.join(format!("{}.sig", info.id)));
        watched.push(state.dir.join(format!("{}.data.sig", info.id)));
        watched.push(state.dir.join(format!("{}.md", info.id)));
        for ext in ICON_EXTENSIONS {
            watched.push(state.dir.join(format!("{}.{ext}", info.id)));
        }
        let sub = files_dir(state, &info.id);
        watched.push(sub.clone());
        watched.push(sub.join("README.md"));
        for ext in ICON_EXTENSIONS {
            watched.push(sub.join(format!("icon.{ext}")));
        }
        for s in &info.sync {
            watched.push(sub.join(&s.path));
        }
    }
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(watched.len());
        for path in watched {
            if let Ok(meta) = std::fs::metadata(&path) {
                out.push((path, FileStamp::of(&meta)));
            }
        }
        out
    })
    .await
    .unwrap_or_default()
}

/// Reads every `<id>.zip` in the folder, sorted by name then id. Each entry
/// is the zip's path and its listing, or why it can't be listed.
async fn scan(state: &AppState) -> anyhow::Result<Vec<(PathBuf, anyhow::Result<AddonInfo>)>> {
    Ok(scan_with_policies(state)
        .await?
        .into_iter()
        .map(|(p, r)| (p, r.map(|(info, _)| info)))
        .collect())
}

pub(crate) async fn scan_with_policies(
    state: &AppState,
) -> anyhow::Result<Vec<(PathBuf, anyhow::Result<(AddonInfo, AccessPolicy)>)>> {
    let mut found = Vec::new();
    let mut entries = tokio::fs::read_dir(&*state.dir)
        .await
        .with_context(|| format!("reading {}", state.dir.display()))?;
    let mut live_paths = HashSet::new();
    let mut to_load: Vec<(String, PathBuf, Metadata)> = Vec::new();
    while let Some(entry) = entries.next_entry().await.context("reading addon folder")? {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("zip") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()).map(str::to_string) else {
            continue;
        };
        if !is_valid_id(&id) {
            found.push((
                path,
                Err(anyhow::anyhow!("addon file names may only use letters, digits, '-', '_' and '.'")),
            ));
            continue;
        }
        // Reject symlinks consistently with .kdl/.sig/synced files so links
        // cannot expose files outside the addon folder.
        let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
            continue;
        };
        if meta.file_type().is_symlink() {
            found.push((
                path.clone(),
                Err(anyhow::anyhow!("refusing to follow symlink {}", path.display())),
            ));
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        live_paths.insert(path.clone());
        to_load.push((id, path, meta));
    }
    // Load addon configs, signatures, and file hashes with bounded concurrency.
    let sem = Arc::new(tokio::sync::Semaphore::new(8));
    let mut tasks = tokio::task::JoinSet::new();
    for (id, path, meta) in to_load {
        let sem = sem.clone();
        let st = state.clone();
        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let res = load_info_with_policy(&st, &id, &path, &meta).await;
            (id, path, res)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        let (id, path, info_and_policy) = joined.context("addon scan task failed")?;
        if let Ok((ref ok, _)) = info_and_policy {
            let sync_root = files_dir(state, &id);
            for s in &ok.sync {
                live_paths.insert(sync_root.join(&s.path));
            }
        }
        found.push((path, info_and_policy));
    }
    // Prune stale addon hashes without blocking I/O (keep client/ hashes intact).
    let client_dir = state.dir.join(CLIENT_DIR);
    state
        .hashes
        .lock()
        .unwrap()
        .retain(|path, _| path.starts_with(&client_dir) || live_paths.contains(path));
    // Listed addons by name then id; the ones that can't be listed after them.
    found.sort_by_cached_key(|(path, result)| match result {
        Ok((info, _)) => (false, info.name.to_lowercase(), info.id.clone()),
        Err(_) => (true, path.display().to_string(), String::new()),
    });
    Ok(found)
}

/// Every addon in `dir` exactly as `GET /api/addons` would list it
/// (including any signature read from `<id>.sig`), plus the zips that can't be
/// listed and why. Each entry is the zip's path and the result.
pub async fn read_addons(dir: &Path) -> anyhow::Result<Vec<(PathBuf, anyhow::Result<AddonInfo>)>> {
    scan(&AppState::new(dir.to_path_buf())).await
}

/// One addon exactly as `GET /api/addons/{id}` would return it, or `None` if
/// there is no `<id>.zip` in `dir`.
pub async fn read_addon(dir: &Path, id: &str) -> anyhow::Result<Option<AddonInfo>> {
    let state = AppState::new(dir.to_path_buf());
    match find(&state, id).await {
        Ok(Some((path, meta))) => Ok(Some(load_info(&state, id, &path, &meta).await?)),
        Ok(None) => Ok(None),
        Err(ApiError::Internal(e)) => Err(e),
        Err(ApiError::Auth(e)) => Err(anyhow::anyhow!("{}", e.message())),
        Err(ApiError::Publish(e)) => Err(anyhow::anyhow!("{}", e.message)),
        Err(ApiError::NotFound(_)) => Ok(None),
    }
}

/// Rejects symlinks and files exceeding `max_bytes`, returning `Ok(None)` when
/// the file does not exist.
pub(crate) async fn read_bounded_text(path: &Path, max_bytes: u64, what: &str) -> anyhow::Result<Option<String>> {
    let meta = match tokio::fs::symlink_metadata(path).await {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
    };
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing to follow symlink for {what} ({})", path.display());
    }
    if !meta.is_file() {
        anyhow::bail!("{what} ({}) is not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        anyhow::bail!(
            "{what} ({}) is larger than {} bytes",
            path.display(),
            max_bytes
        );
    }
    let text = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(text))
}

/// Resolves `rel` inside `base` while verifying that neither `base` nor any
/// intermediate directory or leaf component is a symbolic link, returning both
/// the resolved path and the leaf's metadata (avoiding a second `symlink_metadata`).
pub(crate) async fn check_no_symlinks_under_meta(base: &Path, rel: &str) -> anyhow::Result<(PathBuf, Metadata)> {
    let clean = clean_rel_path(rel)
        .ok_or_else(|| anyhow::anyhow!("unsafe relative path {rel:?}"))?;
    let base_meta = tokio::fs::symlink_metadata(base)
        .await
        .with_context(|| format!("inspecting {}", base.display()))?;
    if base_meta.file_type().is_symlink() {
        anyhow::bail!("refusing to follow symlink folder {}", base.display());
    }
    if !base_meta.is_dir() {
        anyhow::bail!("{} is not a directory", base.display());
    }
    let mut cur = base.to_path_buf();
    let parts: Vec<&str> = clean.split('/').collect();
    let mut leaf_meta = None;
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = tokio::fs::symlink_metadata(&cur)
            .await
            .with_context(|| format!("inspecting {}", cur.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("refusing to follow symlink {}", cur.display());
        }
        if idx + 1 < parts.len() {
            if !meta.is_dir() {
                anyhow::bail!("{} is not a directory", cur.display());
            }
        } else if !meta.is_file() {
            anyhow::bail!("{} is not a regular file", cur.display());
        } else {
            leaf_meta = Some(meta);
        }
    }
    let meta = leaf_meta.ok_or_else(|| anyhow::anyhow!("unsafe relative path {rel:?}"))?;
    Ok((cur, meta))
}

/// Resolves `rel` inside `base` while verifying that neither `base` nor any
/// intermediate directory or leaf component is a symbolic link.
pub(crate) async fn check_no_symlinks_under(base: &Path, rel: &str) -> anyhow::Result<PathBuf> {
    Ok(check_no_symlinks_under_meta(base, rel).await?.0)
}

pub(crate) async fn load_client_release(
    state: &AppState,
) -> anyhow::Result<Option<(ClientRelease, Vec<(String, PathBuf)>)>> {
    let client_dir = state.dir.join(CLIENT_DIR);
    let config_path = client_dir.join(CLIENT_RELEASE_FILE);
    let Some(text) = read_bounded_text(&config_path, MAX_KDL_BYTES, "client release config").await? else {
        return Ok(None);
    };
    let config = parse_client_release_config(&text)
        .with_context(|| format!("in {}", config_path.display()))?;
    let mut targets = Vec::with_capacity(config.targets.len());
    let mut files = Vec::with_capacity(config.targets.len());
    for (target, rel_file) in config.targets {
        let (file_path, meta) = check_no_symlinks_under_meta(&client_dir, &rel_file)
            .await
            .with_context(|| {
                format!(
                    "client release lists target {target} ({rel_file}), but {} is invalid or missing",
                    client_dir.join(&rel_file).display()
                )
            })?;
        let sha256 = sha256_cached(state, &file_path, &meta).await?;
        targets.push(ClientTarget {
            target: target.clone(),
            size: meta.len(),
            sha256,
        });
        files.push((target, file_path));
    }
    let sig_path = client_dir.join(CLIENT_SIGNATURE_FILE);
    let signature = read_bounded_text(&sig_path, MAX_SIG_BYTES, "client release signature")
        .await?
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    Ok(Some((
        ClientRelease {
            version: config.version,
            release: config.release,
            notes: config.notes,
            expires_at: config.expires_at,
            targets,
            signature,
        },
        files,
    )))
}

pub(crate) async fn check_client_signature(state: &AppState, release: &ClientRelease) {
    let dedicated = state.dir.join(CLIENT_DIR).join(CLIENT_PUBLISHER_KEY_FILE);
    let key_path = if tokio::fs::metadata(&dedicated)
        .await
        .is_ok_and(|m| m.is_file())
    {
        dedicated
    } else {
        state.dir.join(PUBLISHER_KEY_FILE)
    };
    let text = match read_bounded_text(&key_path, MAX_SIG_BYTES, "client publisher key").await {
        Ok(Some(text)) => text,
        _ => return,
    };
    let Some(key) = parse_public_key(&text) else {
        return;
    };
    if let Err(problem) = verify_client_release(release, &key) {
        let digest = hex::encode(Sha256::digest(addon_shared::client_signing_payload(release)));
        state.warn_once(format!("client:{digest} {:?} {problem:?}", release.signature), || {
            format!(
                "warning: client release {} (release {}) is served, but {problem} (checked against {}); \
                 clients will refuse it. Sign it with: addon-server sign --key <secret key> --dir {} --client",
                release.version,
                release.release,
                key_path.display(),
                state.dir.display()
            )
        });
    }
}

/// If the folder has a `publisher.pub`, checks the addons' signatures and logs
/// a warning for each missing or invalid one (the addons are still listed).
pub(crate) async fn check_signatures(state: &AppState, addons: &[AddonInfo]) {
    let key_path = state.dir.join(PUBLISHER_KEY_FILE);
    let text = match read_bounded_text(&key_path, MAX_SIG_BYTES, "publisher key").await {
        Ok(Some(text)) => text,
        Ok(None) => return,
        Err(e) => {
            let message = format!(
                "warning: can't read {} ({e:#}); addon signatures were not checked",
                key_path.display()
            );
            state.warn_once(message.clone(), || message);
            return;
        }
    };
    let Some(key) = parse_public_key(&text) else {
        let message = format!(
            "warning: {} is not a public key (expected ed25519:<base64>); addon signatures were not checked",
            key_path.display()
        );
        state.warn_once(message.clone(), || message);
        return;
    };
    for info in addons {
        if let Err(problem) = verify(info, &key) {
            // The payload and signature identify this exact release, so a
            // later change that breaks the signature again is reported again.
            let release = hex::encode(Sha256::digest(addon_shared::signing_payload(info)));
            state.warn_once(format!("{release} {:?} {problem:?}", info.signature), || {
                format!(
                    "warning: addon {} is listed, but {problem} (checked against {}); clients \
                     that require signed addons will refuse it. Sign it with: addon-server sign \
                     --key <secret key> --dir {} {}",
                    info.id,
                    key_path.display(),
                    state.dir.display(),
                    info.id
                )
            });
        }
        if has_live_sync(info) {
            let data_err = match info.data_key.as_deref().and_then(parse_public_key) {
                None => Some("missing data-key for live synced files".to_string()),
                Some(dk) => verify_data(info, &dk).err().map(|p| p.to_string()),
            };
            if let Some(problem) = data_err {
                let digest = hex::encode(Sha256::digest(addon_shared::data_signing_payload(info)));
                state.warn_once(format!("data:{digest} {:?} {problem}", info.data_signature), || {
                    format!(
                        "warning: addon {} live data is not validly signed ({problem}); \
                         sign it with: addon-server sign-data --key <data key> --dir {} {}",
                        info.id,
                        state.dir.display(),
                        info.id
                    )
                });
            }
        }
    }
}

/// Finds the zip for `id`, or `None` if there is no such regular addon file.
pub(crate) async fn find(state: &AppState, id: &str) -> Result<Option<(PathBuf, Metadata)>, ApiError> {
    if !is_valid_id(id) {
        return Ok(None);
    }
    let path = state.dir.join(format!("{id}.zip"));
    match tokio::fs::symlink_metadata(&path).await {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => Ok(Some((path, meta))),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::Error::from(e).context(format!("reading {}", path.display())).into()),
    }
}

pub(crate) fn addon_requires_auth(state: &AppState, policy: &AccessPolicy) -> bool {
    state.auth.as_ref().is_some_and(|a| {
        a.config().require_auth_all || policy.require_auth || !policy.require_roles.is_empty()
    })
}


/// Folder holding the files an addon's config lists under `sync`.
pub(crate) fn files_dir(state: &AppState, id: &str) -> PathBuf {
    state.dir.join(id)
}

pub(crate) async fn read_config(zip_path: &Path, id: &str) -> anyhow::Result<Config> {
    let config_path = zip_path.with_extension("kdl");
    let text = read_bounded_text(&config_path, MAX_KDL_BYTES, "addon config")
        .await?
        .unwrap_or_default();
    parse_config(&text, id).with_context(|| format!("in {}", config_path.display()))
}

/// The signature in `<id>.sig` next to the zip, if there is one.
async fn read_signature(zip_path: &Path) -> anyhow::Result<Option<String>> {
    let sig_path = zip_path.with_extension("sig");
    Ok(read_bounded_text(&sig_path, MAX_SIG_BYTES, "addon signature")
        .await?
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty()))
}

/// The live-data signature in `<id>.data.sig` next to the zip, if there is one.
async fn read_data_signature(zip_path: &Path) -> anyhow::Result<Option<(u64, String)>> {
    let sig_path = zip_path.with_extension("data.sig");
    let Some(text) = read_bounded_text(&sig_path, MAX_SIG_BYTES, "addon data signature").await? else {
        return Ok(None);
    };
    let parsed = parse_data_signature_file(&text)
        .with_context(|| format!("in {}", sig_path.display()))?;
    Ok(Some((parsed.release, parsed.signature)))
}

async fn load_info(
    state: &AppState,
    id: &str,
    path: &Path,
    meta: &Metadata,
) -> anyhow::Result<AddonInfo> {
    Ok(load_info_with_policy(state, id, path, meta).await?.0)
}

pub(crate) async fn load_info_with_policy(
    state: &AppState,
    id: &str,
    path: &Path,
    meta: &Metadata,
) -> anyhow::Result<(AddonInfo, AccessPolicy)> {
    let config = read_config(path, id).await?;
    let policy = policy_of(&config);
    let sha256 = sha256_cached(state, path, meta).await?;
    let mut sync = Vec::new();
    let sync_root = files_dir(state, id);
    let mut has_live = false;
    for entry in &config.sync {
        let file = &entry.path;
        let target = &entry.target;
        let file_path = check_no_symlinks_under(&sync_root, file)
            .await
            .with_context(|| format!("the config syncs {file}, but {} is invalid or missing", sync_root.join(file).display()))?;
        let file_meta = tokio::fs::symlink_metadata(&file_path)
            .await
            .with_context(|| format!("the config syncs {file}, but {} is missing", file_path.display()))?;
        if file_meta.file_type().is_symlink() || !file_meta.is_file() {
            anyhow::bail!("the config syncs {file}, but {} is not a regular file", file_path.display());
        }
        if entry.live {
            has_live = true;
        }
        sync.push(SyncFile {
            path: file.clone(),
            target: target.clone(),
            size: file_meta.len(),
            sha256: sha256_cached(state, &file_path, &file_meta).await?,
            live: entry.live,
        });
    }
    let data_key = if has_live {
        match config.data_key {
            Some(k) => Some(k),
            None => read_bounded_text(&state.dir.join(DATA_KEY_FILE), MAX_SIG_BYTES, "data key")
                .await?
                .map(|t| t.trim().to_string())
                .filter(|t| parse_public_key(t).is_some()),
        }
    } else {
        config.data_key
    };
    let (data_release, data_signature) = if has_live {
        match read_data_signature(path).await? {
            Some((rel, sig)) => (Some(rel), Some(sig)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    let long_description = match config.long_description {
        Some(text) => text,
        None => read_addon_readme(state, id).await?.unwrap_or_default(),
    };
    let icon = if resolve_addon_icon(state, id, config.icon.as_deref()).await.is_some() {
        Some(icon_path(id))
    } else {
        config.icon
    };
    Ok((
        AddonInfo {
            id: id.to_string(),
            name: config.name.unwrap_or_else(|| id.to_string()),
            alias: config.alias.unwrap_or_default(),
            // Without a version, show the start of the hash so changes are visible.
            version: config.version.unwrap_or_else(|| sha256[..8].to_string()),
            release: config.release,
            description: config.description.unwrap_or_default(),
            long_description,
            path: config.path,
            tags: config.tags,
            author: config.author.unwrap_or_default(),
            repo: config.repo.unwrap_or_default(),
            branch: config.branch.unwrap_or_default(),
            icon,
            dependencies: config.dependencies,
            keywords: config.keywords,
            warning: config.warning,
            library: config.library,
            kofi: config.kofi,
            added_at: config.added_at,
            published_at: config.published_at,
            commit: config.commit,
            downloads: config.downloads,
            like_percentage: config.like_percentage,
            votes: config.votes,
            size: meta.len(),
            sha256,
            sync,
            data_key,
            data_release,
            data_signature,
            restricted: false,
            signature: read_signature(path).await?,
        },
        policy,
    ))
}

/// Optional `README.md` for a signed addon (`<dir>/<id>/README.md` or `<dir>/<id>.md`),
/// read into `long_description` when `<id>.kdl` does not set `long-description`.
async fn read_addon_readme(state: &AppState, id: &str) -> anyhow::Result<Option<String>> {
    const MAX_README_BYTES: u64 = 512 * 1024;
    if let Ok(path) = check_no_symlinks_under(&files_dir(state, id), "README.md").await {
        if let Ok(Some(text)) = read_bounded_text(&path, MAX_README_BYTES, "README.md").await {
            if !text.trim().is_empty() {
                return Ok(Some(text));
            }
        }
    }
    let flat = state.dir.join(format!("{id}.md"));
    if let Ok(Some(text)) = read_bounded_text(&flat, MAX_README_BYTES, "README.md").await {
        if !text.trim().is_empty() {
            return Ok(Some(text));
        }
    }
    Ok(None)
}

/// MIME type for a supported server-hosted icon extension.
fn icon_content_type(path: &Path) -> Option<&'static str> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "webp" => Some("image/webp"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        _ => None,
    }
}

async fn validate_icon_file(path: &Path) -> Option<&'static str> {
    let mime = icon_content_type(path)?;
    let meta = tokio::fs::symlink_metadata(path).await.ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ICON_BYTES {
        return None;
    }
    Some(mime)
}

/// Resolves a server-hosted icon file for `id` (rejecting symlinks and files
/// larger than [`MAX_ICON_BYTES`]).
///
/// Lookup order:
/// 1. Explicit relative path in `<id>.kdl` (e.g. `icon "assets/logo.png"`),
///    resolved inside `<dir>/<id>/`. External `https://` URLs are left for the
///    client to fetch directly.
/// 2. Standard drop-in icon inside `<dir>/<id>/icon.{png,webp,jpg,jpeg}`.
/// 3. Flat drop-in icon next to the zip: `<dir>/<id>.{png,webp,jpg,jpeg}`.
pub(crate) async fn resolve_addon_icon(
    state: &AppState,
    id: &str,
    configured: Option<&str>,
) -> Option<(PathBuf, &'static str)> {
    if let Some(raw) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            return None;
        }
        let rel = clean_rel_path(raw)?;
        let path = check_no_symlinks_under(&files_dir(state, id), &rel).await.ok()?;
        let mime = validate_icon_file(&path).await?;
        return Some((path, mime));
    }
    let sub = files_dir(state, id);
    for ext in ICON_EXTENSIONS {
        let rel = format!("icon.{ext}");
        if let Ok(path) = check_no_symlinks_under(&sub, &rel).await {
            if let Some(mime) = validate_icon_file(&path).await {
                return Some((path, mime));
            }
        }
    }
    for ext in ICON_EXTENSIONS {
        let flat = state.dir.join(format!("{id}.{ext}"));
        if let Some(mime) = validate_icon_file(&flat).await {
            return Some((flat, mime));
        }
    }
    None
}

async fn sha256_cached(state: &AppState, path: &Path, meta: &Metadata) -> anyhow::Result<String> {
    let stamp = FileStamp::of(meta);
    if let Some(c) = state.hashes.lock().unwrap().get(path) {
        if c.stamp == stamp {
            return Ok(c.sha256.clone());
        }
    }
    // Coalesce concurrent cache misses for the same path so a large file is only
    // hashed once even under a burst of simultaneous requests.
    let path_lock = {
        let mut locks = state.hash_locks.lock().await;
        if locks.len() > MAX_HASH_CACHE_ENTRIES {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        locks
            .entry(path.to_path_buf())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = path_lock.lock().await;
    if let Some(c) = state.hashes.lock().unwrap().get(path) {
        if c.stamp == stamp {
            return Ok(c.sha256.clone());
        }
    }
    let owned = path.to_path_buf();
    let sha256 = tokio::task::spawn_blocking(move || sha256_file(&owned)).await??;
    {
        let mut hashes = state.hashes.lock().unwrap();
        if hashes.len() >= MAX_HASH_CACHE_ENTRIES && !hashes.contains_key(path) {
            hashes.clear();
        }
        hashes.insert(
            path.to_path_buf(),
            CachedHash {
                stamp,
                sha256: sha256.clone(),
            },
        );
    }
    Ok(sha256)
}

fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
