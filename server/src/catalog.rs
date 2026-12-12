//! Addon directory scanning, metadata & signature loading, and hash/listing caches.

use std::{
    collections::{HashMap, HashSet},
    fs::Metadata,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};

use addon_shared::config::{
    parse_client_release_config, parse_config, parse_data_signature_file, Config, DataSignatureFile,
};
use addon_shared::{
    clean_rel_path, has_live_sync, icon_path, is_valid_id, parse_public_key, verify, verify_client_release_at,
    verify_data_at, AddonInfo, ClientRelease, ClientTarget, SyncFile,
};
use anyhow::Context;
use sha2::{Digest, Sha256};

use crate::{
    auth::{AccessPolicy, DiscordAuth},
    publish::PublishService,
    routes::ApiError,
    CLIENT_DIR, CLIENT_PUBLISHER_KEY_FILE, CLIENT_RELEASE_FILE, CLIENT_SIGNATURE_FILE, DATA_KEY_FILE, MAX_KDL_BYTES,
    MAX_SIG_BYTES, PUBLISHER_KEY_FILE,
};

pub(crate) const LIST_CACHE_TTL: Duration = Duration::from_secs(300);
const MAX_HASH_CACHE_ENTRIES: usize = 4_096;
pub(crate) const MAX_ICON_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const MAX_CACHED_ICON_ITEM_BYTES: u64 = 256 * 1024;
const MAX_ICON_CACHE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ICON_CACHE_ENTRIES: usize = 512;
pub(crate) const ICON_EXTENSIONS: &[&str] = &["png", "webp", "jpg", "jpeg"];

#[derive(Clone)]
enum VerifyFlight {
    Pending,
    Done(Option<Arc<CachedListing>>),
}

type ListingVerifySlot = Arc<Mutex<Option<(u64, tokio::sync::watch::Receiver<VerifyFlight>)>>>;

pub(crate) struct CachedPublicListing {
    pub(crate) json: axum::body::Bytes,
    pub(crate) gzip: Option<axum::body::Bytes>,
    pub(crate) etag: axum::http::HeaderValue,
}

pub(crate) struct CachedListing {
    pub(crate) built_at: Instant,
    /// Milliseconds elapsed since `built_at` when disk timestamps were last verified.
    pub(crate) verified_elapsed_ms: AtomicU64,
    pub(crate) dir_stamp: FileStamp,
    pub(crate) file_stamps: Arc<Vec<(PathBuf, FileStamp)>>,
    pub(crate) addons: Vec<(AddonInfo, AccessPolicy)>,
    /// Pre-serialized single-addon JSON + policy keyed by addon ID for fast `GET /api/addons/{id}`.
    pub(crate) by_id: HashMap<String, (axum::body::Bytes, AccessPolicy)>,
    /// Pre-serialized JSON (+ optional pre-compressed gzip) and ETag for the full catalog.
    pub(crate) public_json: Option<CachedPublicListing>,
    /// Per-visibility-bitmask cached `(json, gzip, etag)` for authenticated `GET /api/addons`
    /// responses so auth-enabled servers avoid re-serializing and dynamically gzipping every request.
    pub(crate) filtered_cache: std::sync::RwLock<HashMap<Vec<u64>, Arc<CachedPublicListing>>>,
}

#[derive(Clone)]
pub(crate) struct CachedServerIconEntry {
    pub(crate) bytes: Option<axum::body::Bytes>,
    pub(crate) content_type: &'static str,
    pub(crate) url_path: String,
    path: PathBuf,
    stamp: FileStamp,
}

#[derive(Clone)]
struct CachedServerIconSlot {
    entry: Option<CachedServerIconEntry>,
    verified_at: Instant,
}

#[derive(Clone)]
struct CachedSmallFileSlot {
    content: Option<(axum::body::Bytes, FileStamp)>,
    verified_at: Instant,
}

#[derive(Clone)]
pub(crate) struct CachedIcon {
    pub(crate) bytes: axum::body::Bytes,
    pub(crate) content_type: &'static str,
    pub(crate) policy: AccessPolicy,
    zip_path: PathBuf,
    zip_stamp: FileStamp,
    kdl_path: PathBuf,
    kdl_stamp: Option<FileStamp>,
    icon_path: PathBuf,
    icon_stamp: FileStamp,
    verified_at: Instant,
    last_access: u64,
}

#[derive(Default)]
struct IconCache {
    entries: HashMap<String, CachedIcon>,
    total_bytes: usize,
    seq: u64,
}

impl IconCache {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn remove(&mut self, id: &str) {
        if let Some(old) = self.entries.remove(id) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes.len());
        }
    }

    fn insert(&mut self, id: String, mut entry: CachedIcon) {
        let len = entry.bytes.len();
        if len > MAX_ICON_CACHE_BYTES {
            return;
        }
        self.remove(&id);
        while self.entries.len() >= MAX_ICON_CACHE_ENTRIES
            || self.total_bytes.saturating_add(len) > MAX_ICON_CACHE_BYTES
        {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_access)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.remove(&victim);
        }
        entry.last_access = self.next_seq();
        self.total_bytes += len;
        self.entries.insert(id, entry);
    }
}

/// Single-`Arc` shared server state so Axum's per-request `State` cloning performs 1 atomic
/// increment instead of cloning 14 separate `Arc` fields across 14 cache lines.
#[derive(Clone)]
pub(crate) struct AppState(Arc<AppStateInner>);

impl std::ops::Deref for AppState {
    type Target = AppStateInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(crate) struct AppStateInner {
    pub(crate) dir: Arc<PathBuf>,
    pub(crate) auth: Option<Arc<DiscordAuth>>,
    pub(crate) publish: Option<Arc<PublishService>>,
    pub(crate) metrics: Arc<crate::metrics::ServerMetrics>,
    pub(crate) metrics_token: Option<Arc<String>>,
    pub(crate) server_icon: Option<Arc<PathBuf>>,
    hashes: Arc<Mutex<HashMap<PathBuf, CachedHash>>>,
    hash_locks: Arc<tokio::sync::Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>>,
    warned: Arc<Mutex<HashSet<String>>>,
    pub(crate) listing_cache: std::sync::RwLock<Option<Arc<CachedListing>>>,
    pub(crate) listing_build: Arc<tokio::sync::Mutex<()>>,
    listing_gen: Arc<AtomicU64>,
    listing_verify: ListingVerifySlot,
    listing_verify_freshness: Duration,
    icon_cache: Mutex<IconCache>,
    server_icon_cache: std::sync::RwLock<Option<CachedServerIconSlot>>,
    small_file_cache: std::sync::RwLock<HashMap<PathBuf, CachedSmallFileSlot>>,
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
        Self::with_metrics(dir, auth, publish, Arc::default(), None)
    }

    pub(crate) fn with_metrics(
        dir: PathBuf,
        auth: Option<Arc<DiscordAuth>>,
        publish: Option<Arc<PublishService>>,
        metrics: Arc<crate::metrics::ServerMetrics>,
        metrics_token: Option<Arc<String>>,
    ) -> Self {
        Self::with_server_icon(dir, auth, publish, metrics, metrics_token, None)
    }

    pub(crate) fn with_server_icon(
        dir: PathBuf,
        auth: Option<Arc<DiscordAuth>>,
        publish: Option<Arc<PublishService>>,
        metrics: Arc<crate::metrics::ServerMetrics>,
        metrics_token: Option<Arc<String>>,
        server_icon: Option<PathBuf>,
    ) -> Self {
        AppState(Arc::new(AppStateInner {
            dir: Arc::new(dir),
            auth,
            publish,
            metrics,
            metrics_token,
            server_icon: server_icon.map(Arc::new),
            hashes: Arc::default(),
            hash_locks: Arc::default(),
            warned: Arc::default(),
            listing_cache: std::sync::RwLock::default(),
            listing_build: Arc::default(),
            listing_gen: Arc::new(AtomicU64::new(0)),
            listing_verify: Arc::default(),
            listing_verify_freshness: Duration::ZERO,
            icon_cache: Mutex::default(),
            server_icon_cache: std::sync::RwLock::default(),
            small_file_cache: std::sync::RwLock::default(),
        }))
    }

    pub(crate) fn with_listing_freshness(mut self, freshness: Duration) -> Self {
        Arc::get_mut(&mut self.0)
            .expect("with_listing_freshness called before cloning AppState")
            .listing_verify_freshness = freshness;
        self
    }

    fn warn_once(&self, key: String, message: impl FnOnce() -> String) {
        let mut warned = self.warned.lock().unwrap();
        if warned.len() > 10_000 {
            warned.clear();
        }
        if warned.insert(key) {
            eprintln!("{}", message());
        }
    }

    /// Atomically clears the cached catalog listing and invalidates any in-flight stat verification.
    pub(crate) fn clear_listing_cache(&self) {
        let mut verify = self.listing_verify.lock().unwrap();
        let mut cache = self.listing_cache.write().unwrap();
        *cache = None;
        *verify = None;
        self.icon_cache.lock().unwrap().clear();
        *self.server_icon_cache.write().unwrap() = None;
        self.small_file_cache.write().unwrap().clear();
        self.listing_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Returns a verified cached addon icon (zero disk I/O within `listing_verify_freshness`).
    pub(crate) async fn try_cached_icon(&self, id: &str) -> Option<(axum::body::Bytes, &'static str, AccessPolicy)> {
        let cached = {
            let mut guard = self.icon_cache.lock().unwrap();
            let seq = guard.next_seq();
            guard.entries.get_mut(id).map(|e| {
                e.last_access = seq;
                e.clone()
            })
        }?;
        if !self.listing_verify_freshness.is_zero() && cached.verified_at.elapsed() < self.listing_verify_freshness {
            return Some((cached.bytes, cached.content_type, cached.policy));
        }
        let zip_path = cached.zip_path.clone();
        let zip_stamp = cached.zip_stamp.clone();
        let kdl_path = cached.kdl_path.clone();
        let kdl_stamp = cached.kdl_stamp.clone();
        let icon_path = cached.icon_path.clone();
        let icon_stamp = cached.icon_stamp.clone();
        let still_valid = tokio::task::spawn_blocking(move || {
            let zip_ok = std::fs::symlink_metadata(&zip_path)
                .ok()
                .is_some_and(|m| !m.file_type().is_symlink() && m.is_file() && FileStamp::of(&m) == zip_stamp);
            if !zip_ok {
                return false;
            }
            let kdl_cur = std::fs::symlink_metadata(&kdl_path)
                .ok()
                .filter(|m| !m.file_type().is_symlink() && m.is_file())
                .map(|m| FileStamp::of(&m));
            if kdl_cur != kdl_stamp {
                return false;
            }
            std::fs::symlink_metadata(&icon_path)
                .ok()
                .is_some_and(|m| !m.file_type().is_symlink() && m.is_file() && FileStamp::of(&m) == icon_stamp)
        })
        .await
        .unwrap_or(false);
        if still_valid {
            let mut guard = self.icon_cache.lock().unwrap();
            if let Some(e) = guard.entries.get_mut(id) {
                e.verified_at = Instant::now();
            }
            Some((cached.bytes, cached.content_type, cached.policy))
        } else {
            self.icon_cache.lock().unwrap().remove(id);
            None
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn store_cached_icon(
        &self,
        id: String,
        bytes: axum::body::Bytes,
        content_type: &'static str,
        policy: AccessPolicy,
        zip_path: PathBuf,
        zip_stamp: FileStamp,
        kdl_path: PathBuf,
        kdl_stamp: Option<FileStamp>,
        icon_path: PathBuf,
        icon_stamp: FileStamp,
    ) {
        self.icon_cache.lock().unwrap().insert(
            id,
            CachedIcon {
                bytes,
                content_type,
                policy,
                zip_path,
                zip_stamp,
                kdl_path,
                kdl_stamp,
                icon_path,
                icon_stamp,
                verified_at: Instant::now(),
                last_access: 0,
            },
        );
    }

    /// Atomically installs a freshly built catalog listing and retires any older verification flight.
    pub(crate) fn store_listing_cache(&self, built: Arc<CachedListing>) {
        let mut verify = self.listing_verify.lock().unwrap();
        let mut cache = self.listing_cache.write().unwrap();
        *cache = Some(built);
        *verify = None;
        self.listing_gen.fetch_add(1, Ordering::AcqRel);
    }

    /// Clears the cached catalog listing and evicts any mutated file paths from the SHA-256 cache.
    pub(crate) fn invalidate_catalog_cache(&self, mutated_paths: &[PathBuf]) {
        if !mutated_paths.is_empty() {
            let mut hashes = self.hashes.lock().unwrap();
            for path in mutated_paths {
                hashes.remove(path);
            }
        }
        self.clear_listing_cache();
    }

    /// Clears both the catalog listing cache and all cached hashes under `prefix` (e.g. an addon's sync dir).
    pub(crate) fn invalidate_catalog_cache_with_prefix(&self, mutated_paths: &[PathBuf], dir_prefix: Option<&Path>) {
        {
            let mut hashes = self.hashes.lock().unwrap();
            for path in mutated_paths {
                hashes.remove(path);
            }
            if let Some(prefix) = dir_prefix {
                hashes.retain(|p, _| !p.starts_with(prefix));
            }
        }
        self.clear_listing_cache();
    }
}

#[derive(Clone)]
struct CachedHash {
    stamp: FileStamp,
    sha256: String,
}

/// Includes Unix inode/ctime so same-size, same-mtime replacements still invalidate caches.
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

struct VerifyFlightGuard {
    slot: ListingVerifySlot,
    flight_gen: u64,
    tx: Option<tokio::sync::watch::Sender<VerifyFlight>>,
}

impl VerifyFlightGuard {
    fn finish(mut self, result: Option<Arc<CachedListing>>) {
        {
            let mut slot = self.slot.lock().unwrap();
            if slot.as_ref().is_some_and(|(g, _)| *g == self.flight_gen) {
                *slot = None;
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(VerifyFlight::Done(result));
        }
    }
}

impl Drop for VerifyFlightGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let mut slot = self.slot.lock().unwrap();
                if slot.as_ref().is_some_and(|(g, _)| *g == self.flight_gen) {
                    *slot = None;
                }
            }
            let _ = tx.send(VerifyFlight::Done(None));
        }
    }
}

/// Validates the cached listing against disk timestamps, coalescing concurrent callers
/// into a single in-flight `spawn_blocking` stat pass and honoring `listing_verify_freshness`
/// so high-concurrency bursts (e.g. C10K) serve directly from RAM without flooding the blocking pool.
pub(crate) async fn try_cached_listing(state: &AppState) -> Option<Arc<CachedListing>> {
    // Fast path: if recently verified within `listing_verify_freshness`, skip disk statting altogether.
    if !state.listing_verify_freshness.is_zero() {
        let cached = state.listing_cache.read().unwrap().clone();
        if let Some(entry) = cached {
            let age = entry.built_at.elapsed();
            if age < LIST_CACHE_TTL {
                let verified_ms = entry.verified_elapsed_ms.load(Ordering::Acquire);
                let age_ms = age.as_millis().min(u64::MAX as u128) as u64;
                if age_ms.saturating_sub(verified_ms) < state.listing_verify_freshness.as_millis() as u64 {
                    return Some(entry);
                }
            }
        }
    }

    enum FlightRole {
        Follower(u64, tokio::sync::watch::Receiver<VerifyFlight>),
        Leader(u64, Arc<CachedListing>, tokio::sync::watch::Sender<VerifyFlight>),
        Miss,
    }

    let role = {
        let mut slot = state.listing_verify.lock().unwrap();
        if let Some((flight_gen, ref rx)) = *slot {
            FlightRole::Follower(flight_gen, rx.clone())
        } else {
            let gen_before = state.listing_gen.load(Ordering::Acquire);
            match state.listing_cache.read().unwrap().clone() {
                Some(entry) if entry.built_at.elapsed() < LIST_CACHE_TTL => {
                    let (tx, rx) = tokio::sync::watch::channel(VerifyFlight::Pending);
                    *slot = Some((gen_before, rx));
                    FlightRole::Leader(gen_before, entry, tx)
                }
                _ => FlightRole::Miss,
            }
        }
    };

    match role {
        FlightRole::Miss => None,
        FlightRole::Leader(gen_before, entry, tx) => {
            let guard = VerifyFlightGuard {
                slot: Arc::clone(&state.listing_verify),
                flight_gen: gen_before,
                tx: Some(tx),
            };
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
            let still_current = state.listing_gen.load(Ordering::Acquire) == gen_before;
            let result = if valid && still_current {
                let elapsed_ms = entry.built_at.elapsed().as_millis().min(u64::MAX as u128) as u64;
                entry.verified_elapsed_ms.store(elapsed_ms, Ordering::Release);
                Some(entry)
            } else {
                if !valid && still_current {
                    let mut verify = state.listing_verify.lock().unwrap();
                    let mut cache = state.listing_cache.write().unwrap();
                    if state.listing_gen.load(Ordering::Acquire) == gen_before {
                        *cache = None;
                        if verify.as_ref().is_some_and(|(g, _)| *g == gen_before) {
                            *verify = None;
                        }
                        state.listing_gen.fetch_add(1, Ordering::AcqRel);
                    }
                }
                None
            };
            guard.finish(result.clone());
            result
        }
        FlightRole::Follower(flight_gen, mut rx) => {
            if let Ok(state_ref) = rx.wait_for(|v| !matches!(v, VerifyFlight::Pending)).await {
                if state.listing_gen.load(Ordering::Acquire) == flight_gen {
                    if let VerifyFlight::Done(res) = &*state_ref {
                        return res.clone();
                    }
                }
            }
            None
        }
    }
}

pub(crate) async fn collect_listing_stamps(state: &AppState, addons: &[&AddonInfo]) -> Vec<(PathBuf, FileStamp)> {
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
        let mut out = Vec::new();
        for path in watched {
            if let Ok(meta) = std::fs::metadata(&path) {
                out.push((path, FileStamp::of(&meta)));
            }
        }
        out.shrink_to_fit();
        out
    })
    .await
    .unwrap_or_default()
}

async fn scan(state: &AppState) -> anyhow::Result<Vec<(PathBuf, anyhow::Result<AddonInfo>)>> {
    Ok(scan_with_policies(state)
        .await?
        .into_iter()
        .map(|(p, r)| (p, r.map(|(info, _)| info)))
        .collect())
}

type ScannedAddonEntry = (PathBuf, anyhow::Result<(AddonInfo, AccessPolicy)>);
type LoadedAddonEntry = (String, PathBuf, anyhow::Result<(AddonInfo, AccessPolicy)>);

pub(crate) async fn scan_with_policies(state: &AppState) -> anyhow::Result<Vec<ScannedAddonEntry>> {
    let st = state.clone();
    tokio::task::spawn_blocking(move || scan_with_policies_sync(&st))
        .await
        .context("addon directory scan task failed")?
}

fn scan_with_policies_sync(state: &AppState) -> anyhow::Result<Vec<ScannedAddonEntry>> {
    let dir = &*state.dir;
    let mut found: Vec<(PathBuf, anyhow::Result<(AddonInfo, AccessPolicy)>)> = Vec::new();
    let mut live_paths = HashSet::new();
    let mut root_entries: HashSet<String> = HashSet::new();
    let mut to_load: Vec<(String, PathBuf, Metadata)> = Vec::new();
    let entries = std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?;
    for entry in entries {
        let entry = entry.context("reading addon folder")?;
        let file_name = entry.file_name();
        if let Some(name_str) = file_name.to_str() {
            root_entries.insert(name_str.to_ascii_lowercase());
        }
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
                Err(anyhow::anyhow!(
                    "addon file names may only use letters, digits, '-', '_' and '.'"
                )),
            ));
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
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

    // Read optional server-wide `data.pub` once; defer any read error to live-sync addons that actually need it.
    let shared_data_key: Result<Option<String>, String> = if root_entries.contains(&DATA_KEY_FILE.to_ascii_lowercase())
    {
        match read_bounded_text_sync(&dir.join(DATA_KEY_FILE), MAX_SIG_BYTES, "data key") {
            Ok(opt) => Ok(opt
                .map(|t| t.trim().to_string())
                .filter(|t| parse_public_key(t).is_some())),
            Err(e) => Err(format!("{e:#}")),
        }
    } else {
        Ok(None)
    };

    // Snapshot cached hashes once so worker threads read lock-free and batch-insert misses afterward.
    let hash_snapshot: HashMap<PathBuf, CachedHash> = state.hashes.lock().unwrap().clone();
    let load_chunk = |chunk: &[(String, PathBuf, Metadata)]| {
        let mut buf = vec![0u8; 64 * 1024];
        let mut new_hashes: Vec<(PathBuf, CachedHash)> = Vec::new();
        let mut chunk_results: Vec<LoadedAddonEntry> = Vec::with_capacity(chunk.len());
        for (id, path, meta) in chunk {
            let res = load_info_with_policy_sync(
                state,
                id,
                path,
                meta,
                &root_entries,
                shared_data_key.as_ref().map(|opt| opt.as_deref()),
                &hash_snapshot,
                &mut new_hashes,
                &mut buf,
            );
            chunk_results.push((id.clone(), path.clone(), res));
        }
        (chunk_results, new_hashes)
    };

    let (loaded, all_new_hashes): (Vec<LoadedAddonEntry>, Vec<(PathBuf, CachedHash)>) = if to_load.len() >= 16 {
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
        let chunk_size = to_load.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = to_load
                .chunks(chunk_size)
                .map(|chunk| s.spawn(|| load_chunk(chunk)))
                .collect();
            let mut results = Vec::with_capacity(to_load.len());
            let mut hashes = Vec::new();
            for h in handles {
                let (r, nh) = h.join().expect("catalog scan worker panicked");
                results.extend(r);
                hashes.extend(nh);
            }
            (results, hashes)
        })
    } else {
        load_chunk(&to_load)
    };

    for (id, path, info_and_policy) in loaded {
        if let Ok((ref ok, _)) = info_and_policy {
            let sync_root = files_dir(state, &id);
            for s in &ok.sync {
                live_paths.insert(sync_root.join(&s.path));
            }
        }
        found.push((path, info_and_policy));
    }

    // Merge newly computed hashes and prune stale entries under a single lock.
    let client_dir = state.dir.join(CLIENT_DIR);
    if let Some(ref icon_path) = state.server_icon {
        live_paths.insert((**icon_path).clone());
    }
    for ext in ICON_EXTENSIONS {
        live_paths.insert(state.dir.join(format!("icon.{ext}")));
    }
    {
        let mut hashes = state.hashes.lock().unwrap();
        hashes.retain(|path, _| path.starts_with(&client_dir) || live_paths.contains(path));
        for (p, ch) in all_new_hashes {
            if hashes.len() >= MAX_HASH_CACHE_ENTRIES && !hashes.contains_key(&p) {
                let remove_n = (MAX_HASH_CACHE_ENTRIES / 4).max(1);
                let keys: Vec<PathBuf> = hashes.keys().take(remove_n).cloned().collect();
                for k in keys {
                    hashes.remove(&k);
                }
            }
            hashes.insert(p, ch);
        }
    }
    found.sort_by_cached_key(|(path, result)| match result {
        Ok((info, _)) => (false, info.name.to_lowercase(), info.id.clone()),
        Err(_) => (true, path.display().to_string(), String::new()),
    });
    Ok(found)
}

/// Scans `dir` for all `<id>.zip` addons and returns each path with its metadata or error.
pub async fn read_addons(dir: &Path) -> anyhow::Result<Vec<(PathBuf, anyhow::Result<AddonInfo>)>> {
    scan(&AppState::new(dir.to_path_buf())).await
}

/// Loads metadata for a single `<id>.zip` in `dir`, or `None` if absent.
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

fn read_bounded_text_with_stamp_sync(
    path: &Path,
    max_bytes: u64,
    what: &str,
) -> anyhow::Result<Option<(String, FileStamp)>> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(pm) = std::fs::symlink_metadata(parent) {
            if pm.file_type().is_symlink() {
                anyhow::bail!("refusing to follow symlink parent for {what} ({})", parent.display());
            }
        }
    }
    let meta = match std::fs::symlink_metadata(path) {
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
        anyhow::bail!("{what} ({}) is larger than {} bytes", path.display(), max_bytes);
    }
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("inspecting opened {}", path.display()))?;
    if !opened_meta.is_file() {
        anyhow::bail!("{what} ({}) is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            anyhow::bail!("{what} ({}) changed while opening", path.display());
        }
    }
    let stamp = FileStamp::of(&opened_meta);
    let mut bytes = Vec::with_capacity((opened_meta.len() as usize).min(max_bytes as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    if bytes.len() as u64 > max_bytes {
        anyhow::bail!(
            "{what} ({}) grew larger than {} bytes while reading",
            path.display(),
            max_bytes
        );
    }
    let text = String::from_utf8(bytes).with_context(|| format!("{what} ({}) is not valid UTF-8", path.display()))?;
    Ok(Some((text, stamp)))
}

fn read_bounded_text_sync(path: &Path, max_bytes: u64, what: &str) -> anyhow::Result<Option<String>> {
    Ok(read_bounded_text_with_stamp_sync(path, max_bytes, what)?.map(|(text, _)| text))
}

async fn read_bounded_text_with_stamp(
    path: &Path,
    max_bytes: u64,
    what: &str,
) -> anyhow::Result<Option<(String, FileStamp)>> {
    let path = path.to_path_buf();
    let what = what.to_string();
    tokio::task::spawn_blocking(move || read_bounded_text_with_stamp_sync(&path, max_bytes, &what))
        .await
        .context("bounded text read task failed")?
}

pub(crate) async fn read_bounded_text(path: &Path, max_bytes: u64, what: &str) -> anyhow::Result<Option<String>> {
    let path = path.to_path_buf();
    let what = what.to_string();
    tokio::task::spawn_blocking(move || read_bounded_text_sync(&path, max_bytes, &what))
        .await
        .context("bounded text read task failed")?
}

/// Resolves `rel` under `base`, rejecting symlinks along the path, and returns leaf metadata.
pub(crate) async fn check_no_symlinks_under_meta(base: &Path, rel: &str) -> anyhow::Result<(PathBuf, Metadata)> {
    let clean = clean_rel_path(rel).ok_or_else(|| anyhow::anyhow!("unsafe relative path {rel:?}"))?;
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
    let config = parse_client_release_config(&text).with_context(|| format!("in {}", config_path.display()))?;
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
        let (size, sha256) = sha256_cached(state, &file_path, &meta).await?;
        targets.push(ClientTarget {
            target: target.clone(),
            size,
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
    let key_path = if tokio::fs::metadata(&dedicated).await.is_ok_and(|m| m.is_file()) {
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
    if let Err(problem) = verify_client_release_at(release, &key, addon_shared::now_unix_secs()) {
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

pub(crate) async fn check_signatures(state: &AppState, addons: &[&AddonInfo]) {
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
    // Run Ed25519 verification on the blocking pool so catalog rebuilds never stall async workers.
    let owned_addons: Vec<AddonInfo> = addons.iter().map(|a| (*a).clone()).collect();
    let dir_display = state.dir.display().to_string();
    let key_path_display = key_path.display().to_string();
    let warnings = tokio::task::spawn_blocking(move || {
        let mut out: Vec<(String, String)> = Vec::new();
        let now_unix = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        for info in &owned_addons {
            if let Err(problem) = verify(info, &key) {
                let release = hex::encode(Sha256::digest(addon_shared::signing_payload(info)));
                out.push((
                    format!("{release} {:?} {problem:?}", info.signature),
                    format!(
                        "warning: addon {} is listed, but {problem} (checked against {key_path_display}); clients \
                         that require signed addons will refuse it. Sign it with: addon-server sign \
                         --key <secret key> --dir {dir_display} {}",
                        info.id, info.id
                    ),
                ));
            }
            if has_live_sync(info) {
                let data_err = match info.data_key.as_deref().and_then(parse_public_key) {
                    None => Some("missing data-key for live synced files".to_string()),
                    Some(dk) => verify_data_at(info, &dk, now_unix).err().map(|p| p.to_string()),
                };
                if let Some(problem) = data_err {
                    let digest = hex::encode(Sha256::digest(addon_shared::data_signing_payload(info)));
                    out.push((
                        format!("data:{digest} {:?} {problem}", info.data_signature),
                        format!(
                            "warning: addon {} live data is not validly signed ({problem}); \
                             sign it with: addon-server sign-data --key <data key> --dir {dir_display} {}",
                            info.id, info.id
                        ),
                    ));
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    for (warn_key, message) in warnings {
        state.warn_once(warn_key, || message);
    }
}

pub(crate) async fn find(state: &AppState, id: &str) -> Result<Option<(PathBuf, Metadata)>, ApiError> {
    if !is_valid_id(id) {
        return Ok(None);
    }
    let path = state.dir.join(format!("{id}.zip"));
    match tokio::fs::symlink_metadata(&path).await {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => Ok(Some((path, meta))),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::Error::from(e)
            .context(format!("reading {}", path.display()))
            .into()),
    }
}

pub(crate) fn addon_requires_auth(state: &AppState, policy: &AccessPolicy) -> bool {
    state
        .auth
        .as_ref()
        .is_some_and(|a| a.config().require_auth_all || policy.require_auth || !policy.require_roles.is_empty())
}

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

async fn read_signature(zip_path: &Path) -> anyhow::Result<Option<String>> {
    let sig_path = zip_path.with_extension("sig");
    Ok(read_bounded_text(&sig_path, MAX_SIG_BYTES, "addon signature")
        .await?
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty()))
}

async fn read_data_signature(zip_path: &Path) -> anyhow::Result<Option<DataSignatureFile>> {
    let sig_path = zip_path.with_extension("data.sig");
    let Some(text) = read_bounded_text(&sig_path, MAX_SIG_BYTES, "addon data signature").await? else {
        return Ok(None);
    };
    let parsed = parse_data_signature_file(&text).with_context(|| format!("in {}", sig_path.display()))?;
    Ok(Some(parsed))
}

async fn load_info(state: &AppState, id: &str, path: &Path, meta: &Metadata) -> anyhow::Result<AddonInfo> {
    Ok(load_info_with_policy(state, id, path, meta).await?.0)
}

#[allow(clippy::too_many_arguments)]
fn load_info_with_policy_sync(
    state: &AppState,
    id: &str,
    path: &Path,
    meta: &Metadata,
    root_entries: &HashSet<String>,
    shared_data_key: Result<Option<&str>, &String>,
    hash_snapshot: &HashMap<PathBuf, CachedHash>,
    new_hashes: &mut Vec<(PathBuf, CachedHash)>,
    hash_buf: &mut [u8],
) -> anyhow::Result<(AddonInfo, AccessPolicy)> {
    let id_lower = id.to_ascii_lowercase();
    let kdl_name_lower = format!("{id_lower}.kdl");
    let config_path = path.with_extension("kdl");
    let config_text = if root_entries.contains(&kdl_name_lower) {
        read_bounded_text_sync(&config_path, MAX_KDL_BYTES, "addon config")?.unwrap_or_default()
    } else {
        String::new()
    };
    let config = parse_config(&config_text, id).with_context(|| format!("in {}", config_path.display()))?;
    let policy = policy_of(&config);
    let (zip_size, sha256) = sha256_cached_sync(path, meta, hash_snapshot, new_hashes, hash_buf)?;

    let mut sync = Vec::with_capacity(config.sync.len());
    let sync_root = files_dir(state, id);
    let mut has_live = false;
    for entry in &config.sync {
        let file = &entry.path;
        let target = &entry.target;
        let file_path = check_no_symlinks_under_sync(&sync_root, file).with_context(|| {
            format!(
                "the config syncs {file}, but {} is invalid or missing",
                sync_root.join(file).display()
            )
        })?;
        let file_meta = std::fs::symlink_metadata(&file_path)
            .with_context(|| format!("the config syncs {file}, but {} is missing", file_path.display()))?;
        if file_meta.file_type().is_symlink() || !file_meta.is_file() {
            anyhow::bail!(
                "the config syncs {file}, but {} is not a regular file",
                file_path.display()
            );
        }
        if entry.live {
            has_live = true;
        }
        let (file_size, file_sha256) = sha256_cached_sync(&file_path, &file_meta, hash_snapshot, new_hashes, hash_buf)?;
        sync.push(SyncFile {
            path: file.clone(),
            target: target.clone(),
            size: file_size,
            sha256: file_sha256,
            live: entry.live,
        });
    }

    let data_key = if has_live {
        match config.data_key {
            Some(k) => Some(k),
            None => match shared_data_key {
                Ok(opt) => opt.map(str::to_string),
                Err(why) => anyhow::bail!("{why}"),
            },
        }
    } else {
        config.data_key
    };
    let (data_release, data_expires_at, data_signature) = if has_live {
        let data_sig_lower = format!("{id_lower}.data.sig");
        if root_entries.contains(&data_sig_lower) {
            let sig_path = path.with_extension("data.sig");
            match read_bounded_text_sync(&sig_path, MAX_SIG_BYTES, "addon data signature")? {
                Some(text) => {
                    let sig = parse_data_signature_file(&text).with_context(|| format!("in {}", sig_path.display()))?;
                    (Some(sig.release), sig.expires_at, Some(sig.signature))
                }
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        }
    } else {
        (None, None, None)
    };

    let has_subdir = root_entries.contains(&id_lower);
    let long_description = match config.long_description {
        Some(text) => text,
        None => {
            const MAX_README_BYTES: u64 = 512 * 1024;
            let mut readme = None;
            if has_subdir {
                if let Ok(rp) = check_no_symlinks_under_sync(&sync_root, "README.md") {
                    if let Ok(Some(text)) = read_bounded_text_sync(&rp, MAX_README_BYTES, "README.md") {
                        if !text.trim().is_empty() {
                            readme = Some(text);
                        }
                    }
                }
            }
            if readme.is_none() {
                let md_lower = format!("{id_lower}.md");
                if root_entries.contains(&md_lower) {
                    let flat = state.dir.join(format!("{id}.md"));
                    if let Ok(Some(text)) = read_bounded_text_sync(&flat, MAX_README_BYTES, "README.md") {
                        if !text.trim().is_empty() {
                            readme = Some(text);
                        }
                    }
                }
            }
            readme.unwrap_or_default()
        }
    };

    let icon = if resolve_addon_icon_fast_sync(state, id, &id_lower, config.icon.as_deref(), has_subdir, root_entries)
        .is_some()
    {
        Some(icon_path(id))
    } else {
        config.icon.filter(|raw| {
            let trimmed = raw.trim();
            let lower = trimmed.to_ascii_lowercase();
            lower.starts_with("https://") || lower.starts_with("http://")
        })
    };

    let sig_lower = format!("{id_lower}.sig");
    let signature = if root_entries.contains(&sig_lower) {
        read_bounded_text_sync(&path.with_extension("sig"), MAX_SIG_BYTES, "addon signature")?
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    } else {
        None
    };

    Ok((
        AddonInfo {
            id: id.to_string(),
            name: config.name.unwrap_or_else(|| id.to_string()),
            alias: config.alias.unwrap_or_default(),
            version: config.version.unwrap_or_else(|| sha256[..8].to_string()),
            release: config.release,
            description: config.description.unwrap_or_default(),
            long_description,
            release_notes: config.release_notes,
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
            size: zip_size,
            sha256,
            sync,
            data_key,
            min_data_release: config.min_data_release,
            data_release,
            data_expires_at,
            data_signature,
            restricted: addon_requires_auth(state, &policy),
            signature,
        },
        policy,
    ))
}

fn resolve_addon_icon_fast_sync(
    state: &AppState,
    id: &str,
    id_lower: &str,
    configured: Option<&str>,
    has_subdir: bool,
    root_entries: &HashSet<String>,
) -> Option<(PathBuf, Metadata, &'static str)> {
    let configured = configured.map(str::trim).filter(|s| !s.is_empty());
    if let Some(raw) = configured {
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            return None;
        }
        if !has_subdir {
            return None;
        }
        let rel = clean_rel_path(raw)?;
        let path = check_no_symlinks_under_sync(&files_dir(state, id), &rel).ok()?;
        let (meta, mime) = validate_icon_file_sync(&path)?;
        return Some((path, meta, mime));
    }
    if has_subdir {
        let sub = files_dir(state, id);
        for ext in ICON_EXTENSIONS {
            let rel = format!("icon.{ext}");
            if let Ok(path) = check_no_symlinks_under_sync(&sub, &rel) {
                if let Some((meta, mime)) = validate_icon_file_sync(&path) {
                    return Some((path, meta, mime));
                }
            }
        }
    }
    if !id.eq_ignore_ascii_case("icon") {
        for ext in ICON_EXTENSIONS {
            let flat_lower = format!("{id_lower}.{ext}");
            if root_entries.contains(&flat_lower) {
                let flat = state.dir.join(format!("{id}.{ext}"));
                if let Some((meta, mime)) = validate_icon_file_sync(&flat) {
                    return Some((flat, meta, mime));
                }
            }
        }
    }
    None
}

fn sha256_cached_sync(
    path: &Path,
    meta: &Metadata,
    hash_snapshot: &HashMap<PathBuf, CachedHash>,
    new_hashes: &mut Vec<(PathBuf, CachedHash)>,
    buf: &mut [u8],
) -> anyhow::Result<(u64, String)> {
    let stamp = FileStamp::of(meta);
    if let Some(c) = hash_snapshot.get(path) {
        if c.stamp == stamp {
            return Ok((c.stamp.size, c.sha256.clone()));
        }
    }
    let (actual_stamp, sha256) = sha256_file_with_stamp_buf(path, buf)?;
    let size = actual_stamp.size;
    new_hashes.push((
        path.to_path_buf(),
        CachedHash {
            stamp: actual_stamp,
            sha256: sha256.clone(),
        },
    ));
    Ok((size, sha256))
}

pub(crate) async fn load_info_with_policy(
    state: &AppState,
    id: &str,
    path: &Path,
    meta: &Metadata,
) -> anyhow::Result<(AddonInfo, AccessPolicy)> {
    let config = read_config(path, id).await?;
    let policy = policy_of(&config);
    let (zip_size, sha256) = sha256_cached(state, path, meta).await?;
    let mut sync = Vec::new();
    let sync_root = files_dir(state, id);
    let mut has_live = false;
    for entry in &config.sync {
        let file = &entry.path;
        let target = &entry.target;
        let file_path = check_no_symlinks_under(&sync_root, file).await.with_context(|| {
            format!(
                "the config syncs {file}, but {} is invalid or missing",
                sync_root.join(file).display()
            )
        })?;
        let file_meta = tokio::fs::symlink_metadata(&file_path)
            .await
            .with_context(|| format!("the config syncs {file}, but {} is missing", file_path.display()))?;
        if file_meta.file_type().is_symlink() || !file_meta.is_file() {
            anyhow::bail!(
                "the config syncs {file}, but {} is not a regular file",
                file_path.display()
            );
        }
        if entry.live {
            has_live = true;
        }
        let (file_size, file_sha256) = sha256_cached(state, &file_path, &file_meta).await?;
        sync.push(SyncFile {
            path: file.clone(),
            target: target.clone(),
            size: file_size,
            sha256: file_sha256,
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
    let (data_release, data_expires_at, data_signature) = if has_live {
        match read_data_signature(path).await? {
            Some(sig) => (Some(sig.release), sig.expires_at, Some(sig.signature)),
            None => (None, None, None),
        }
    } else {
        (None, None, None)
    };
    let long_description = match config.long_description {
        Some(text) => text,
        None => read_addon_readme(state, id).await?.unwrap_or_default(),
    };
    let icon = if resolve_addon_icon(state, id, config.icon.as_deref()).await.is_some() {
        Some(icon_path(id))
    } else {
        config.icon.filter(|raw| {
            let trimmed = raw.trim();
            let lower = trimmed.to_ascii_lowercase();
            lower.starts_with("https://") || lower.starts_with("http://")
        })
    };
    Ok((
        AddonInfo {
            id: id.to_string(),
            name: config.name.unwrap_or_else(|| id.to_string()),
            alias: config.alias.unwrap_or_default(),
            version: config.version.unwrap_or_else(|| sha256[..8].to_string()),
            release: config.release,
            description: config.description.unwrap_or_default(),
            long_description,
            release_notes: config.release_notes,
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
            size: zip_size,
            sha256,
            sync,
            data_key,
            min_data_release: config.min_data_release,
            data_release,
            data_expires_at,
            data_signature,
            restricted: addon_requires_auth(state, &policy),
            signature: read_signature(path).await?,
        },
        policy,
    ))
}

fn check_no_symlinks_under_sync(base: &Path, rel: &str) -> anyhow::Result<PathBuf> {
    let clean = clean_rel_path(rel).ok_or_else(|| anyhow::anyhow!("unsafe relative path {rel:?}"))?;
    let base_meta = std::fs::symlink_metadata(base).with_context(|| format!("inspecting {}", base.display()))?;
    if base_meta.file_type().is_symlink() {
        anyhow::bail!("refusing to follow symlink folder {}", base.display());
    }
    if !base_meta.is_dir() {
        anyhow::bail!("{} is not a directory", base.display());
    }
    let mut cur = base.to_path_buf();
    let parts: Vec<&str> = clean.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = std::fs::symlink_metadata(&cur).with_context(|| format!("inspecting {}", cur.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("refusing to follow symlink {}", cur.display());
        }
        if idx + 1 == parts.len() {
            if !meta.is_file() {
                anyhow::bail!("{} is not a regular file", cur.display());
            }
        } else if !meta.is_dir() {
            anyhow::bail!("{} is not a directory", cur.display());
        }
    }
    Ok(cur)
}

async fn read_addon_readme(state: &AppState, id: &str) -> anyhow::Result<Option<String>> {
    const MAX_README_BYTES: u64 = 512 * 1024;
    let sub = files_dir(state, id);
    let flat = state.dir.join(format!("{id}.md"));
    tokio::task::spawn_blocking(move || {
        if let Ok(path) = check_no_symlinks_under_sync(&sub, "README.md") {
            if let Ok(Some(text)) = read_bounded_text_sync(&path, MAX_README_BYTES, "README.md") {
                if !text.trim().is_empty() {
                    return Ok(Some(text));
                }
            }
        }
        if let Ok(Some(text)) = read_bounded_text_sync(&flat, MAX_README_BYTES, "README.md") {
            if !text.trim().is_empty() {
                return Ok(Some(text));
            }
        }
        Ok(None)
    })
    .await
    .context("readme read task failed")?
}

fn icon_ext_and_mime(path: &Path) -> Option<(&'static str, &'static str)> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "png" => Some(("png", "image/png")),
        "webp" => Some(("webp", "image/webp")),
        "jpg" => Some(("jpg", "image/jpeg")),
        "jpeg" => Some(("jpeg", "image/jpeg")),
        _ => None,
    }
}

fn open_verified_regular_file_sync(
    path: &Path,
    expected_meta: &Metadata,
) -> std::io::Result<Option<(std::fs::File, Metadata)>> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (expected_meta.dev(), expected_meta.ino()) {
            return Ok(None);
        }
    }
    #[cfg(not(unix))]
    let _ = expected_meta;
    Ok(Some((file, opened_meta)))
}

/// Opens `path` and verifies it is still the same regular file described by `expected_meta`.
pub(crate) async fn open_verified_regular_file(
    path: &Path,
    expected_meta: &Metadata,
) -> std::io::Result<Option<(tokio::fs::File, Metadata)>> {
    let path = path.to_path_buf();
    let expected_meta = expected_meta.clone();
    tokio::task::spawn_blocking(move || {
        open_verified_regular_file_sync(&path, &expected_meta)
            .map(|opt| opt.map(|(f, m)| (tokio::fs::File::from_std(f), m)))
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Validates `id`, checks `<dir>/<id>.zip` is a regular non-symlink, and opens + verifies it
/// in a single blocking pool call (used by unauthenticated addon ZIP downloads).
pub(crate) async fn open_verified_addon_zip(
    state: &AppState,
    id: &str,
) -> std::io::Result<Option<(tokio::fs::File, Metadata)>> {
    if !is_valid_id(id) {
        return Ok(None);
    }
    let path = state.dir.join(format!("{id}.zip"));
    tokio::task::spawn_blocking(move || {
        let expected_meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => meta,
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        open_verified_regular_file_sync(&path, &expected_meta)
            .map(|opt| opt.map(|(f, m)| (tokio::fs::File::from_std(f), m)))
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Opens a regular non-symlink icon file, checks size + image magic bytes, and rewinds to byte 0.
pub(crate) async fn open_verified_icon_file(
    path: &Path,
    expected_meta: &Metadata,
) -> std::io::Result<Option<(tokio::fs::File, Metadata)>> {
    use std::io::{Read, Seek};
    let Some((ext, _)) = icon_ext_and_mime(path) else {
        return Ok(None);
    };
    let path = path.to_path_buf();
    let expected_meta = expected_meta.clone();
    tokio::task::spawn_blocking(move || {
        let Some((mut file, opened_meta)) = open_verified_regular_file_sync(&path, &expected_meta)? else {
            return Ok(None);
        };
        let len = opened_meta.len();
        if len == 0 || len > MAX_ICON_BYTES {
            return Ok(None);
        }
        let mut header = [0u8; 12];
        let mut read_total = 0usize;
        while read_total < header.len() {
            let n = file.read(&mut header[read_total..])?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        if !addon_shared::has_valid_image_magic(ext, &header[..read_total]) {
            return Ok(None);
        }
        file.seek(std::io::SeekFrom::Start(0))?;
        Ok(Some((tokio::fs::File::from_std(file), opened_meta)))
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Synchronously validates a configured `--icon` path at server startup.
pub fn validate_server_icon_path(path: &Path) -> Result<(), String> {
    let Some((ext, _)) = icon_ext_and_mime(path) else {
        return Err(format!(
            "unsupported icon extension for {} (expected .png, .webp, .jpg, or .jpeg)",
            path.display()
        ));
    };
    let bytes =
        addon_shared::read_bounded_no_symlink(path, MAX_ICON_BYTES, "server icon").map_err(|e| format!("{e:#}"))?;
    if bytes.is_empty() {
        return Err(format!("server icon {} is empty", path.display()));
    }
    if !addon_shared::has_valid_image_magic(ext, &bytes) {
        return Err(format!(
            "server icon {} does not match {ext} image header bytes",
            path.display()
        ));
    }
    Ok(())
}

fn validate_icon_file_sync(path: &Path) -> Option<(Metadata, &'static str)> {
    let (ext, mime) = icon_ext_and_mime(path)?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > MAX_ICON_BYTES {
        return None;
    }
    let (mut file, opened_meta) = open_verified_regular_file_sync(path, &meta).ok()??;
    let len = opened_meta.len();
    if len == 0 || len > MAX_ICON_BYTES {
        return None;
    }
    let mut header = [0u8; 12];
    let mut read_total = 0usize;
    while read_total < header.len() {
        let n = file.read(&mut header[read_total..]).ok()?;
        if n == 0 {
            break;
        }
        read_total += n;
    }
    if !addon_shared::has_valid_image_magic(ext, &header[..read_total]) {
        return None;
    }
    Some((opened_meta, mime))
}

/// Resolves local icon: KDL relative path, `<id>/icon.<ext>`, then `<id>.<ext>` (external URLs return `None`).
pub(crate) async fn resolve_addon_icon(
    state: &AppState,
    id: &str,
    configured: Option<&str>,
) -> Option<(PathBuf, Metadata, &'static str)> {
    let configured = configured.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if let Some(ref raw) = configured {
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            return None;
        }
    }
    let sub = files_dir(state, id);
    let dir = (*state.dir).clone();
    let id = id.to_string();
    tokio::task::spawn_blocking(move || {
        if let Some(raw) = configured {
            let rel = clean_rel_path(&raw)?;
            let path = check_no_symlinks_under_sync(&sub, &rel).ok()?;
            let (meta, mime) = validate_icon_file_sync(&path)?;
            return Some((path, meta, mime));
        }
        for ext in ICON_EXTENSIONS {
            let rel = format!("icon.{ext}");
            if let Ok(path) = check_no_symlinks_under_sync(&sub, &rel) {
                if let Some((meta, mime)) = validate_icon_file_sync(&path) {
                    return Some((path, meta, mime));
                }
            }
        }
        if !id.eq_ignore_ascii_case("icon") {
            for ext in ICON_EXTENSIONS {
                let flat = dir.join(format!("{id}.{ext}"));
                if let Some((meta, mime)) = validate_icon_file_sync(&flat) {
                    return Some((flat, meta, mime));
                }
            }
        }
        None
    })
    .await
    .ok()?
}

/// Resolves the optional server emblem: configured `--icon` / `icon` file, or `<dir>/icon.<ext>`.
pub(crate) async fn resolve_server_icon(state: &AppState) -> Option<(PathBuf, Metadata, &'static str)> {
    let configured = state.server_icon.as_ref().map(|p| (**p).clone());
    let dir = (*state.dir).clone();
    tokio::task::spawn_blocking(move || {
        if let Some(path) = configured {
            let (meta, mime) = validate_icon_file_sync(&path)?;
            return Some((path, meta, mime));
        }
        for ext in ICON_EXTENSIONS {
            let candidate = dir.join(format!("icon.{ext}"));
            if let Some((meta, mime)) = validate_icon_file_sync(&candidate) {
                return Some((candidate, meta, mime));
            }
        }
        None
    })
    .await
    .ok()?
}

/// Returns a cached server emblem entry (zero disk I/O within `listing_verify_freshness`,
/// and single-stat stamp validation when stale).
pub(crate) async fn cached_server_icon(state: &AppState) -> Option<CachedServerIconEntry> {
    let slot_snapshot = state.server_icon_cache.read().unwrap().clone();
    if let Some(slot) = slot_snapshot {
        if !state.listing_verify_freshness.is_zero() && slot.verified_at.elapsed() < state.listing_verify_freshness {
            return slot.entry;
        }
        if let Some(ref existing) = slot.entry {
            let check_path = existing.path.clone();
            let expected_stamp = existing.stamp.clone();
            let still_valid = tokio::task::spawn_blocking(move || {
                std::fs::symlink_metadata(&check_path)
                    .ok()
                    .is_some_and(|m| !m.file_type().is_symlink() && m.is_file() && FileStamp::of(&m) == expected_stamp)
            })
            .await
            .unwrap_or(false);
            if still_valid {
                if let Some(ref mut s) = *state.server_icon_cache.write().unwrap() {
                    s.verified_at = Instant::now();
                }
                return slot.entry;
            }
        }
    }
    let resolved = resolve_server_icon(state).await;
    let entry = match resolved {
        Some((path, meta, content_type)) => {
            let mut stamp = FileStamp::of(&meta);
            let bytes = if meta.len() <= MAX_CACHED_ICON_ITEM_BYTES {
                let p = path.clone();
                let expected = meta.clone();
                let ext = icon_ext_and_mime(&p).map(|(e, _)| e);
                match tokio::task::spawn_blocking(move || -> Option<(axum::body::Bytes, FileStamp)> {
                    let ext = ext?;
                    let (file, opened_meta) = open_verified_regular_file_sync(&p, &expected).ok()??;
                    let len = opened_meta.len();
                    if len == 0 || len > MAX_CACHED_ICON_ITEM_BYTES {
                        return None;
                    }
                    let mut buf = Vec::with_capacity(len as usize);
                    file.take(MAX_CACHED_ICON_ITEM_BYTES.saturating_add(1))
                        .read_to_end(&mut buf)
                        .ok()?;
                    if buf.is_empty()
                        || buf.len() as u64 > MAX_CACHED_ICON_ITEM_BYTES
                        || !addon_shared::has_valid_image_magic(ext, &buf)
                    {
                        return None;
                    }
                    Some((axum::body::Bytes::from(buf), FileStamp::of(&opened_meta)))
                })
                .await
                .ok()
                .flatten()
                {
                    Some((b, opened_stamp)) => {
                        stamp = opened_stamp;
                        Some(b)
                    }
                    None => return None,
                }
            } else {
                None
            };
            let hash = if let Some(ref b) = bytes {
                hex::encode(Sha256::digest(b))
            } else {
                sha256_cached(state, &path, &meta).await.ok()?.1
            };
            let short = hash.get(..12).unwrap_or(&hash);
            let url_path = format!("{}?v={short}", addon_shared::SERVER_ICON_PATH);
            Some(CachedServerIconEntry {
                bytes,
                content_type,
                url_path,
                path,
                stamp,
            })
        }
        None => None,
    };
    *state.server_icon_cache.write().unwrap() = Some(CachedServerIconSlot {
        entry: entry.clone(),
        verified_at: Instant::now(),
    });
    entry
}

/// Returns `Some("/api/icon?v=<12-hex>")` when a valid server icon is available for serving.
pub(crate) async fn server_icon_url_path(state: &AppState) -> Option<String> {
    cached_server_icon(state).await.map(|e| e.url_path)
}

/// Cached reader for tiny static text files (e.g. `publisher.pub`, `data.pub`).
pub(crate) async fn read_cached_small_file(
    state: &AppState,
    path: PathBuf,
    max_bytes: u64,
    label: &'static str,
) -> Result<Option<axum::body::Bytes>, ApiError> {
    let slot_snapshot = state.small_file_cache.read().unwrap().get(&path).cloned();
    if let Some(slot) = slot_snapshot {
        if !state.listing_verify_freshness.is_zero() && slot.verified_at.elapsed() < state.listing_verify_freshness {
            return Ok(slot.content.map(|(b, _)| b));
        }
        let check_path = path.clone();
        let expected_stamp = slot.content.as_ref().map(|(_, s)| s.clone());
        let still_valid = tokio::task::spawn_blocking(move || match expected_stamp {
            Some(expected) => std::fs::symlink_metadata(&check_path)
                .ok()
                .is_some_and(|m| !m.file_type().is_symlink() && m.is_file() && FileStamp::of(&m) == expected),
            None => std::fs::symlink_metadata(&check_path)
                .err()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound),
        })
        .await
        .unwrap_or(false);
        if still_valid {
            if let Some(s) = state.small_file_cache.write().unwrap().get_mut(&path) {
                s.verified_at = Instant::now();
            }
            return Ok(slot.content.map(|(b, _)| b));
        }
    }
    let text_with_stamp = read_bounded_text_with_stamp(&path, max_bytes, label).await?;
    let content = text_with_stamp.map(|(t, s)| (axum::body::Bytes::from(t), s));
    let result = content.as_ref().map(|(b, _)| b.clone());
    let mut cache = state.small_file_cache.write().unwrap();
    if cache.len() >= 16 && !cache.contains_key(&path) {
        cache.clear();
    }
    cache.insert(
        path,
        CachedSmallFileSlot {
            content,
            verified_at: Instant::now(),
        },
    );
    Ok(result)
}

async fn sha256_cached(state: &AppState, path: &Path, meta: &Metadata) -> anyhow::Result<(u64, String)> {
    let stamp = FileStamp::of(meta);
    if let Some(c) = state.hashes.lock().unwrap().get(path) {
        if c.stamp == stamp {
            return Ok((c.stamp.size, c.sha256.clone()));
        }
    }
    // Coalesce concurrent cache misses so large files are hashed once.
    let path_lock = {
        let mut locks = state.hash_locks.lock().await;
        if locks.len() >= 64 {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            if locks.capacity() > 128 && locks.len() * 4 < locks.capacity() {
                locks.shrink_to(64);
            }
        }
        locks
            .entry(path.to_path_buf())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _guard = path_lock.lock().await;
    if let Some(c) = state.hashes.lock().unwrap().get(path) {
        if c.stamp == stamp {
            return Ok((c.stamp.size, c.sha256.clone()));
        }
    }
    let owned = path.to_path_buf();
    let (actual_stamp, sha256) = tokio::task::spawn_blocking(move || sha256_file_with_stamp(&owned)).await??;
    let size = actual_stamp.size;
    {
        let mut hashes = state.hashes.lock().unwrap();
        if hashes.len() >= MAX_HASH_CACHE_ENTRIES && !hashes.contains_key(path) {
            let remove_n = (MAX_HASH_CACHE_ENTRIES / 4).max(1);
            let keys: Vec<PathBuf> = hashes.keys().take(remove_n).cloned().collect();
            for k in keys {
                hashes.remove(&k);
            }
        }
        hashes.insert(
            path.to_path_buf(),
            CachedHash {
                stamp: actual_stamp,
                sha256: sha256.clone(),
            },
        );
    }
    Ok((size, sha256))
}

fn sha256_file_with_stamp(path: &Path) -> anyhow::Result<(FileStamp, String)> {
    let mut buf = vec![0u8; 64 * 1024];
    sha256_file_with_stamp_buf(path, &mut buf)
}

fn sha256_file_with_stamp_buf(path: &Path, buf: &mut [u8]) -> anyhow::Result<(FileStamp, String)> {
    let link_meta = std::fs::symlink_metadata(path).with_context(|| format!("inspecting {}", path.display()))?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        anyhow::bail!("refusing to hash symlink or non-file {}", path.display());
    }
    let mut file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let meta = file.metadata().with_context(|| format!("stating {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (link_meta.dev(), link_meta.ino()) {
            anyhow::bail!("{} changed while opening", path.display());
        }
    }
    let stamp = FileStamp::of(&meta);
    let mut hasher = Sha256::new();
    loop {
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((stamp, hex::encode(hasher.finalize())))
}
