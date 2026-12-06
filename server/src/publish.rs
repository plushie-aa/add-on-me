//! Per-server addon publishing, Ed25519 author key registration, and moderator review queue.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use addon_shared::{
    clean_rel_path,
    config::{Config, SyncConfigEntry},
    format_public_key, format_utc_timestamp_secs, is_safe_live_data_path, is_valid_discord_snowflake, is_valid_id,
    kdl_quote, main_lua, parse_public_key,
    publish::{
        verify_addon_manage_action, verify_collaborator_action, verify_key_registration, verify_submit,
        verify_sync_file_remove, verify_sync_file_upsert, AddonHistoryEntry, AddonHistoryResponse,
        AddonManageResponse, CollaboratorActionRequest, CollaboratorActionResponse, CollaboratorInfo,
        CollaboratorRequestInfo, KeyChallengeResponse, PublishStatus, PublishSubmitRequest, PublishSubmitResponse,
        PublishSyncFileRemoveRequest, PublishSyncFileUpsertRequest, PublishedAddonSummary, PublishedSyncFileSummary,
        RegisterKeyRequest, RegisterKeyResponse, ReviewDecisionRequest, ReviewDecisionResponse, RollbackAddonRequest,
        SubmissionFileEntry, SubmissionFilesResponse, SubmissionSummary, TransferOwnerRequest, UnpublishAddonRequest,
        MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_SYNC_FILE_BYTES, MAX_PUBLISH_ZIP_BYTES, PUBLISH_TIMESTAMP_WINDOW_SECS,
    },
};
use anyhow::{bail, Context};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, Semaphore};
use zip::ZipArchive;

use crate::{
    auth::{DiscordAuth, VerifiedMember},
    catalog::{AppState, ICON_EXTENSIONS},
    metrics::PublishMetricsSnapshot,
    publish_db::{DbTx, PublishDb},
    signing::{
        set_top_level_kdl_node, set_top_level_kdl_sync_block, sign_addons_with_options, sign_data_addons, SignOptions,
    },
};

const MAX_SYNC_FILES_PER_ADDON: usize = 32;

const MAX_CHALLENGES: usize = 512;
const MAX_CHALLENGES_PER_USER: usize = 5;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const MAX_REPLAY_ENTRIES: usize = 4_096;
const MAX_ZIP_ENTRIES: usize = 20_000;
const MAX_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TOTAL_LUA_BYTES: u64 = 32 * 1024 * 1024;
const MAX_LUA_SCRIPTS: usize = 512;
const MAX_CONCURRENT_SUBMITS: usize = 4;
const MAX_SUBMISSIONS_HISTORY: usize = 500;
const MAX_COLLAB_HISTORY: usize = 500;
const MAX_PENDING_SUBMISSIONS_PER_USER: usize = 5;
const MAX_PENDING_SUBMISSIONS_TOTAL: usize = 100;
const MAX_COLLABORATORS_PER_ADDON: usize = 25;
const MAX_PENDING_COLLAB_PER_OWNER: usize = 25;
const MAX_DESCRIPTION_CHARS: usize = 500;
const MAX_LONG_DESCRIPTION_BYTES: usize = 16 * 1024;
const MAX_AUTHOR_CHARS: usize = 100;
const MAX_RATE_BUCKETS: usize = 4_096;
const MAX_HISTORY_PER_ADDON: usize = 5;
const MAX_INSPECT_FILE_PREVIEW_BYTES: usize = 64 * 1024;
const MAX_INSPECT_TOTAL_PREVIEW_BYTES: usize = 512 * 1024;

/// Storage/count quotas and pending-review expiration TTL for per-server publishing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishQuotas {
    /// Maximum published addons owned by a single Discord account (0 = unlimited).
    pub max_addons_per_user: usize,
    /// Maximum total published addons managed on this server (0 = unlimited).
    pub max_total_addons: usize,
    /// Maximum combined live + staged zip bytes per Discord account (0 = unlimited).
    pub max_user_storage_bytes: u64,
    /// Maximum combined catalog + staged + history bytes server-wide (0 = unlimited).
    pub max_total_storage_bytes: u64,
    /// Pending submissions older than this duration are automatically expired and deleted.
    pub pending_ttl: Duration,
}

impl Default for PublishQuotas {
    fn default() -> Self {
        PublishQuotas {
            max_addons_per_user: 20,
            max_total_addons: 500,
            max_user_storage_bytes: 256 * 1024 * 1024,
            max_total_storage_bytes: 4 * 1024 * 1024 * 1024,
            pending_ttl: Duration::from_secs(14 * 86_400),
        }
    }
}

/// Configuration for per-server addon publishing.
#[derive(Clone)]
pub struct PublishConfig {
    pub signing_key: SigningKey,
    /// Optional dedicated Ed25519 key for `live=#true` synced files (defaults to `signing_key`).
    pub data_signing_key: Option<SigningKey>,
    pub reviewer_roles: Vec<String>,
    /// Role IDs allowed to submit (empty = any guild member).
    pub allowed_roles: Vec<String>,
    /// Require moderator review for updates as well as new addons.
    pub review_updates: bool,
    pub state_dir: PathBuf,
}

impl std::fmt::Debug for PublishConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishConfig")
            .field(
                "public_key",
                &addon_shared::format_public_key(&self.signing_key.verifying_key()),
            )
            .field(
                "data_public_key",
                &self
                    .data_signing_key
                    .as_ref()
                    .map(|k| addon_shared::format_public_key(&k.verifying_key())),
            )
            .field("reviewer_roles", &self.reviewer_roles)
            .field("allowed_roles", &self.allowed_roles)
            .field("review_updates", &self.review_updates)
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl PublishConfig {
    pub fn effective_data_signing_key(&self) -> &SigningKey {
        self.data_signing_key.as_ref().unwrap_or(&self.signing_key)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for r in &self.reviewer_roles {
            if !is_valid_discord_snowflake(r) {
                bail!("publish reviewer role ID {r:?} must be a 15-22 digit Discord snowflake");
            }
        }
        for r in &self.allowed_roles {
            if !is_valid_discord_snowflake(r) {
                bail!("publish allowed role ID {r:?} must be a 15-22 digit Discord snowflake");
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct PublishError {
    pub status: StatusCode,
    pub message: String,
}

impl PublishError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        PublishError {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
        }
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        PublishError {
            status: StatusCode::FORBIDDEN,
            message: msg.into(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        PublishError {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
        }
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        PublishError {
            status: StatusCode::CONFLICT,
            message: msg.into(),
        }
    }

    pub fn too_many_requests(msg: impl Into<String>) -> Self {
        PublishError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg.into(),
        }
    }

    pub fn service_unavailable(msg: impl Into<String>) -> Self {
        PublishError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: msg.into(),
        }
    }

    pub fn internal(err: anyhow::Error) -> Self {
        eprintln!("publish error: {err:#}");
        PublishError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal publishing error".into(),
        }
    }
}

struct PendingChallenge {
    user_id: String,
    nonce: String,
    created_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RegisteredAuthorKey {
    pub(crate) public_key: String,
    pub(crate) username: String,
    pub(crate) registered_at: String,
    /// Set when a key was rotated without proving possession of the previous key; forces
    /// moderator review on the user's next submission even when `review_updates` is false.
    #[serde(default)]
    pub(crate) force_review_next: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PublishedAddonRecord {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) release: u64,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) long_description: String,
    #[serde(default)]
    pub(crate) release_notes: String,
    #[serde(default)]
    pub(crate) author: String,
    #[serde(default)]
    pub(crate) repo: String,
    #[serde(default)]
    pub(crate) branch: String,
    #[serde(default)]
    pub(crate) tags: Vec<String>,
    #[serde(default)]
    pub(crate) dependencies: Vec<String>,
    #[serde(default)]
    pub(crate) keywords: Vec<String>,
    #[serde(default)]
    pub(crate) library: bool,
    #[serde(default)]
    pub(crate) kofi: Option<String>,
    pub(crate) owner_id: String,
    pub(crate) owner_name: String,
    #[serde(default)]
    pub(crate) collaborators: Vec<CollaboratorInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredSubmission {
    pub(crate) submission_id: String,
    pub(crate) addon_id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) path: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) long_description: String,
    #[serde(default)]
    pub(crate) author: String,
    #[serde(default)]
    pub(crate) repo: String,
    #[serde(default)]
    pub(crate) branch: String,
    #[serde(default)]
    pub(crate) tags: Vec<String>,
    #[serde(default)]
    pub(crate) dependencies: Vec<String>,
    #[serde(default)]
    pub(crate) keywords: Vec<String>,
    #[serde(default)]
    pub(crate) library: bool,
    #[serde(default)]
    pub(crate) kofi: Option<String>,
    #[serde(default)]
    pub(crate) notes: String,
    pub(crate) submitter_id: String,
    pub(crate) submitter_name: String,
    pub(crate) is_update: bool,
    pub(crate) status: String,
    pub(crate) zip_size: u64,
    pub(crate) zip_sha256: String,
    #[serde(default)]
    pub(crate) icon_ext: Option<String>,
    #[serde(default)]
    pub(crate) lua_warnings: Vec<String>,
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) review_note: String,
}

impl StoredSubmission {
    fn to_summary(&self) -> SubmissionSummary {
        SubmissionSummary {
            submission_id: self.submission_id.clone(),
            addon_id: self.addon_id.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            path: self.path.clone(),
            description: self.description.clone(),
            author: self.author.clone(),
            repo: self.repo.clone(),
            tags: self.tags.clone(),
            notes: self.notes.clone(),
            submitter_id: self.submitter_id.clone(),
            submitter_name: self.submitter_name.clone(),
            is_update: self.is_update,
            status: self.status.clone(),
            zip_size: self.zip_size,
            zip_sha256: self.zip_sha256.clone(),
            lua_warnings: self.lua_warnings.clone(),
            created_at: self.created_at.clone(),
            review_note: self.review_note.clone(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PersistedState {
    #[serde(default)]
    pub(crate) keys: BTreeMap<String, RegisteredAuthorKey>,
    #[serde(default)]
    pub(crate) addons: BTreeMap<String, PublishedAddonRecord>,
    #[serde(default)]
    pub(crate) submissions: Vec<StoredSubmission>,
    #[serde(default)]
    pub(crate) collaborator_requests: Vec<CollaboratorRequestInfo>,
    /// Replay cache persisted across restarts (`user_id:sig_hex -> unix_secs`).
    #[serde(default)]
    pub(crate) recent_sigs: BTreeMap<String, i64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AuditEntry {
    pub(crate) timestamp: String,
    pub(crate) action: &'static str,
    pub(crate) actor_id: String,
    pub(crate) actor_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) addon_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) target_id: Option<String>,
    pub(crate) outcome: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) detail: String,
}

pub struct PublishService {
    config: PublishConfig,
    quotas: PublishQuotas,
    /// SQLite WAL backing store (`state_dir/publish.db`).
    db: Arc<PublishDb>,
    /// Serializes state mutations, file writes, and counter-signing.
    write_lock: tokio::sync::Mutex<()>,
    /// In-memory mirror of SQLite state so read endpoints never block on disk I/O or writes.
    state: RwLock<PersistedState>,
    /// Caps concurrent CPU/memory-heavy base64 + zip + Lua validation work.
    submit_semaphore: Arc<Semaphore>,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    /// Maps `action:user_id` to expiration instants (`now + window`) so heterogeneous windows prune cleanly.
    rate_limits: Mutex<HashMap<String, Vec<Instant>>>,
    expired_submissions_total: AtomicU64,
}

impl PublishService {
    pub fn new(config: PublishConfig) -> anyhow::Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(config.state_dir.join("staged"))
            .with_context(|| format!("creating publish state dir {}", config.state_dir.display()))?;
        std::fs::create_dir_all(config.state_dir.join("history"))
            .with_context(|| format!("creating publish history dir {}", config.state_dir.display()))?;
        let db = Arc::new(PublishDb::open(&config.state_dir)?);
        let initial = db.load_all()?;
        sweep_orphaned_staged_files(&config.state_dir.join("staged"), &initial.submissions);
        Ok(PublishService {
            config,
            quotas: PublishQuotas::default(),
            db,
            write_lock: tokio::sync::Mutex::new(()),
            state: RwLock::new(initial),
            submit_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SUBMITS)),
            challenges: Mutex::default(),
            rate_limits: Mutex::default(),
            expired_submissions_total: AtomicU64::new(0),
        })
    }

    /// Configures per-user/global storage & count quotas and pending submission expiration TTL.
    pub fn with_quotas(mut self, quotas: PublishQuotas) -> Self {
        self.quotas = quotas;
        self
    }

    pub fn quotas(&self) -> &PublishQuotas {
        &self.quotas
    }

    fn check_user_rate_limit(
        &self,
        action: &str,
        user_id: &str,
        max_hits: usize,
        window: Duration,
    ) -> Result<(), PublishError> {
        let now = Instant::now();
        let mut map = self.rate_limits.lock().unwrap();
        if map.len() >= MAX_RATE_BUCKETS {
            map.retain(|_, expiries| {
                expiries.retain(|exp| now < *exp);
                !expiries.is_empty()
            });
            if map.len() >= MAX_RATE_BUCKETS {
                return Err(PublishError::too_many_requests(
                    "Server is handling too many publishing requests; please retry shortly.",
                ));
            }
        }
        let key = format!("{action}:{user_id}");
        let entry = map.entry(key).or_default();
        entry.retain(|exp| now < *exp);
        if entry.len() >= max_hits {
            return Err(PublishError::too_many_requests(
                "Too many publishing requests; please wait a few minutes and try again.",
            ));
        }
        entry.push(now + window);
        Ok(())
    }

    pub fn is_reviewer(&self, member: &VerifiedMember) -> bool {
        !self.config.reviewer_roles.is_empty()
            && member
                .roles
                .iter()
                .any(|r| self.config.reviewer_roles.contains(r))
    }

    fn check_can_submit(&self, member: &VerifiedMember) -> Result<(), PublishError> {
        if self.config.allowed_roles.is_empty()
            || self.is_reviewer(member)
            || member.roles.iter().any(|r| self.config.allowed_roles.contains(r))
        {
            Ok(())
        } else {
            Err(PublishError::forbidden(
                "Your Discord account does not have a role allowed to publish addons on this server.",
            ))
        }
    }

    fn audit_log_path(&self) -> PathBuf {
        self.config.state_dir.join("audit.jsonl")
    }

    fn staged_zip_path(&self, submission_id: &str) -> PathBuf {
        self.config
            .state_dir
            .join("staged")
            .join(format!("{submission_id}.zip"))
    }

    fn staged_icon_path(&self, submission_id: &str, ext: &str) -> PathBuf {
        self.config
            .state_dir
            .join("staged")
            .join(format!("{submission_id}.icon.{ext}"))
    }

    fn history_addon_dir(&self, addon_id: &str) -> PathBuf {
        self.config.state_dir.join("history").join(addon_id)
    }

    async fn snapshot_state(&self) -> PersistedState {
        self.state.read().await.clone()
    }

    /// Commits a targeted ACID SQLite WAL transaction on a blocking thread and updates the in-memory mirror.
    async fn commit_tx<F>(&self, state: PersistedState, tx_fn: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut DbTx<'_>) -> anyhow::Result<()> + Send + 'static,
    {
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || db.write_tx(tx_fn))
            .await
            .context("SQLite publish transaction task failed")??;
        *self.state.write().await = state;
        Ok(())
    }

    async fn append_audit_log(&self, entry: AuditEntry) {
        let path = self.audit_log_path();
        let db = Arc::clone(&self.db);
        let Ok(mut line) = serde_json::to_string(&entry) else {
            return;
        };
        line.push('\n');
        let res = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            db.insert_audit_entry(&entry)?;
            append_private_line(&path, line.as_bytes())?;
            Ok(())
        })
        .await;
        if let Err(e) = res {
            eprintln!("publish audit log join error: {e}");
        } else if let Ok(Err(e)) = res {
            eprintln!("publish audit log write error: {e:#}");
        }
    }

    /// Expires abandoned pending submissions older than `quotas.pending_ttl` and deletes their staged files.
    pub async fn sweep_expired_submissions(&self) -> usize {
        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let (expired_subs, cleanup_paths) = self.expire_stale_pending_in_state(&mut st);
        if expired_subs.is_empty() {
            return 0;
        }
        let count = expired_subs.len();
        let subs_for_db = expired_subs.clone();
        if let Err(e) = self
            .commit_tx(st, move |tx| {
                for sub in &subs_for_db {
                    tx.upsert_submission(sub)?;
                }
                Ok(())
            })
            .await
        {
            eprintln!("publish TTL sweep error: {e:#}");
            return 0;
        }
        self.expired_submissions_total
            .fetch_add(count as u64, Ordering::Relaxed);
        remove_files_best_effort(cleanup_paths).await;
        for sub in expired_subs {
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "submission_expired",
                actor_id: "system".into(),
                actor_name: "ttl-sweeper".into(),
                addon_id: Some(sub.addon_id),
                target_id: Some(sub.submission_id),
                outcome: "expired",
                detail: format!("ttl_secs={}", self.quotas.pending_ttl.as_secs()),
            })
            .await;
        }
        count
    }

    fn expire_stale_pending_in_state(&self, st: &mut PersistedState) -> (Vec<StoredSubmission>, Vec<PathBuf>) {
        let ttl_secs = self.quotas.pending_ttl.as_secs() as i64;
        if ttl_secs <= 0 {
            return (Vec::new(), Vec::new());
        }
        let cutoff = now_unix_secs().saturating_sub(ttl_secs);
        let mut expired = Vec::new();
        let mut paths = Vec::new();
        for sub in &mut st.submissions {
            if sub.status != "pending" {
                continue;
            }
            let created = addon_shared::parse_utc_timestamp_secs(&sub.created_at).unwrap_or(0);
            if created > 0 && created <= cutoff {
                sub.status = "expired".into();
                sub.review_note = "Expired: pending submission exceeded review TTL.".into();
                paths.push(self.staged_zip_path(&sub.submission_id));
                if let Some(ref ext) = sub.icon_ext {
                    paths.push(self.staged_icon_path(&sub.submission_id, ext));
                }
                expired.push(sub.clone());
            }
        }
        (expired, paths)
    }

    /// Collects live Prometheus metrics for publishing state and disk usage.
    pub async fn metrics_snapshot(&self) -> PublishMetricsSnapshot {
        let (addons_total, author_keys_total, pending_submissions, pending_collabs) = {
            let st = self.state.read().await;
            (
                st.addons.len() as u64,
                st.keys.len() as u64,
                st.submissions.iter().filter(|s| s.status == "pending").count() as u64,
                st.collaborator_requests
                    .iter()
                    .filter(|r| r.status == "pending")
                    .count() as u64,
            )
        };
        let staged_dir = self.config.state_dir.join("staged");
        let history_dir = self.config.state_dir.join("history");
        let (staged_bytes, history_bytes) = tokio::task::spawn_blocking(move || {
            (
                dir_total_bytes(&staged_dir, None),
                dir_total_bytes(&history_dir, None),
            )
        })
        .await
        .unwrap_or((0, 0));
        PublishMetricsSnapshot {
            addons_total,
            author_keys_total,
            pending_submissions,
            pending_collabs,
            staged_bytes,
            history_bytes,
            expired_submissions_total: self.expired_submissions_total.load(Ordering::Relaxed),
        }
    }

    fn check_timestamp_and_not_replayed(
        st: &PersistedState,
        user_id: &str,
        timestamp: i64,
        sig: &str,
    ) -> Result<String, PublishError> {
        let now = now_unix_secs();
        if now.abs_diff(timestamp) > PUBLISH_TIMESTAMP_WINDOW_SECS as u64 {
            return Err(PublishError::bad_request(
                "Signed request timestamp is too far from server clock (check your system clock and retry).",
            ));
        }
        let key = canonical_sig_key(user_id, sig)?;
        let cutoff = now.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2);
        if let Some(&seen_at) = st.recent_sigs.get(&key) {
            if seen_at >= cutoff {
                return Err(PublishError::conflict("This signed request was already processed."));
            }
        }
        Ok(key)
    }

    fn record_processed_sig(st: &mut PersistedState, sig_key: String) {
        let now = now_unix_secs();
        let cutoff = now.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2);
        st.recent_sigs.retain(|_, seen_at| *seen_at >= cutoff);
        if st.recent_sigs.len() >= MAX_REPLAY_ENTRIES {
            if let Some(oldest_key) = st
                .recent_sigs
                .iter()
                .min_by_key(|(_, seen_at)| *seen_at)
                .map(|(k, _)| k.clone())
            {
                st.recent_sigs.remove(&oldest_key);
            }
        }
        st.recent_sigs.insert(sig_key, now);
    }

    pub async fn status(&self, member: &VerifiedMember) -> Result<PublishStatus, PublishError> {
        self.status_with_catalog(None, member).await
    }

    pub(crate) async fn status_with_catalog(
        &self,
        app_state: Option<&AppState>,
        member: &VerifiedMember,
    ) -> Result<PublishStatus, PublishError> {
        self.check_user_rate_limit("status", &member.user.id, 60, Duration::from_secs(60))?;
        let is_reviewer = self.is_reviewer(member);

        // Snapshot all in-memory state and drop the RwLock guard before any disk I/O.
        let (
            registered_key,
            mut my_addons,
            included_ids,
            my_submissions,
            pending_reviews,
            pending_collaborator_reviews,
        ) = {
            let st = self.state.read().await;
            let registered_key = st.keys.get(&member.user.id).map(|k| k.public_key.clone());

            let mut my_addons = Vec::new();
            let mut included_ids: HashSet<String> = HashSet::new();
            for addon in st.addons.values() {
                let is_owner = addon.owner_id == member.user.id;
                let is_collab = addon
                    .collaborators
                    .iter()
                    .any(|c| c.discord_id == member.user.id);
                if !is_owner && !is_collab && !is_reviewer {
                    continue;
                }
                let pending_collaborators: Vec<CollaboratorRequestInfo> = st
                    .collaborator_requests
                    .iter()
                    .filter(|r| r.addon_id == addon.id && r.status == "pending")
                    .cloned()
                    .collect();
                included_ids.insert(addon.id.clone());
                my_addons.push(PublishedAddonSummary {
                    id: addon.id.clone(),
                    name: addon.name.clone(),
                    version: addon.version.clone(),
                    release: addon.release,
                    path: addon.path.clone(),
                    author: addon.author.clone(),
                    description: addon.description.clone(),
                    repo: addon.repo.clone(),
                    branch: addon.branch.clone(),
                    tags: addon.tags.clone(),
                    keywords: addon.keywords.clone(),
                    dependencies: addon.dependencies.clone(),
                    library: addon.library,
                    kofi: addon.kofi.clone().unwrap_or_default(),
                    owner_id: addon.owner_id.clone(),
                    owner_name: addon.owner_name.clone(),
                    is_owner,
                    is_collaborator: is_collab,
                    collaborators: addon.collaborators.clone(),
                    pending_collaborators,
                    sync_files: Vec::new(),
                });
            }

            let my_submissions: Vec<SubmissionSummary> = st
                .submissions
                .iter()
                .rev()
                .filter(|s| s.submitter_id == member.user.id)
                .take(50)
                .map(StoredSubmission::to_summary)
                .collect();

            let pending_reviews = if is_reviewer {
                st.submissions
                    .iter()
                    .filter(|s| s.status == "pending")
                    .map(StoredSubmission::to_summary)
                    .collect()
            } else {
                Vec::new()
            };

            let pending_collaborator_reviews = if is_reviewer {
                st.collaborator_requests
                    .iter()
                    .filter(|r| r.status == "pending")
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };

            (
                registered_key,
                my_addons,
                included_ids,
                my_submissions,
                pending_reviews,
                pending_collaborator_reviews,
            )
        };

        if let Some(s) = app_state {
            let dir = (*s.dir).clone();
            let tracked_ids: Vec<String> = my_addons.iter().map(|a| a.id.clone()).collect();
            if let Ok((sync_map, extra)) = tokio::task::spawn_blocking(move || {
                let mut map: HashMap<String, Vec<PublishedSyncFileSummary>> = HashMap::new();
                for aid in tracked_ids {
                    let files = read_catalog_sync_files(&dir, &aid);
                    if !files.is_empty() {
                        map.insert(aid, files);
                    }
                }
                let extra = if is_reviewer {
                    scan_untracked_catalog_addons(&dir, &included_ids)
                } else {
                    Vec::new()
                };
                (map, extra)
            })
            .await
            {
                for addon in &mut my_addons {
                    if let Some(files) = sync_map.get(&addon.id) {
                        addon.sync_files = files.clone();
                    }
                }
                my_addons.extend(extra);
            }
        }
        my_addons.sort_by(|a, b| a.id.cmp(&b.id));

        Ok(PublishStatus {
            enabled: true,
            review_updates: self.config.review_updates,
            is_reviewer,
            registered_key,
            my_addons,
            my_submissions,
            pending_reviews,
            pending_collaborator_reviews,
        })
    }

    pub fn issue_key_challenge(&self, member: &VerifiedMember) -> Result<KeyChallengeResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("challenge", &member.user.id, 10, Duration::from_secs(300))?;
        let challenge_id = random_hex(16).map_err(PublishError::internal)?;
        let nonce = random_hex(24).map_err(PublishError::internal)?;
        let mut map = self.challenges.lock().unwrap();
        map.retain(|_, c| c.created_at.elapsed() < CHALLENGE_TTL);
        let user_pending = map.values().filter(|c| c.user_id == member.user.id).count();
        if user_pending >= MAX_CHALLENGES_PER_USER {
            return Err(PublishError::too_many_requests(
                "Too many pending key challenges for your account; please retry in a moment.",
            ));
        }
        if map.len() >= MAX_CHALLENGES {
            return Err(PublishError::too_many_requests(
                "Too many pending key challenges; please retry in a moment.",
            ));
        }
        map.insert(
            challenge_id.clone(),
            PendingChallenge {
                user_id: member.user.id.clone(),
                nonce: nonce.clone(),
                created_at: Instant::now(),
            },
        );
        Ok(KeyChallengeResponse {
            challenge_id,
            nonce,
            expires_in_secs: CHALLENGE_TTL.as_secs(),
        })
    }

    pub async fn register_key(
        &self,
        member: &VerifiedMember,
        req: RegisterKeyRequest,
    ) -> Result<RegisterKeyResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("register", &member.user.id, 20, Duration::from_secs(300))?;
        let challenge = {
            let mut map = self.challenges.lock().unwrap();
            map.retain(|_, c| c.created_at.elapsed() < CHALLENGE_TTL);
            let Some(found) = map.get(&req.challenge_id) else {
                return Err(PublishError::bad_request(
                    "Key registration challenge expired or invalid.",
                ));
            };
            // Verify ownership BEFORE consuming the challenge so another user cannot invalidate it.
            if found.user_id != member.user.id {
                return Err(PublishError::forbidden(
                    "Key registration challenge belongs to a different Discord account.",
                ));
            }
            map.remove(&req.challenge_id).expect("checked above")
        };

        let vk = parse_public_key(&req.public_key)
            .ok_or_else(|| PublishError::bad_request("Invalid Ed25519 public key (expected ed25519:<base64>)."))?;
        let canonical_pub = addon_shared::format_public_key(&vk);
        verify_key_registration(&member.user.id, &challenge.nonce, &canonical_pub, &req.signature, &vk)
            .map_err(|p| PublishError::bad_request(format!("Key challenge signature failed: {p}.")))?;

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let mut force_review_next = !self.is_reviewer(member)
            && st
                .keys
                .get(&member.user.id)
                .is_some_and(|k| k.force_review_next);
        let mut audit_action: &'static str = "key_register";
        let mut audit_detail = String::new();
        if let Some(existing) = st.keys.get(&member.user.id) {
            if existing.public_key != canonical_pub {
                if !req.replace {
                    return Err(PublishError::conflict(
                        "Your Discord account already has a different signing key linked. Use Replace Key to rotate it.",
                    ));
                }
                if let Some(old_sig) = req.old_key_signature.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let old_vk = parse_public_key(&existing.public_key)
                        .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
                    verify_key_registration(
                        &member.user.id,
                        &challenge.nonce,
                        &canonical_pub,
                        old_sig,
                        &old_vk,
                    )
                    .map_err(|p| PublishError::forbidden(format!("Previous key continuity signature failed: {p}.")))?;
                    audit_action = "key_rotate";
                    audit_detail = "verified_continuity".into();
                } else {
                    // Key recovery without proving possession of the old key: force moderator review
                    // on the next submission (even when review_updates is false) unless caller is a reviewer.
                    force_review_next = !self.is_reviewer(member);
                    audit_action = "key_recover";
                    audit_detail = if force_review_next {
                        "unverified_recovery_review_required".into()
                    } else {
                        "reviewer_recovery".into()
                    };
                }
            }
        }
        let key_record = RegisteredAuthorKey {
            public_key: canonical_pub.clone(),
            username: member.user.username.clone(),
            registered_at: format_utc_timestamp_secs(now_unix_secs()),
            force_review_next,
        };
        st.keys.insert(member.user.id.clone(), key_record.clone());
        let uid_db = member.user.id.clone();
        self.commit_tx(st, move |tx| tx.upsert_key(&uid_db, &key_record))
            .await
            .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: audit_action,
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: None,
            target_id: None,
            outcome: "ok",
            detail: audit_detail,
        })
        .await;
        let message = if force_review_next {
            format!(
                "Replaced author signing key for {} (recovery mode: your next update will require moderator review).",
                member.user.username
            )
        } else {
            format!("Linked author signing key to Discord account {}.", member.user.username)
        };
        Ok(RegisterKeyResponse {
            public_key: canonical_pub,
            message,
        })
    }

    /// Validates and queues a signed upload, or publishes updates directly unless `review_updates` is set.
    pub(crate) async fn submit(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        mut req: PublishSubmitRequest,
    ) -> Result<PublishSubmitResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("submit", &member.user.id, 20, Duration::from_secs(600))?;
        let _submit_permit = self
            .submit_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                PublishError::too_many_requests(
                    "Server is busy validating other addon uploads; please retry in a moment.",
                )
            })?;

        let id = req.id.trim().to_string();
        if !is_valid_id(&id) || is_reserved_addon_id(&id) {
            return Err(PublishError::bad_request(
                "Addon ID must be 1–64 safe characters (letters, digits, hyphens, underscores) and not a reserved name.",
            ));
        }
        // Reject stale/replayed requests before decoding base64 or running Lua validation.
        {
            let st_read = self.state.read().await;
            Self::check_timestamp_and_not_replayed(&st_read, &member.user.id, req.timestamp, &req.signature)?;
        }
        let path = clean_rel_path(req.path.trim())
            .filter(|p| !p.is_empty() && !p.contains('/') && zip_segment_problem(p).is_none())
            .ok_or_else(|| PublishError::bad_request("Addon folder (path) must be a single safe folder name."))?;
        let name = sanitize_single_line(&req.name, 120);
        if name.is_empty() {
            return Err(PublishError::bad_request("Addon name must be 1–120 characters."));
        }
        let version = sanitize_single_line(&req.version, 64);
        if version.is_empty() {
            return Err(PublishError::bad_request("Addon version must be 1–64 characters."));
        }
        let repo = req.repo.trim().trim_matches('/').to_string();
        if !repo.is_empty() && !is_valid_repo(&repo) {
            return Err(PublishError::bad_request("Repository must be in 'owner/repo' format."));
        }
        let branch = req.branch.trim().to_string();
        if !branch.is_empty() && !is_valid_branch(&branch) {
            return Err(PublishError::bad_request("Invalid git branch name."));
        }
        let kofi = match req.kofi.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(handle) if is_valid_kofi(handle) => Some(handle.to_string()),
            Some(_) => {
                return Err(PublishError::bad_request(
                    "Ko-fi handle must be 1–64 letters, digits, hyphens, or underscores.",
                ));
            }
            None => None,
        };
        let tags = validate_tags(&req.tags)?;
        let keywords = clean_keywords(&req.keywords, 24, 64);
        let long_description = sanitize_multiline(&req.long_description, MAX_LONG_DESCRIPTION_BYTES);
        let dependencies: Vec<String> = clean_string_list(&req.dependencies, 32, 64)
            .into_iter()
            .filter(|d| is_valid_id(d))
            .collect();

        // Move base64 decode, SHA-256, icon verification, and zip/Lua validation off the async runtime.
        let zip_b64 = std::mem::take(&mut req.zip_base64);
        let icon_b64 = req.icon_base64.take();
        let icon_ext_raw = req.icon_ext.take();
        let (zip_bytes, zip_sha256, icon_data, validated) =
            tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
                let raw_zip = B64
                    .decode(zip_b64.trim())
                    .map_err(|_| PublishError::bad_request("zip_base64 is not valid base64."))?;
                drop(zip_b64);
                if raw_zip.is_empty() || raw_zip.len() > MAX_PUBLISH_ZIP_BYTES {
                    return Err(PublishError::bad_request(format!(
                        "Addon zip must be between 1 byte and {} MiB.",
                        MAX_PUBLISH_ZIP_BYTES / (1024 * 1024)
                    )));
                }
                let zip_sha256 = hex::encode(Sha256::digest(&raw_zip));
                let icon_data = match (icon_b64.as_deref(), icon_ext_raw.as_deref()) {
                    (Some(b64), Some(ext)) if !b64.trim().is_empty() => {
                        let ext_low = ext.trim().trim_start_matches('.').to_ascii_lowercase();
                        if !ICON_EXTENSIONS.contains(&ext_low.as_str()) {
                            return Err(PublishError::bad_request(
                                "Icon extension must be one of: png, webp, jpg, jpeg.",
                            ));
                        }
                        let bytes = B64
                            .decode(b64.trim())
                            .map_err(|_| PublishError::bad_request("icon_base64 is not valid base64."))?;
                        if bytes.is_empty() || bytes.len() > MAX_PUBLISH_ICON_BYTES {
                            return Err(PublishError::bad_request("Icon must be between 1 byte and 2 MiB."));
                        }
                        if !has_valid_image_magic(&ext_low, &bytes) {
                            return Err(PublishError::bad_request(format!(
                                "Uploaded icon bytes do not match a valid .{ext_low} image header."
                            )));
                        }
                        Some((ext_low, bytes))
                    }
                    _ => None,
                };
                let validated = validate_publish_zip(&raw_zip)
                    .map_err(|e| PublishError::bad_request(format!("{e:#}")))?;
                Ok((Arc::new(raw_zip), zip_sha256, icon_data, validated))
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))??;

        if validated.root_name != path {
            return Err(PublishError::bad_request(format!(
                "Zip top-level folder ({:?}) must match the addon folder path ({:?}).",
                validated.root_name, path
            )));
        }

        let mut author = sanitize_single_line(&req.author, MAX_AUTHOR_CHARS);
        let mut version_eff = version.clone();
        let mut description = sanitize_single_line(&req.description, MAX_DESCRIPTION_CHARS);
        addon_shared::apply_lua_fallbacks(&mut author, &mut version_eff, &mut description, &validated.main_lua);
        author = sanitize_single_line(&author, MAX_AUTHOR_CHARS);
        description = sanitize_single_line(&description, MAX_DESCRIPTION_CHARS);
        if author.is_empty() {
            author = member.user.username.clone();
        }
        let notes = sanitize_multiline(&req.notes, 1000);
        let lua_warnings: Vec<String> = validated
            .main_lua
            .warnings_for(req.library)
            .into_iter()
            .map(str::to_string)
            .collect();

        // Dry-run KDL generation so bad metadata always returns 400 immediately.
        let preview_record = PublishedAddonRecord {
            id: id.clone(),
            name: name.clone(),
            version: version_eff.clone(),
            release: 1,
            path: path.clone(),
            description: description.clone(),
            long_description: long_description.clone(),
            release_notes: notes.clone(),
            author: author.clone(),
            repo: repo.clone(),
            branch: branch.clone(),
            tags: tags.clone(),
            dependencies: dependencies.clone(),
            keywords: keywords.clone(),
            library: req.library,
            kofi: kofi.clone(),
            owner_id: member.user.id.clone(),
            owner_name: member.user.username.clone(),
            collaborators: Vec::new(),
        };
        let preview_kdl = build_addon_kdl(&preview_record, None, icon_data.is_some(), None);
        addon_shared::config::parse_config(&preview_kdl, &id)
            .map_err(|e| PublishError::bad_request(format!("Invalid addon metadata: {e}")))?;

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;

        let reg = st.keys.get(&member.user.id).cloned().ok_or_else(|| {
            PublishError::forbidden(
                "No author signing key is linked to your Discord account on this server. Link a key first.",
            )
        })?;
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        verify_submit(
            &member.user.id,
            &id,
            &version,
            &path,
            &zip_sha256,
            req.timestamp,
            &req.signature,
            &vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
        let sig_key = Self::check_timestamp_and_not_replayed(&st, &member.user.id, req.timestamp, &req.signature)?;

        // Lazily expire stale pending submissions before checking collisions and quotas.
        let (expired_subs, expired_paths) = self.expire_stale_pending_in_state(&mut st);
        if !expired_subs.is_empty() {
            let count = expired_subs.len();
            let subs_for_db = expired_subs.clone();
            self.commit_tx(st.clone(), move |tx| {
                for sub in &subs_for_db {
                    tx.upsert_submission(sub)?;
                }
                Ok(())
            })
            .await
            .map_err(PublishError::internal)?;
            self.expired_submissions_total
                .fetch_add(count as u64, Ordering::Relaxed);
            remove_files_best_effort(expired_paths).await;
        }

        let existing_addon = st.addons.get(&id).cloned();
        let is_update = existing_addon.is_some();

        if let Some(ref addon) = existing_addon {
            let is_owner = addon.owner_id == member.user.id;
            let is_collab = addon
                .collaborators
                .iter()
                .any(|c| c.discord_id == member.user.id);
            if !is_owner && !is_collab {
                return Err(PublishError::forbidden(format!(
                    "You are not the owner or an approved collaborator on addon {id:?}."
                )));
            }
            if addon.path != path {
                return Err(PublishError::bad_request(format!(
                    "Updates cannot rename an addon's install folder (expected {:?}, got {:?}).",
                    addon.path, path
                )));
            }
        } else {
            if self.quotas.max_total_addons > 0 {
                let pending_new_total = st
                    .submissions
                    .iter()
                    .filter(|s| {
                        s.status == "pending"
                            && !s.is_update
                            && !(s.submitter_id == member.user.id && s.addon_id.eq_ignore_ascii_case(&id))
                    })
                    .count();
                if st.addons.len().saturating_add(pending_new_total) >= self.quotas.max_total_addons {
                    return Err(PublishError::too_many_requests(format!(
                        "Server addon quota reached ({} published/pending addons).",
                        self.quotas.max_total_addons
                    )));
                }
            }
            if self.quotas.max_addons_per_user > 0 {
                let owned_count = st
                    .addons
                    .values()
                    .filter(|a| a.owner_id == member.user.id)
                    .count();
                let pending_new_user = st
                    .submissions
                    .iter()
                    .filter(|s| {
                        s.status == "pending"
                            && !s.is_update
                            && s.submitter_id == member.user.id
                            && !s.addon_id.eq_ignore_ascii_case(&id)
                    })
                    .count();
                if owned_count.saturating_add(pending_new_user) >= self.quotas.max_addons_per_user {
                    return Err(PublishError::too_many_requests(format!(
                        "You have reached the per-account limit of {} published/pending addons.",
                        self.quotas.max_addons_per_user
                    )));
                }
            }
            if st.addons.keys().any(|k| k.eq_ignore_ascii_case(&id)) {
                return Err(PublishError::conflict(format!(
                    "Addon ID {id:?} is already taken on this server."
                )));
            }
            if st
                .addons
                .values()
                .any(|a| a.path.eq_ignore_ascii_case(&path))
            {
                return Err(PublishError::conflict(format!(
                    "In-game folder name {path:?} is already used by another published addon."
                )));
            }
            if st.submissions.iter().any(|s| {
                s.status == "pending"
                    && s.submitter_id != member.user.id
                    && (s.addon_id.eq_ignore_ascii_case(&id) || s.path.eq_ignore_ascii_case(&path))
            }) {
                return Err(PublishError::conflict(format!(
                    "Addon ID {id:?} or folder {path:?} already has a pending submission from another author."
                )));
            }
            let dir_check = (*app_state.dir).clone();
            let id_check = id.clone();
            let path_check = path.clone();
            let collision =
                tokio::task::spawn_blocking(move || catalog_has_id_or_path_collision(&dir_check, &id_check, &path_check))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?
                    .map_err(PublishError::internal)?;
            if let Some(reason) = collision {
                return Err(PublishError::conflict(reason));
            }
        }

        // Enforce per-user and global storage quotas before writing anything to disk.
        let incoming_bytes = zip_bytes.len() as u64 + icon_data.as_ref().map_or(0, |(_, b)| b.len() as u64);
        if self.quotas.max_user_storage_bytes > 0 || self.quotas.max_total_storage_bytes > 0 {
            let quota_owner_id = existing_addon
                .as_ref()
                .map_or(member.user.id.as_str(), |a| a.owner_id.as_str());
            let owned_ids: Vec<String> = st
                .addons
                .values()
                .filter(|a| a.owner_id == quota_owner_id && a.id != id)
                .map(|a| a.id.clone())
                .collect();
            let user_pending_bytes: u64 = st
                .submissions
                .iter()
                .filter(|s| {
                    if s.status != "pending" || s.addon_id.eq_ignore_ascii_case(&id) {
                        return false;
                    }
                    let sub_owner = st
                        .addons
                        .get(&s.addon_id)
                        .map_or(s.submitter_id.as_str(), |a| a.owner_id.as_str());
                    sub_owner == quota_owner_id
                })
                .map(|s| s.zip_size)
                .sum();
            let catalog_dir = (*app_state.dir).clone();
            let state_dir = self.config.state_dir.clone();
            let staged_dir = self.config.state_dir.join("staged");
            let history_dir = self.config.state_dir.join("history");
            let (user_live_bytes, total_bytes) = tokio::task::spawn_blocking(move || {
                let mut user_live = 0u64;
                for aid in &owned_ids {
                    if let Ok(m) = std::fs::symlink_metadata(catalog_dir.join(format!("{aid}.zip"))) {
                        user_live = user_live.saturating_add(m.len());
                    }
                    user_live = user_live.saturating_add(dir_total_bytes(&catalog_dir.join(aid), None));
                }
                let total = dir_total_bytes(&catalog_dir, Some(&state_dir))
                    .saturating_add(dir_total_bytes(&staged_dir, None))
                    .saturating_add(dir_total_bytes(&history_dir, None));
                (user_live, total)
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))?;

            let user_projected = user_live_bytes
                .saturating_add(user_pending_bytes)
                .saturating_add(incoming_bytes);
            if self.quotas.max_user_storage_bytes > 0 && user_projected > self.quotas.max_user_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Upload would exceed your per-account storage quota of {} MiB.",
                    self.quotas.max_user_storage_bytes / (1024 * 1024)
                )));
            }
            let total_projected = total_bytes.saturating_add(incoming_bytes);
            if self.quotas.max_total_storage_bytes > 0 && total_projected > self.quotas.max_total_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Upload would exceed the server's storage quota of {} MiB.",
                    self.quotas.max_total_storage_bytes / (1024 * 1024)
                )));
            }
        }

        if is_update && !self.config.review_updates && !reg.force_review_next {
            let addon = existing_addon.expect("checked above");
            let mut updated = PublishedAddonRecord {
                id: id.clone(),
                name: name.clone(),
                version: version_eff.clone(),
                release: addon.release,
                path: addon.path,
                description,
                long_description,
                release_notes: notes,
                author,
                repo,
                branch,
                tags,
                dependencies,
                keywords,
                library: req.library,
                kofi,
                owner_id: addon.owner_id,
                owner_name: addon.owner_name,
                collaborators: addon.collaborators,
            };
            let next_release = self
                .publish_into_catalog(app_state, &mut updated, Arc::clone(&zip_bytes), icon_data)
                .await?;
            let updated_for_db = updated.clone();
            st.addons.insert(id.clone(), updated);
            let now_ts = now_unix_secs();
            let sig_for_db = sig_key.clone();
            Self::record_processed_sig(&mut st, sig_key);
            self.commit_tx(st, move |tx| {
                tx.upsert_addon(&updated_for_db)?;
                tx.put_replay_sig(&sig_for_db, now_ts)?;
                tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)
            })
            .await
            .map_err(PublishError::internal)?;
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "submit_published",
                actor_id: member.user.id.clone(),
                actor_name: member.user.username.clone(),
                addon_id: Some(id),
                target_id: None,
                outcome: "published",
                detail: format!("version={version_eff} release={next_release}"),
            })
            .await;
            return Ok(PublishSubmitResponse {
                status: "published".into(),
                submission_id: None,
                release: Some(next_release),
                message: format!("Published {name} {version_eff} (release {next_release})."),
            });
        }

        // Exclude the submitter's own pending submission for this addon since it will be superseded.
        let total_pending = st
            .submissions
            .iter()
            .filter(|s| {
                s.status == "pending"
                    && !(s.addon_id.eq_ignore_ascii_case(&id) && s.submitter_id == member.user.id)
            })
            .count();
        if total_pending >= MAX_PENDING_SUBMISSIONS_TOTAL {
            return Err(PublishError::too_many_requests(
                "The server's review queue is currently full; please try again later.",
            ));
        }
        let user_pending = st
            .submissions
            .iter()
            .filter(|s| {
                s.status == "pending"
                    && s.submitter_id == member.user.id
                    && !s.addon_id.eq_ignore_ascii_case(&id)
            })
            .count();
        if user_pending >= MAX_PENDING_SUBMISSIONS_PER_USER {
            return Err(PublishError::too_many_requests(format!(
                "You already have {MAX_PENDING_SUBMISSIONS_PER_USER} pending submissions waiting for review."
            )));
        }

        let submission_id = random_hex(12).map_err(PublishError::internal)?;
        let staged_zip = self.staged_zip_path(&submission_id);
        let zip_len = zip_bytes.len() as u64;
        let zip_write = Arc::clone(&zip_bytes);
        let staged_icon_info = icon_data
            .as_ref()
            .map(|(ext, _)| (ext.clone(), self.staged_icon_path(&submission_id, ext)));
        let icon_ext = staged_icon_info.as_ref().map(|(ext, _)| ext.clone());
        let icon_write = icon_data.map(|(_, b)| b);
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            write_atomic_file(&staged_zip, &zip_write, true)?;
            if let (Some((_, icon_path)), Some(bytes)) = (staged_icon_info, icon_write) {
                write_atomic_file(&icon_path, &bytes, true)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        let mut superseded_paths: Vec<PathBuf> = Vec::new();
        let mut superseded_subs: Vec<StoredSubmission> = Vec::new();
        for prev in &mut st.submissions {
            if prev.addon_id.eq_ignore_ascii_case(&id)
                && prev.submitter_id == member.user.id
                && prev.status == "pending"
            {
                prev.status = "superseded".into();
                superseded_subs.push(prev.clone());
                superseded_paths.push(self.staged_zip_path(&prev.submission_id));
                if let Some(ref ext) = prev.icon_ext {
                    superseded_paths.push(self.staged_icon_path(&prev.submission_id, ext));
                }
            }
        }

        let new_sub = StoredSubmission {
            submission_id: submission_id.clone(),
            addon_id: id.clone(),
            name: name.clone(),
            version: version_eff.clone(),
            path,
            description,
            long_description,
            author,
            repo,
            branch,
            tags,
            dependencies,
            keywords,
            library: req.library,
            kofi,
            notes,
            submitter_id: member.user.id.clone(),
            submitter_name: member.user.username.clone(),
            is_update,
            status: "pending".into(),
            zip_size: zip_len,
            zip_sha256,
            icon_ext,
            lua_warnings,
            created_at: format_utc_timestamp_secs(now_unix_secs()),
            review_note: String::new(),
        };
        st.submissions.push(new_sub.clone());
        let dropped_ids: Vec<String> = prune_history(&mut st.submissions, MAX_SUBMISSIONS_HISTORY, |s| s.status != "pending")
            .into_iter()
            .map(|s| s.submission_id)
            .collect();
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        Self::record_processed_sig(&mut st, sig_key);
        // Always persist state BEFORE removing superseded staged files so a crash never leaves dangling refs.
        self.commit_tx(st, move |tx| {
            for prev in &superseded_subs {
                tx.upsert_submission(prev)?;
            }
            tx.upsert_submission(&new_sub)?;
            for old_id in &dropped_ids {
                tx.delete_submission(old_id)?;
            }
            tx.put_replay_sig(&sig_for_db, now_ts)?;
            tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)
        })
        .await
        .map_err(PublishError::internal)?;
        remove_files_best_effort(superseded_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "submit_queued",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(id),
            target_id: Some(submission_id.clone()),
            outcome: "pending_review",
            detail: format!("version={version_eff} is_update={is_update}"),
        })
        .await;

        Ok(PublishSubmitResponse {
            status: "pending_review".into(),
            submission_id: Some(submission_id),
            release: None,
            message: format!("Submitted {name} {version_eff} for moderator review."),
        })
    }

    pub async fn request_collaborator(
        &self,
        auth: Option<&DiscordAuth>,
        member: &VerifiedMember,
        req: CollaboratorActionRequest,
    ) -> Result<CollaboratorActionResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("collab", &member.user.id, 30, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let collab_id = req.collaborator_id.trim().to_string();
        if !is_valid_discord_snowflake(&collab_id) {
            return Err(PublishError::bad_request(
                "Collaborator must be a valid 15–22 digit Discord user ID.",
            ));
        }
        if collab_id == member.user.id {
            return Err(PublishError::bad_request(
                "You are already the owner of this addon.",
            ));
        }

        let verified_name = if let Some(auth) = auth {
            match auth.lookup_guild_member_username(&collab_id).await {
                Ok(Some(name)) => Some(name),
                Ok(None) => {
                    return Err(PublishError::bad_request(
                        "That Discord user is not a member of this server's Discord guild.",
                    ));
                }
                Err(_) => {
                    return Err(PublishError::service_unavailable(
                        "Could not verify Discord guild membership right now; please retry shortly.",
                    ));
                }
            }
        } else {
            None
        };

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let sig_key = self.verify_owner_collab_signature(
            &st,
            member,
            "request",
            &addon_id,
            &collab_id,
            req.timestamp,
            &req.signature,
        )?;

        let addon = st
            .addons
            .get(&addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        if addon.owner_id != member.user.id {
            return Err(PublishError::forbidden(
                "Only the addon owner can request or remove collaborators.",
            ));
        }
        if addon.collaborators.len() >= MAX_COLLABORATORS_PER_ADDON {
            return Err(PublishError::bad_request(format!(
                "An addon can have at most {MAX_COLLABORATORS_PER_ADDON} collaborators."
            )));
        }
        if addon.collaborators.iter().any(|c| c.discord_id == collab_id) {
            return Err(PublishError::conflict(
                "That Discord user is already an approved collaborator on this addon.",
            ));
        }
        if st
            .collaborator_requests
            .iter()
            .any(|r| r.addon_id == addon_id && r.collaborator_id == collab_id && r.status == "pending")
        {
            return Err(PublishError::conflict(
                "A collaborator request for that Discord user is already pending review.",
            ));
        }
        let owner_pending = st
            .collaborator_requests
            .iter()
            .filter(|r| r.owner_id == member.user.id && r.status == "pending")
            .count();
        if owner_pending >= MAX_PENDING_COLLAB_PER_OWNER {
            return Err(PublishError::too_many_requests(format!(
                "You already have {MAX_PENDING_COLLAB_PER_OWNER} pending collaborator requests."
            )));
        }

        let request_id = random_hex(12).map_err(PublishError::internal)?;
        let collab_name = verified_name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| sanitize_single_line(&req.collaborator_name, 64));
        let addon_name = addon.name.clone();
        let new_req = CollaboratorRequestInfo {
            request_id: request_id.clone(),
            addon_id: addon_id.clone(),
            addon_name: addon_name.clone(),
            owner_id: member.user.id.clone(),
            owner_name: member.user.username.clone(),
            collaborator_id: collab_id.clone(),
            collaborator_name: collab_name,
            status: "pending".into(),
            created_at: format_utc_timestamp_secs(now_unix_secs()),
            review_note: String::new(),
        };
        st.collaborator_requests.push(new_req.clone());
        let dropped_ids: Vec<String> = prune_history(&mut st.collaborator_requests, MAX_COLLAB_HISTORY, |r| {
            r.status != "pending"
        })
        .into_iter()
        .map(|r| r.request_id)
        .collect();
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        Self::record_processed_sig(&mut st, sig_key);
        self.commit_tx(st, move |tx| {
            tx.upsert_collab_request(&new_req)?;
            for old_id in &dropped_ids {
                tx.delete_collab_request(old_id)?;
            }
            tx.put_replay_sig(&sig_for_db, now_ts)?;
            tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "collab_requested",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id),
            target_id: Some(collab_id.clone()),
            outcome: "pending_review",
            detail: format!("request_id={request_id}"),
        })
        .await;

        Ok(CollaboratorActionResponse {
            status: "pending_review".into(),
            request_id: Some(request_id),
            message: format!(
                "Requested collaborator {collab_id} for {addon_name} (awaiting moderator approval)."
            ),
        })
    }

    pub async fn remove_collaborator(
        &self,
        member: &VerifiedMember,
        req: CollaboratorActionRequest,
    ) -> Result<CollaboratorActionResponse, PublishError> {
        self.check_user_rate_limit("collab", &member.user.id, 30, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let collab_id = req.collaborator_id.trim().to_string();
        if !is_valid_discord_snowflake(&collab_id) {
            return Err(PublishError::bad_request("Invalid collaborator Discord user ID."));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let sig_key = self.verify_owner_collab_signature(
            &st,
            member,
            "remove",
            &addon_id,
            &collab_id,
            req.timestamp,
            &req.signature,
        )?;

        let addon = st
            .addons
            .get_mut(&addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        if addon.owner_id != member.user.id {
            return Err(PublishError::forbidden(
                "Only the addon owner can remove collaborators.",
            ));
        }
        let before = addon.collaborators.len();
        addon.collaborators.retain(|c| c.discord_id != collab_id);
        let removed_active = addon.collaborators.len() != before;
        let addon_name = addon.name.clone();

        let addon_for_db = addon.clone();
        let mut cancelled_pending = false;
        let mut updated_reqs: Vec<CollaboratorRequestInfo> = Vec::new();
        for r in &mut st.collaborator_requests {
            if r.addon_id == addon_id && r.collaborator_id == collab_id && r.status == "pending" {
                r.status = "cancelled".into();
                updated_reqs.push(r.clone());
                cancelled_pending = true;
            }
        }
        let mut cleanup_paths: Vec<PathBuf> = Vec::new();
        let mut updated_subs: Vec<StoredSubmission> = Vec::new();
        // Cancel revoked collaborator's pending updates so they cannot be approved later.
        if removed_active {
            for s in &mut st.submissions {
                if s.addon_id == addon_id
                    && s.is_update
                    && s.submitter_id == collab_id
                    && s.status == "pending"
                {
                    s.status = "cancelled".into();
                    s.review_note = "Cancelled: collaborator access was revoked by the addon owner.".into();
                    updated_subs.push(s.clone());
                    cleanup_paths.push(self.staged_zip_path(&s.submission_id));
                    if let Some(ref ext) = s.icon_ext {
                        cleanup_paths.push(self.staged_icon_path(&s.submission_id, ext));
                    }
                }
            }
        }
        if !removed_active && !cancelled_pending {
            return Err(PublishError::not_found(
                "No matching collaborator or pending request found on this addon.",
            ));
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        Self::record_processed_sig(&mut st, sig_key);
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&addon_for_db)?;
            for r in &updated_reqs {
                tx.upsert_collab_request(r)?;
            }
            for s in &updated_subs {
                tx.upsert_submission(s)?;
            }
            tx.put_replay_sig(&sig_for_db, now_ts)?;
            tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)
        })
        .await
        .map_err(PublishError::internal)?;
        remove_files_best_effort(cleanup_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "collab_removed",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id),
            target_id: Some(collab_id.clone()),
            outcome: "removed",
            detail: String::new(),
        })
        .await;

        Ok(CollaboratorActionResponse {
            status: "removed".into(),
            request_id: None,
            message: format!("Removed collaborator {collab_id} from {addon_name}."),
        })
    }

    pub(crate) async fn review_submission(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: ReviewDecisionRequest,
    ) -> Result<ReviewDecisionResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can review submissions.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let idx = st
            .submissions
            .iter()
            .position(|s| s.submission_id == req.id && s.status == "pending")
            .ok_or_else(|| PublishError::not_found("Pending submission not found."))?;
        let sub = st.submissions[idx].clone();
        let note = sanitize_multiline(&req.note, 500);

        let mut cleanup_paths = vec![self.staged_zip_path(&sub.submission_id)];
        if let Some(ref ext) = sub.icon_ext {
            cleanup_paths.push(self.staged_icon_path(&sub.submission_id, ext));
        }

        if !req.approve {
            st.submissions[idx].status = "rejected".into();
            st.submissions[idx].review_note = note.clone();
            let sub_for_db = st.submissions[idx].clone();
            self.commit_tx(st, move |tx| tx.upsert_submission(&sub_for_db))
                .await
                .map_err(PublishError::internal)?;
            remove_files_best_effort(cleanup_paths).await;
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "review_submission_rejected",
                actor_id: member.user.id.clone(),
                actor_name: member.user.username.clone(),
                addon_id: Some(sub.addon_id.clone()),
                target_id: Some(sub.submission_id.clone()),
                outcome: "rejected",
                detail: note,
            })
            .await;
            return Ok(ReviewDecisionResponse {
                status: "rejected".into(),
                release: None,
                message: format!("Rejected submission {} ({}).", sub.name, sub.addon_id),
            });
        }

        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let icon_req = sub
            .icon_ext
            .as_ref()
            .map(|ext| (ext.clone(), self.staged_icon_path(&sub.submission_id, ext)));
        let sub_id_for_err = sub.submission_id.clone();
        let (zip_bytes, icon_data) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let zip_bytes = read_no_symlink(&zip_path)?
                .ok_or_else(|| anyhow::anyhow!("staged zip {} missing", zip_path.display()))?;
            let actual_sha256 = hex::encode(Sha256::digest(&zip_bytes));
            if !actual_sha256.eq_ignore_ascii_case(&expected_sha) {
                bail!("staged zip hash mismatch for submission {sub_id_for_err}");
            }
            let icon_data = match icon_req {
                Some((ext, icon_path)) => read_no_symlink(&icon_path).ok().flatten().map(|b| (ext, b)),
                None => None,
            };
            Ok((Arc::new(zip_bytes), icon_data))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        let existing = st.addons.get(&sub.addon_id).cloned();
        if sub.is_update {
            let Some(ref addon) = existing else {
                return Err(PublishError::conflict(format!(
                    "Addon {:?} no longer exists to update.",
                    sub.addon_id
                )));
            };
            let still_authorized = addon.owner_id == sub.submitter_id
                || addon
                    .collaborators
                    .iter()
                    .any(|c| c.discord_id == sub.submitter_id);
            if !still_authorized {
                return Err(PublishError::forbidden(format!(
                    "Submitter {} is no longer the owner or an approved collaborator on {:?}.",
                    sub.submitter_name, sub.addon_id
                )));
            }
        } else {
            if is_reserved_addon_id(&sub.addon_id) {
                return Err(PublishError::bad_request("Addon ID is reserved."));
            }
            if self.quotas.max_total_addons > 0 && st.addons.len() >= self.quotas.max_total_addons {
                return Err(PublishError::too_many_requests(format!(
                    "Server addon quota reached ({} published addons).",
                    self.quotas.max_total_addons
                )));
            }
            if self.quotas.max_addons_per_user > 0 {
                let owned_count = st
                    .addons
                    .values()
                    .filter(|a| a.owner_id == sub.submitter_id)
                    .count();
                if owned_count >= self.quotas.max_addons_per_user {
                    return Err(PublishError::too_many_requests(format!(
                        "Submitter has reached the per-account limit of {} published addons.",
                        self.quotas.max_addons_per_user
                    )));
                }
            }
            if existing.is_some()
                || st.addons.keys().any(|k| k.eq_ignore_ascii_case(&sub.addon_id))
            {
                return Err(PublishError::conflict(format!(
                    "Addon ID {:?} already exists in the catalog.",
                    sub.addon_id
                )));
            }
            if st
                .addons
                .values()
                .any(|a| a.path.eq_ignore_ascii_case(&sub.path))
            {
                return Err(PublishError::conflict(format!(
                    "In-game folder {:?} is already used by another published addon.",
                    sub.path
                )));
            }
            let dir_check = (*app_state.dir).clone();
            let id_check = sub.addon_id.clone();
            let path_check = sub.path.clone();
            let collision =
                tokio::task::spawn_blocking(move || catalog_has_id_or_path_collision(&dir_check, &id_check, &path_check))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?
                    .map_err(PublishError::internal)?;
            if let Some(reason) = collision {
                return Err(PublishError::conflict(reason));
            }
        }
        let base_release = existing.as_ref().map_or(0, |a| a.release);
        let (owner_id, owner_name, collaborators, effective_path) = match existing {
            Some(a) => (a.owner_id, a.owner_name, a.collaborators, a.path),
            None => (
                sub.submitter_id.clone(),
                sub.submitter_name.clone(),
                Vec::new(),
                sub.path.clone(),
            ),
        };
        let mut record = PublishedAddonRecord {
            id: sub.addon_id.clone(),
            name: sub.name.clone(),
            version: sub.version.clone(),
            release: base_release,
            path: effective_path,
            description: sub.description.clone(),
            long_description: sub.long_description.clone(),
            release_notes: sub.notes.clone(),
            author: sub.author.clone(),
            repo: sub.repo.clone(),
            branch: sub.branch.clone(),
            tags: sub.tags.clone(),
            dependencies: sub.dependencies.clone(),
            keywords: sub.keywords.clone(),
            library: sub.library,
            kofi: sub.kofi.clone(),
            owner_id,
            owner_name,
            collaborators,
        };

        let next_release = self
            .publish_into_catalog(app_state, &mut record, zip_bytes, icon_data)
            .await?;

        let record_for_db = record.clone();
        st.addons.insert(sub.addon_id.clone(), record);
        st.submissions[idx].status = "approved".into();
        st.submissions[idx].review_note = note.clone();
        let sub_for_db = st.submissions[idx].clone();
        // Clear recovery-mode forced review once a moderator has approved a submission from this author.
        let updated_key = if let Some(key_rec) = st.keys.get_mut(&sub.submitter_id) {
            if key_rec.force_review_next {
                key_rec.force_review_next = false;
                Some((sub.submitter_id.clone(), key_rec.clone()))
            } else {
                None
            }
        } else {
            None
        };
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&record_for_db)?;
            tx.upsert_submission(&sub_for_db)?;
            if let Some((uid, key)) = &updated_key {
                tx.upsert_key(uid, key)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        remove_files_best_effort(cleanup_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "review_submission_approved",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(sub.addon_id.clone()),
            target_id: Some(sub.submission_id.clone()),
            outcome: "approved",
            detail: format!("version={} release={next_release} note={note}", sub.version),
        })
        .await;

        Ok(ReviewDecisionResponse {
            status: "approved".into(),
            release: Some(next_release),
            message: format!(
                "Approved and published {} {} (release {next_release}).",
                sub.name, sub.version
            ),
        })
    }

    pub async fn review_collaborator(
        &self,
        member: &VerifiedMember,
        req: ReviewDecisionRequest,
    ) -> Result<ReviewDecisionResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can review collaborator requests.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let idx = st
            .collaborator_requests
            .iter()
            .position(|r| r.request_id == req.id && r.status == "pending")
            .ok_or_else(|| PublishError::not_found("Pending collaborator request not found."))?;
        let cr = st.collaborator_requests[idx].clone();
        let note = sanitize_multiline(&req.note, 500);

        if !req.approve {
            st.collaborator_requests[idx].status = "rejected".into();
            st.collaborator_requests[idx].review_note = note.clone();
            let cr_for_db = st.collaborator_requests[idx].clone();
            self.commit_tx(st, move |tx| tx.upsert_collab_request(&cr_for_db))
                .await
                .map_err(PublishError::internal)?;
            self.append_audit_log(AuditEntry {
                timestamp: format_utc_timestamp_secs(now_unix_secs()),
                action: "review_collab_rejected",
                actor_id: member.user.id.clone(),
                actor_name: member.user.username.clone(),
                addon_id: Some(cr.addon_id.clone()),
                target_id: Some(cr.collaborator_id.clone()),
                outcome: "rejected",
                detail: note,
            })
            .await;
            return Ok(ReviewDecisionResponse {
                status: "rejected".into(),
                release: None,
                message: format!(
                    "Rejected collaborator {} for {}.",
                    cr.collaborator_id, cr.addon_name
                ),
            });
        }

        let owner_matches = st
            .addons
            .get(&cr.addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Addon {:?} no longer exists.", cr.addon_id)))?
            .owner_id
            == cr.owner_id;
        if !owner_matches {
            st.collaborator_requests[idx].status = "cancelled".into();
            st.collaborator_requests[idx].review_note =
                "Cancelled: addon ownership changed before review.".into();
            let cr_for_db = st.collaborator_requests[idx].clone();
            self.commit_tx(st, move |tx| tx.upsert_collab_request(&cr_for_db))
                .await
                .map_err(PublishError::internal)?;
            return Err(PublishError::conflict(
                "Addon ownership changed since this collaborator request was submitted; request cancelled.",
            ));
        }

        let addon = st
            .addons
            .get_mut(&cr.addon_id)
            .expect("checked above");
        if !addon
            .collaborators
            .iter()
            .any(|c| c.discord_id == cr.collaborator_id)
        {
            let username = if !cr.collaborator_name.is_empty() {
                cr.collaborator_name.clone()
            } else {
                st.keys
                    .get(&cr.collaborator_id)
                    .map(|k| k.username.clone())
                    .unwrap_or_default()
            };
            addon.collaborators.push(CollaboratorInfo {
                discord_id: cr.collaborator_id.clone(),
                username,
                approved_at: format_utc_timestamp_secs(now_unix_secs()),
            });
        }
        let addon_for_db = addon.clone();
        st.collaborator_requests[idx].status = "approved".into();
        st.collaborator_requests[idx].review_note = note.clone();
        let cr_for_db = st.collaborator_requests[idx].clone();
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&addon_for_db)?;
            tx.upsert_collab_request(&cr_for_db)
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "review_collab_approved",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(cr.addon_id.clone()),
            target_id: Some(cr.collaborator_id.clone()),
            outcome: "approved",
            detail: note,
        })
        .await;

        Ok(ReviewDecisionResponse {
            status: "approved".into(),
            release: None,
            message: format!(
                "Approved collaborator {} on {}.",
                cr.collaborator_id, cr.addon_name
            ),
        })
    }

    /// Reviewer-only inspection of a pending submission's staged zip contents and text previews.
    pub async fn inspect_submission_files(
        &self,
        member: &VerifiedMember,
        submission_id: &str,
    ) -> Result<SubmissionFilesResponse, PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can inspect pending submissions.",
            ));
        }
        self.check_user_rate_limit("inspect", &member.user.id, 60, Duration::from_secs(60))?;
        let sub_id = submission_id.trim();
        if !is_safe_hex_id(sub_id) {
            return Err(PublishError::bad_request("Invalid submission ID."));
        }
        let sub = {
            let st = self.state.read().await;
            st.submissions
                .iter()
                .find(|s| s.submission_id == sub_id && s.status == "pending")
                .cloned()
                .ok_or_else(|| PublishError::not_found("Pending submission not found."))?
        };
        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let files = tokio::task::spawn_blocking(move || inspect_zip_files(&zip_path, &expected_sha))
            .await
            .map_err(|e| PublishError::internal(e.into()))?
            .map_err(PublishError::internal)?;

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "submission_inspected",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(sub.addon_id.clone()),
            target_id: Some(sub.submission_id.clone()),
            outcome: "ok",
            detail: format!("files={}", files.len()),
        })
        .await;

        Ok(SubmissionFilesResponse {
            submission_id: sub.submission_id,
            addon_id: sub.addon_id,
            zip_sha256: sub.zip_sha256,
            files,
        })
    }

    /// Reviewer-only download of a pending submission's verified staged zip.
    pub async fn staged_submission_zip(
        &self,
        member: &VerifiedMember,
        submission_id: &str,
    ) -> Result<(String, Vec<u8>), PublishError> {
        if !self.is_reviewer(member) {
            return Err(PublishError::forbidden(
                "Only server moderators with a reviewer role can download pending submissions.",
            ));
        }
        self.check_user_rate_limit("inspect", &member.user.id, 60, Duration::from_secs(60))?;
        let sub_id = submission_id.trim();
        if !is_safe_hex_id(sub_id) {
            return Err(PublishError::bad_request("Invalid submission ID."));
        }
        let sub = {
            let st = self.state.read().await;
            st.submissions
                .iter()
                .find(|s| s.submission_id == sub_id && s.status == "pending")
                .cloned()
                .ok_or_else(|| PublishError::not_found("Pending submission not found."))?
        };
        let zip_path = self.staged_zip_path(&sub.submission_id);
        let expected_sha = sub.zip_sha256.clone();
        let bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            let bytes = read_no_symlink(&zip_path)?
                .ok_or_else(|| anyhow::anyhow!("staged zip {} missing", zip_path.display()))?;
            let actual = hex::encode(Sha256::digest(&bytes));
            if !actual.eq_ignore_ascii_case(&expected_sha) {
                bail!("staged zip hash mismatch");
            }
            Ok(bytes)
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "submission_downloaded",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(sub.addon_id.clone()),
            target_id: Some(sub.submission_id.clone()),
            outcome: "ok",
            detail: format!("bytes={}", bytes.len()),
        })
        .await;

        let filename = format!("{}-{}.zip", sub.addon_id, sub.submission_id);
        Ok((filename, bytes))
    }

    /// Unpublishes (yanks) a live addon from the catalog. Allowed for the addon owner (signed) or a reviewer.
    pub(crate) async fn unpublish_addon(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: UnpublishAddonRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("manage", &member.user.id, 20, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let reason = sanitize_multiline(&req.reason, 500);

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let addon = st
            .addons
            .get(&addon_id)
            .cloned()
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        let sig_key = self.verify_owner_or_reviewer_manage_action(
            &st,
            member,
            &addon,
            "unpublish",
            &addon_id,
            "",
            req.timestamp,
            &req.signature,
        )?;

        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let history_dir = self.history_addon_dir(&addon_id);
        let unpublished_root = self.config.state_dir.join("history").join("_unpublished");
        let id_io = addon_id.clone();
        let fallback_rel = addon.release;
        let ts_quarantine = now_unix_secs();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            let _ = archive_live_release(&dir, &history_dir, &id_io, fallback_rel);
            // Move archived history out of `history/<id>` so a future owner of the same ID
            // cannot inherit or roll back into the previous owner's releases.
            if let Ok(meta) = std::fs::symlink_metadata(&history_dir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    let _ = std::fs::create_dir_all(&unpublished_root);
                    let dest = unpublished_root.join(format!("{id_io}-{ts_quarantine}"));
                    if std::fs::rename(&history_dir, &dest).is_err() {
                        let _ = std::fs::remove_dir_all(&history_dir);
                    }
                }
            }
            for suffix in ["zip", "kdl", "sig", "data.sig"] {
                let p = dir.join(format!("{id_io}.{suffix}"));
                let _ = remove_no_symlink(&p);
            }
            for ext in ICON_EXTENSIONS {
                let p = dir.join(format!("{id_io}.{ext}"));
                let _ = remove_no_symlink(&p);
            }
            // Quarantine or safely remove `<catalog>/<id>/` (synced files, README, icon) without following symlinks.
            let files_subdir = dir.join(&id_io);
            if let Ok(meta) = std::fs::symlink_metadata(&files_subdir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    let _ = remove_dir_no_symlink(&files_subdir);
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)?;

        st.addons.remove(&addon_id);
        let mut cleanup_paths = Vec::new();
        let mut updated_subs = Vec::new();
        for s in &mut st.submissions {
            if s.addon_id.eq_ignore_ascii_case(&addon_id) && s.status == "pending" {
                s.status = "cancelled".into();
                s.review_note = "Cancelled: addon was unpublished.".into();
                updated_subs.push(s.clone());
                cleanup_paths.push(self.staged_zip_path(&s.submission_id));
                if let Some(ref ext) = s.icon_ext {
                    cleanup_paths.push(self.staged_icon_path(&s.submission_id, ext));
                }
            }
        }
        let mut updated_reqs = Vec::new();
        for r in &mut st.collaborator_requests {
            if r.addon_id.eq_ignore_ascii_case(&addon_id) && r.status == "pending" {
                r.status = "cancelled".into();
                updated_reqs.push(r.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        let addon_id_db = addon_id.clone();
        self.commit_tx(st, move |tx| {
            tx.delete_addon(&addon_id_db)?;
            for s in &updated_subs {
                tx.upsert_submission(s)?;
            }
            for r in &updated_reqs {
                tx.upsert_collab_request(r)?;
            }
            if let Some(ref sk) = sig_for_db {
                tx.put_replay_sig(sk, now_ts)?;
                tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        let invalidated = vec![app_state.dir.join(format!("{addon_id}.zip"))];
        let sync_prefix = app_state.dir.join(&addon_id);
        app_state.invalidate_catalog_cache_with_prefix(&invalidated, Some(&sync_prefix));
        drop(_listing_guard);
        remove_files_best_effort(cleanup_paths).await;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "addon_unpublished",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: None,
            outcome: "unpublished",
            detail: reason,
        })
        .await;

        Ok(AddonManageResponse {
            status: "unpublished".into(),
            release: None,
            message: format!("Unpublished addon {} ({addon_id}).", addon.name),
        })
    }

    /// Transfers addon ownership to another guild member. Allowed for the owner (signed) or a reviewer.
    pub async fn transfer_owner(
        &self,
        auth: Option<&DiscordAuth>,
        member: &VerifiedMember,
        req: TransferOwnerRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("manage", &member.user.id, 20, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let new_owner_id = req.new_owner_id.trim().to_string();
        if !is_valid_discord_snowflake(&new_owner_id) {
            return Err(PublishError::bad_request(
                "New owner must be a valid 15–22 digit Discord user ID.",
            ));
        }

        let verified_name = if let Some(auth) = auth {
            match auth.lookup_guild_member_username(&new_owner_id).await {
                Ok(Some(name)) => Some(name),
                Ok(None) => {
                    return Err(PublishError::bad_request(
                        "Target Discord user is not a member of this server's Discord guild.",
                    ));
                }
                Err(_) => {
                    return Err(PublishError::service_unavailable(
                        "Could not verify Discord guild membership right now; please retry shortly.",
                    ));
                }
            }
        } else {
            None
        };

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let addon_snapshot = st
            .addons
            .get(&addon_id)
            .cloned()
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        if addon_snapshot.owner_id == new_owner_id {
            return Err(PublishError::bad_request("That user already owns this addon."));
        }
        let sig_key = self.verify_owner_or_reviewer_manage_action(
            &st,
            member,
            &addon_snapshot,
            "transfer",
            &addon_id,
            &new_owner_id,
            req.timestamp,
            &req.signature,
        )?;

        let new_owner_name = verified_name
            .filter(|n| !n.is_empty())
            .or_else(|| st.keys.get(&new_owner_id).map(|k| k.username.clone()))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| new_owner_id.clone());

        let addon_mut = st.addons.get_mut(&addon_id).expect("checked above");
        let prev_owner = addon_mut.owner_id.clone();
        addon_mut.owner_id = new_owner_id.clone();
        addon_mut.owner_name = if new_owner_name.is_empty() {
            new_owner_id.clone()
        } else {
            new_owner_name
        };
        addon_mut.collaborators.retain(|c| c.discord_id != new_owner_id);
        let addon_name = addon_mut.name.clone();
        let addon_for_db = addon_mut.clone();
        let mut updated_reqs = Vec::new();
        for r in &mut st.collaborator_requests {
            if r.addon_id == addon_id && r.status == "pending" {
                r.status = "cancelled".into();
                r.review_note = "Cancelled: addon ownership was transferred.".into();
                updated_reqs.push(r.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&addon_for_db)?;
            for r in &updated_reqs {
                tx.upsert_collab_request(r)?;
            }
            if let Some(ref sk) = sig_for_db {
                tx.put_replay_sig(sk, now_ts)?;
                tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "addon_transferred",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id),
            target_id: Some(new_owner_id.clone()),
            outcome: "transferred",
            detail: format!("from={prev_owner}"),
        })
        .await;

        Ok(AddonManageResponse {
            status: "transferred".into(),
            release: None,
            message: format!("Transferred ownership of {addon_name} to {new_owner_id}."),
        })
    }

    /// Lists archived prior releases available for rollback.
    pub async fn addon_history(
        &self,
        member: &VerifiedMember,
        addon_id: &str,
    ) -> Result<AddonHistoryResponse, PublishError> {
        self.check_user_rate_limit("status", &member.user.id, 60, Duration::from_secs(60))?;
        let id = addon_id.trim();
        if !is_valid_id(id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let current_release = {
            let st = self.state.read().await;
            let addon = st
                .addons
                .get(id)
                .ok_or_else(|| PublishError::not_found(format!("Published addon {id:?} not found.")))?;
            let allowed = self.is_reviewer(member)
                || addon.owner_id == member.user.id
                || addon
                    .collaborators
                    .iter()
                    .any(|c| c.discord_id == member.user.id);
            if !allowed {
                return Err(PublishError::forbidden(
                    "Only the addon owner, a collaborator, or a reviewer can view release history.",
                ));
            }
            addon.release
        };
        let hist_dir = self.history_addon_dir(id);
        let id_owned = id.to_string();
        let entries = tokio::task::spawn_blocking(move || read_history_entries(&hist_dir, &id_owned))
            .await
            .map_err(|e| PublishError::internal(e.into()))?
            .map_err(PublishError::internal)?;

        Ok(AddonHistoryResponse {
            addon_id: id.to_string(),
            current_release,
            history: entries,
        })
    }

    /// Rolls back a published addon to an archived release by re-publishing it at `release = current + 1`.
    pub(crate) async fn rollback_addon(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: RollbackAddonRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("manage", &member.user.id, 20, Duration::from_secs(600))?;
        let addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        if req.target_release == 0 {
            return Err(PublishError::bad_request("Target release must be >= 1."));
        }
        let reason = sanitize_multiline(&req.reason, 500);

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;
        let addon = st
            .addons
            .get(&addon_id)
            .cloned()
            .ok_or_else(|| PublishError::not_found(format!("Published addon {addon_id:?} not found.")))?;
        if req.target_release >= addon.release {
            return Err(PublishError::bad_request(format!(
                "Target release {} must be older than current release {}.",
                req.target_release, addon.release
            )));
        }
        let target_str = req.target_release.to_string();
        let sig_key = self.verify_owner_or_reviewer_manage_action(
            &st,
            member,
            &addon,
            "rollback",
            &addon_id,
            &target_str,
            req.timestamp,
            &req.signature,
        )?;

        let hist_dir = self.history_addon_dir(&addon_id);
        let target_rel = req.target_release;
        let id_io = addon_id.clone();
        let (archived_zip, archived_cfg) = tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
            let zip_path = hist_dir.join(format!("r{target_rel}.zip"));
            let kdl_path = hist_dir.join(format!("r{target_rel}.kdl"));
            let zip_bytes = read_no_symlink(&zip_path)
                .map_err(PublishError::internal)?
                .ok_or_else(|| {
                    PublishError::not_found(format!(
                        "Archived release {target_rel} not found for addon {id_io:?}."
                    ))
                })?;
            let kdl_cfg = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                Some(b) => {
                    let text = std::str::from_utf8(&b)
                        .map_err(|_| PublishError::internal(anyhow::anyhow!("archived KDL is not UTF-8")))?;
                    Some(
                        addon_shared::config::parse_config(text, &id_io)
                            .map_err(PublishError::internal)?,
                    )
                }
                None => None,
            };
            Ok((Arc::new(zip_bytes), kdl_cfg))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let mut rolled = addon.clone();
        if let Some(cfg) = archived_cfg {
            if !cfg.path.is_empty() && cfg.path != addon.path {
                return Err(PublishError::bad_request(format!(
                    "Archived release folder ({:?}) does not match current addon folder ({:?}).",
                    cfg.path, addon.path
                )));
            }
            if let Some(n) = cfg.name {
                rolled.name = n;
            }
            if let Some(v) = cfg.version {
                rolled.version = v;
            }
            rolled.description = cfg.description.unwrap_or_default();
            rolled.long_description = cfg.long_description.unwrap_or_default();
            rolled.author = cfg.author.unwrap_or(rolled.author);
            rolled.repo = cfg.repo.unwrap_or_default();
            rolled.branch = cfg.branch.unwrap_or_default();
            rolled.tags = cfg.tags;
            rolled.dependencies = cfg.dependencies;
            rolled.keywords = cfg.keywords;
            rolled.library = cfg.library;
            rolled.kofi = cfg.kofi;
        }
        rolled.release_notes = if reason.is_empty() {
            format!("Rolled back to release {target_rel}.")
        } else {
            format!("Rolled back to release {target_rel}: {reason}")
        };

        let next_release = self
            .publish_into_catalog(app_state, &mut rolled, archived_zip, None)
            .await?;

        let rolled_for_db = rolled.clone();
        st.addons.insert(addon_id.clone(), rolled.clone());
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        self.commit_tx(st, move |tx| {
            tx.upsert_addon(&rolled_for_db)?;
            if let Some(ref sk) = sig_for_db {
                tx.put_replay_sig(sk, now_ts)?;
                tx.prune_replay_sigs(now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2), MAX_REPLAY_ENTRIES)?;
            }
            Ok(())
        })
        .await
        .map_err(PublishError::internal)?;
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "addon_rolled_back",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: Some(target_str),
            outcome: "rolled_back",
            detail: format!("new_release={next_release} reason={reason}"),
        })
        .await;

        Ok(AddonManageResponse {
            status: "rolled_back".into(),
            release: Some(next_release),
            message: format!(
                "Rolled back {} to release {target_rel} (published as release {next_release}).",
                rolled.name
            ),
        })
    }

    /// Adds or updates a server-synced file for an existing catalog addon, updates `<id>.kdl`,
    /// and counter-signs `<id>.sig` / `<id>.data.sig`.
    pub(crate) async fn upsert_sync_file(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSyncFileUpsertRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("sync_file", &member.user.id, 30, Duration::from_secs(60))?;
        self.check_can_submit(member)?;
        let raw_addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&raw_addon_id) || is_reserved_addon_id(&raw_addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let target = clean_rel_path(req.target.trim())
            .filter(|p| !p.is_empty())
            .ok_or_else(|| PublishError::bad_request("Synced file target must be a safe relative path."))?;
        for seg in target.split('/') {
            if let Some(why) = zip_segment_problem(seg) {
                return Err(PublishError::bad_request(format!(
                    "Synced file path {target:?} contains a disallowed segment: {why}"
                )));
            }
            if seg.eq_ignore_ascii_case(".git") || seg.eq_ignore_ascii_case("__macosx") {
                return Err(PublishError::bad_request(format!(
                    "Synced file path {target:?} cannot use reserved directory {seg:?}."
                )));
            }
        }
        if is_disallowed_native_executable(&target) {
            return Err(PublishError::bad_request(format!(
                "Synced file {target:?} uses a disallowed executable/script extension."
            )));
        }
        if req.live && !is_safe_live_data_path(&target) {
            return Err(PublishError::bad_request(format!(
                "Live synced file {target:?} must use an allowed data extension (.json, .txt, .csv, .xml, .toml, .yaml, .ini, .cfg, .dat, .md, .png/.jpg/.webp, or a pure-data .lua table other than main.lua); disable Live for code files."
            )));
        }
        let max_b64_len = (MAX_PUBLISH_SYNC_FILE_BYTES / 3 + 2) * 4 + 64;
        if req.content_base64.trim().len() > max_b64_len {
            return Err(PublishError::bad_request(format!(
                "Synced file exceeds the {} MiB limit.",
                MAX_PUBLISH_SYNC_FILE_BYTES / (1024 * 1024)
            )));
        }

        let is_reviewer = self.is_reviewer(member);
        if !is_reviewer && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }

        // Pre-authorize & check replay/key-recovery BEFORE decoding base64 or parsing Lua (prevents pre-auth DoS).
        let canonical_dir = (*app_state.dir).clone();
        let raw_id_pre = raw_addon_id.clone();
        {
            let st_read = self.state.read().await;
            let tracked = find_tracked_addon_ci(&st_read, &raw_id_pre);
            let authorized = match tracked.as_ref() {
                Some((_, addon)) => {
                    addon.owner_id == member.user.id
                        || addon.collaborators.iter().any(|c| c.discord_id == member.user.id)
                        || is_reviewer
                }
                None => is_reviewer,
            };
            if !authorized {
                return Err(PublishError::forbidden(
                    "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
                ));
            }
            if let Some((canon, _)) = tracked.as_ref() {
                if canon != &raw_id_pre {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_id_pre:?}) must match canonical ID ({canon:?})."
                    )));
                }
            }
            if !(is_reviewer && req.signature.trim().is_empty()) {
                let reg = st_read.keys.get(&member.user.id).ok_or_else(|| {
                    PublishError::forbidden("Link an author signing key before managing synced files.")
                })?;
                if !is_reviewer && reg.force_review_next {
                    return Err(PublishError::forbidden(
                        "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                    ));
                }
                Self::check_timestamp_and_not_replayed(&st_read, &member.user.id, req.timestamp, &req.signature)?;
            }
        }

        let _permit = self
            .submit_semaphore
            .acquire()
            .await
            .map_err(|e| PublishError::internal(e.into()))?;

        let b64_raw = req.content_base64;
        let is_live = req.live;
        let target_for_decode = target.clone();
        let (content_bytes, content_sha256) = tokio::task::spawn_blocking(move || -> Result<_, PublishError> {
            let bytes = B64
                .decode(b64_raw.trim())
                .map_err(|_| PublishError::bad_request("content_base64 is not valid base64."))?;
            if bytes.len() > MAX_PUBLISH_SYNC_FILE_BYTES {
                return Err(PublishError::bad_request(format!(
                    "Synced file exceeds the {} MiB limit.",
                    MAX_PUBLISH_SYNC_FILE_BYTES / (1024 * 1024)
                )));
            }
            if is_live {
                addon_shared::validate_live_data_bytes(&target_for_decode, &bytes).map_err(|why| {
                    PublishError::bad_request(format!(
                        "Live synced file {target_for_decode:?} failed data validation: {why}"
                    ))
                })?;
            } else if main_lua::is_lua_rel_path(&target_for_decode) {
                main_lua::lint_lua_script(&bytes).map_err(|why| {
                    PublishError::bad_request(format!("Invalid Lua in synced file {target_for_decode:?}: {why}"))
                })?;
            }
            let sha = hex::encode(Sha256::digest(&bytes));
            Ok((bytes, sha))
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;

        let tracked_pair = find_tracked_addon_ci(&st, &raw_addon_id);
        let addon_id = match tracked_pair.as_ref() {
            Some((canon, _)) => {
                if canon != &raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon.clone()
            }
            None => {
                let dir_scan = canonical_dir.clone();
                let raw_scan = raw_addon_id.clone();
                let disk_id = tokio::task::spawn_blocking(move || resolve_disk_addon_id(&dir_scan, &raw_scan))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?;
                let Some(canon) = disk_id else {
                    return Err(PublishError::not_found(format!(
                        "Addon {raw_addon_id:?} was not found in the catalog."
                    )));
                };
                if canon != raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon
            }
        };
        let tracked = tracked_pair.map(|(_, r)| r);

        let authorized = match tracked.as_ref() {
            Some(addon) => {
                addon.owner_id == member.user.id
                    || addon.collaborators.iter().any(|c| c.discord_id == member.user.id)
                    || is_reviewer
            }
            None => is_reviewer,
        };
        if !authorized {
            return Err(PublishError::forbidden(
                "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
            ));
        }

        let sig_key = if is_reviewer && req.signature.trim().is_empty() {
            None
        } else {
            let reg = st.keys.get(&member.user.id).ok_or_else(|| {
                PublishError::forbidden("Link an author signing key before managing synced files.")
            })?;
            if !is_reviewer && reg.force_review_next {
                return Err(PublishError::forbidden(
                    "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                ));
            }
            let vk = parse_public_key(&reg.public_key)
                .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
            verify_sync_file_upsert(
                &member.user.id,
                &addon_id,
                &target,
                is_live,
                &content_sha256,
                req.timestamp,
                &req.signature,
                &vk,
            )
            .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
            Some(Self::check_timestamp_and_not_replayed(
                &st,
                &member.user.id,
                req.timestamp,
                &req.signature,
            )?)
        };

        // Enforce per-user and server-wide storage quotas.
        if !is_reviewer && (self.quotas.max_user_storage_bytes > 0 || self.quotas.max_total_storage_bytes > 0) {
            let quota_owner_id = tracked
                .as_ref()
                .map_or(member.user.id.as_str(), |a| a.owner_id.as_str());
            let owned_ids: Vec<String> = st
                .addons
                .values()
                .filter(|a| a.owner_id == quota_owner_id)
                .map(|a| a.id.clone())
                .collect();
            let user_pending_bytes: u64 = st
                .submissions
                .iter()
                .filter(|s| {
                    if s.status != "pending" {
                        return false;
                    }
                    let sub_owner = st
                        .addons
                        .get(&s.addon_id)
                        .map_or(s.submitter_id.as_str(), |a| a.owner_id.as_str());
                    sub_owner == quota_owner_id
                })
                .map(|s| s.zip_size)
                .sum();
            let catalog_dir = (*app_state.dir).clone();
            let state_dir = self.config.state_dir.clone();
            let staged_dir = self.config.state_dir.join("staged");
            let history_dir = self.config.state_dir.join("history");
            let replacing_path = catalog_dir.join(&addon_id).join(&target);
            let incoming_bytes = content_bytes.len() as u64;
            let (user_live_bytes, total_bytes, existing_bytes) = tokio::task::spawn_blocking(move || {
                let mut user_live = 0u64;
                for aid in &owned_ids {
                    if let Ok(m) = std::fs::symlink_metadata(catalog_dir.join(format!("{aid}.zip"))) {
                        user_live = user_live.saturating_add(m.len());
                    }
                    user_live = user_live.saturating_add(dir_total_bytes(&catalog_dir.join(aid), None));
                }
                let existing = std::fs::symlink_metadata(&replacing_path)
                    .ok()
                    .filter(|m| !m.file_type().is_symlink() && m.is_file())
                    .map_or(0, |m| m.len());
                let total = dir_total_bytes(&catalog_dir, Some(&state_dir))
                    .saturating_add(dir_total_bytes(&staged_dir, None))
                    .saturating_add(dir_total_bytes(&history_dir, None));
                (user_live, total, existing)
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))?;

            let net_increase = incoming_bytes.saturating_sub(existing_bytes);
            let user_projected = user_live_bytes
                .saturating_add(user_pending_bytes)
                .saturating_add(net_increase);
            if self.quotas.max_user_storage_bytes > 0 && user_projected > self.quotas.max_user_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Synced file would exceed your per-account storage quota of {} MiB.",
                    self.quotas.max_user_storage_bytes / (1024 * 1024)
                )));
            }
            let total_projected = total_bytes.saturating_add(net_increase);
            if self.quotas.max_total_storage_bytes > 0 && total_projected > self.quotas.max_total_storage_bytes {
                return Err(PublishError::too_many_requests(format!(
                    "Synced file would exceed the server's storage quota of {} MiB.",
                    self.quotas.max_total_storage_bytes / (1024 * 1024)
                )));
            }
        }

        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let expected_vk = self.config.signing_key.verifying_key();
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let our_data_pub = format_public_key(&expected_data_vk);
        let tracked_release = tracked.as_ref().map_or(0, |a| a.release);

        let dir_io = dir.clone();
        let addon_id_io = addon_id.clone();
        let target_io = target.clone();
        let our_data_pub_io = our_data_pub.clone();
        let outcome = tokio::task::spawn_blocking(move || -> Result<SyncUpsertDiskOutcome, PublishError> {
            let zip_path = dir_io.join(format!("{addon_id_io}.zip"));
            let zip_meta = std::fs::symlink_metadata(&zip_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    PublishError::not_found(format!("Addon {addon_id_io:?} was not found in the catalog."))
                } else {
                    PublishError::internal(anyhow::Error::new(e).context("inspecting addon zip"))
                }
            })?;
            if zip_meta.file_type().is_symlink() || !zip_meta.is_file() {
                return Err(PublishError::not_found(format!(
                    "Addon {addon_id_io:?} was not found in the catalog."
                )));
            }

            verify_publisher_key_matches(&dir_io, expected_vk)?;

            let kdl_path = dir_io.join(format!("{addon_id_io}.kdl"));
            let existing_kdl = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(bytes)
                    .map_err(|e| PublishError::internal(anyhow::anyhow!("invalid KDL UTF-8: {e}")))?,
                Some(_) => {
                    return Err(PublishError::internal(anyhow::anyhow!(
                        "{} exceeds maximum KDL size",
                        kdl_path.display()
                    )));
                }
                None => String::new(),
            };
            let cfg = addon_shared::config::parse_config(&existing_kdl, &addon_id_io)
                .map_err(|e| PublishError::internal(e.context("parsing addon KDL")))?;

            if !target_io.starts_with(&format!("{}/", cfg.path)) {
                return Err(PublishError::bad_request(format!(
                    "Synced file target {target_io:?} must be inside the addon folder {:?}/.",
                    cfg.path
                )));
            }
            if let Some(conflict) = zip_file_conflicts_with_path(&zip_path, &target_io).map_err(PublishError::internal)? {
                return Err(PublishError::bad_request(format!(
                    "Synced file {target_io:?} conflicts with entry {conflict:?} inside {addon_id_io}.zip."
                )));
            }

            let had_live_before = cfg.sync.iter().any(|e| e.live);
            let mut sync_entries = cfg.sync.clone();
            let mut old_path_to_prune: Option<String> = None;
            let mut existed = false;
            let mut existed_identical_entry = false;
            let match_idx = sync_entries
                .iter()
                .position(|e| e.target.eq_ignore_ascii_case(&target_io));

            // Check collisions against all OTHER entries (both target and source path, including prefix overlaps).
            for (idx, other) in sync_entries.iter().enumerate() {
                if Some(idx) == match_idx {
                    continue;
                }
                if paths_overlap_ci(&other.target, &target_io) {
                    return Err(PublishError::bad_request(format!(
                        "Synced file {target_io:?} overlaps existing synced file {:?}.",
                        other.target
                    )));
                }
                if paths_overlap_ci(&other.path, &target_io) {
                    return Err(PublishError::bad_request(format!(
                        "Synced file {target_io:?} collides with the server source path {:?} of synced file {:?}.",
                        other.path, other.target
                    )));
                }
            }

            if let Some(idx) = match_idx {
                existed = true;
                let existing = &mut sync_entries[idx];
                if existing.path == target_io && existing.target == target_io && existing.live == is_live {
                    existed_identical_entry = true;
                } else if existing.path != target_io {
                    old_path_to_prune = Some(existing.path.clone());
                }
                existing.path = target_io.clone();
                existing.target = target_io.clone();
                existing.live = is_live;
            } else {
                if sync_entries.len() >= MAX_SYNC_FILES_PER_ADDON {
                    return Err(PublishError::bad_request(format!(
                        "Addon already has the maximum of {MAX_SYNC_FILES_PER_ADDON} synced files."
                    )));
                }
                sync_entries.push(SyncConfigEntry {
                    path: target_io.clone(),
                    target: target_io.clone(),
                    live: is_live,
                });
            }

            let any_live = sync_entries.iter().any(|e| e.live);
            // Check compatibility whenever live files existed BEFORE or exist AFTER this edit,
            // so an external `data-key` / `data.pub` cannot be bypassed by flipping `live: true -> false`.
            if had_live_before || any_live {
                verify_live_data_key_compatible(&dir_io, &cfg, expected_data_vk)?;
            }

            let current_data_rel = read_current_data_sig_release(&dir_io, &addon_id_io);
            let min_data_rel_floor = cfg.min_data_release.unwrap_or(0).max(current_data_rel);

            let sync_root = dir_io.join(&addon_id_io);
            let mut mutated_paths = Vec::new();
            // Handle case-only rename safely on case-insensitive filesystems (NTFS/APFS) before writing:
            // never prune `old_rel` after writing when `old_rel` matches `target_io` case-insensitively!
            if let Some(ref old_rel) = old_path_to_prune {
                if old_rel.eq_ignore_ascii_case(&target_io) {
                    let old_full = sync_root.join(old_rel);
                    let new_full = sync_root.join(&target_io);
                    if old_full != new_full {
                        let _ = std::fs::rename(&old_full, &new_full);
                    }
                    mutated_paths.push(old_full);
                }
            }
            write_sync_file_no_symlink(&sync_root, &target_io, &content_bytes).map_err(PublishError::internal)?;
            mutated_paths.push(sync_root.join(&target_io));

            if let Some(ref old_rel) = old_path_to_prune {
                let still_referenced = sync_entries
                    .iter()
                    .any(|e| e.path.eq_ignore_ascii_case(old_rel));
                if !old_rel.eq_ignore_ascii_case(&target_io) && !still_referenced {
                    let _ = remove_sync_file_and_prune_dirs(&sync_root, old_rel);
                    mutated_paths.push(sync_root.join(old_rel));
                }
            }

            let needs_data_key_node = any_live && cfg.data_key.as_deref() != Some(our_data_pub_io.as_str());
            let needs_main_resign = !existed_identical_entry || !is_live || needs_data_key_node;
            let new_release = if needs_main_resign {
                let disk_rel = cfg.release.unwrap_or(0);
                let next_rel = disk_rel.max(tracked_release).saturating_add(1).max(1);
                let mut updated = set_top_level_kdl_sync_block(&existing_kdl, &sync_entries);
                updated = set_top_level_kdl_node(&updated, "release", &format!("release {next_rel}"));
                if needs_data_key_node {
                    updated = set_top_level_kdl_node(
                        &updated,
                        "data-key",
                        &format!("data-key {}", kdl_quote(&our_data_pub_io)),
                    );
                }
                if min_data_rel_floor > 0 {
                    updated = set_top_level_kdl_node(
                        &updated,
                        "min-data-release",
                        &format!("min-data-release {min_data_rel_floor}"),
                    );
                }
                addon_shared::config::parse_config(&updated, &addon_id_io)
                    .map_err(|e| PublishError::internal(e.context("validating updated KDL")))?;
                write_atomic_file(&kdl_path, updated.as_bytes(), false).map_err(PublishError::internal)?;
                Some(next_rel)
            } else {
                None
            };

            if !any_live {
                let _ = remove_no_symlink(&dir_io.join(format!("{addon_id_io}.data.sig")));
            }

            Ok(SyncUpsertDiskOutcome {
                new_release,
                any_live,
                existed,
                mutated_paths,
            })
        })
        .await
        .map_err(|e| PublishError::internal(e.into()))??;

        let ids = vec![addon_id.clone()];
        if outcome.any_live {
            sign_data_addons(&dir, self.config.effective_data_signing_key(), &ids, false, true)
                .await
                .map_err(|e| PublishError::internal(e.context("signing live synced files")))?;
        }
        if outcome.new_release.is_some() {
            sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
                .await
                .map_err(|e| PublishError::internal(e.context("signing addon synced files")))?;
        }
        app_state.invalidate_catalog_cache(&outcome.mutated_paths);

        let mut updated_addon_for_db: Option<PublishedAddonRecord> = None;
        if let Some(next_rel) = outcome.new_release {
            if let Some(addon) = st.addons.get_mut(&addon_id) {
                addon.release = next_rel;
                updated_addon_for_db = Some(addon.clone());
            }
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        if updated_addon_for_db.is_some() || sig_for_db.is_some() {
            self.commit_tx(st, move |tx| {
                if let Some(ref addon) = updated_addon_for_db {
                    tx.upsert_addon(addon)?;
                }
                if let Some(ref sk) = sig_for_db {
                    tx.put_replay_sig(sk, now_ts)?;
                    tx.prune_replay_sigs(
                        now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                        MAX_REPLAY_ENTRIES,
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(PublishError::internal)?;
        }

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "sync_file_upserted",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: Some(target.clone()),
            outcome: if is_live { "live_synced" } else { "synced" },
            detail: format!("sha256={content_sha256} release={:?}", outcome.new_release),
        })
        .await;

        let verb = if outcome.existed { "Updated" } else { "Added" };
        let kind = if is_live { "live synced file" } else { "synced file" };
        Ok(AddonManageResponse {
            status: "synced".into(),
            release: outcome.new_release,
            message: format!("{verb} {kind} {target} for {addon_id}."),
        })
    }

    /// Removes a server-synced file from an addon's `<id>.kdl` and catalog files directory,
    /// bumping the release and re-signing `<id>.sig` (and `<id>.data.sig` if needed).
    pub(crate) async fn remove_sync_file(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSyncFileRemoveRequest,
    ) -> Result<AddonManageResponse, PublishError> {
        self.check_user_rate_limit("sync_file", &member.user.id, 30, Duration::from_secs(60))?;
        self.check_can_submit(member)?;
        let raw_addon_id = req.addon_id.trim().to_string();
        if !is_valid_id(&raw_addon_id) || is_reserved_addon_id(&raw_addon_id) {
            return Err(PublishError::bad_request("Invalid addon ID."));
        }
        let target = clean_rel_path(req.target.trim())
            .filter(|p| !p.is_empty())
            .ok_or_else(|| PublishError::bad_request("Invalid synced file target."))?;

        let is_reviewer = self.is_reviewer(member);
        if !is_reviewer && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.snapshot_state().await;

        let tracked_pair = find_tracked_addon_ci(&st, &raw_addon_id);
        let addon_id = match tracked_pair.as_ref() {
            Some((canon, _)) => {
                if canon != &raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon.clone()
            }
            None => {
                let dir_scan = (*app_state.dir).clone();
                let raw_scan = raw_addon_id.clone();
                let disk_id = tokio::task::spawn_blocking(move || resolve_disk_addon_id(&dir_scan, &raw_scan))
                    .await
                    .map_err(|e| PublishError::internal(e.into()))?;
                let Some(canon) = disk_id else {
                    return Err(PublishError::not_found(format!(
                        "Addon {raw_addon_id:?} was not found in the catalog."
                    )));
                };
                if canon != raw_addon_id {
                    return Err(PublishError::bad_request(format!(
                        "Addon ID casing ({raw_addon_id:?}) must match canonical ID ({canon:?})."
                    )));
                }
                canon
            }
        };
        let tracked = tracked_pair.map(|(_, r)| r);

        let authorized = match tracked.as_ref() {
            Some(addon) => {
                addon.owner_id == member.user.id
                    || addon.collaborators.iter().any(|c| c.discord_id == member.user.id)
                    || is_reviewer
            }
            None => is_reviewer,
        };
        if !authorized {
            return Err(PublishError::forbidden(
                "Only the addon owner, an approved collaborator, or a server reviewer can manage synced files.",
            ));
        }

        let sig_key = if is_reviewer && req.signature.trim().is_empty() {
            None
        } else {
            let reg = st.keys.get(&member.user.id).ok_or_else(|| {
                PublishError::forbidden("Link an author signing key before managing synced files.")
            })?;
            if !is_reviewer && reg.force_review_next {
                return Err(PublishError::forbidden(
                    "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                ));
            }
            let vk = parse_public_key(&reg.public_key)
                .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
            verify_sync_file_remove(
                &member.user.id,
                &addon_id,
                &target,
                req.timestamp,
                &req.signature,
                &vk,
            )
            .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
            Some(Self::check_timestamp_and_not_replayed(
                &st,
                &member.user.id,
                req.timestamp,
                &req.signature,
            )?)
        };

        let _listing_guard = app_state.listing_build.lock().await;
        let dir = (*app_state.dir).clone();
        let expected_vk = self.config.signing_key.verifying_key();
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let our_data_pub = format_public_key(&expected_data_vk);
        let tracked_release = tracked.as_ref().map_or(0, |a| a.release);

        let dir_io = dir.clone();
        let addon_id_io = addon_id.clone();
        let target_io = target.clone();
        let our_data_pub_io = our_data_pub.clone();
        let (next_release, resign_live, removed_path_full) =
            tokio::task::spawn_blocking(move || -> Result<(u64, bool, PathBuf), PublishError> {
                let zip_path = dir_io.join(format!("{addon_id_io}.zip"));
                let zip_meta = std::fs::symlink_metadata(&zip_path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        PublishError::not_found(format!("Addon {addon_id_io:?} was not found in the catalog."))
                    } else {
                        PublishError::internal(anyhow::Error::new(e).context("inspecting addon zip"))
                    }
                })?;
                if zip_meta.file_type().is_symlink() || !zip_meta.is_file() {
                    return Err(PublishError::not_found(format!(
                        "Addon {addon_id_io:?} was not found in the catalog."
                    )));
                }

                // Validate publisher.pub BEFORE mutating any files on disk.
                verify_publisher_key_matches(&dir_io, expected_vk)?;

                let kdl_path = dir_io.join(format!("{addon_id_io}.kdl"));
                let existing_kdl = match read_no_symlink(&kdl_path).map_err(PublishError::internal)? {
                    Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => String::from_utf8(bytes)
                        .map_err(|e| PublishError::internal(anyhow::anyhow!("invalid KDL UTF-8: {e}")))?,
                    _ => {
                        return Err(PublishError::not_found(format!(
                            "Synced file {target_io:?} was not found on {addon_id_io:?}."
                        )));
                    }
                };
                let cfg = addon_shared::config::parse_config(&existing_kdl, &addon_id_io)
                    .map_err(|e| PublishError::internal(e.context("parsing addon KDL")))?;

                let had_live_before = cfg.sync.iter().any(|e| e.live);
                let mut sync_entries = cfg.sync.clone();
                let Some(pos) = sync_entries
                    .iter()
                    .position(|e| e.target.eq_ignore_ascii_case(&target_io))
                else {
                    return Err(PublishError::not_found(format!(
                        "Synced file {target_io:?} was not found on {addon_id_io:?}."
                    )));
                };
                let removed = sync_entries.remove(pos);

                // Validate live data key compatibility BEFORE mutating any files on disk (including removing the final live file).
                let any_live = sync_entries.iter().any(|e| e.live);
                if had_live_before || any_live {
                    verify_live_data_key_compatible(&dir_io, &cfg, expected_data_vk)?;
                }

                let current_data_rel = read_current_data_sig_release(&dir_io, &addon_id_io);
                let min_data_rel_floor = cfg.min_data_release.unwrap_or(0).max(current_data_rel);

                let disk_rel = cfg.release.unwrap_or(0);
                let next_rel = disk_rel.max(tracked_release).saturating_add(1).max(1);
                let mut updated = set_top_level_kdl_sync_block(&existing_kdl, &sync_entries);
                updated = set_top_level_kdl_node(&updated, "release", &format!("release {next_rel}"));
                if any_live && cfg.data_key.as_deref() != Some(our_data_pub_io.as_str()) {
                    updated = set_top_level_kdl_node(
                        &updated,
                        "data-key",
                        &format!("data-key {}", kdl_quote(&our_data_pub_io)),
                    );
                }
                if min_data_rel_floor > 0 {
                    updated = set_top_level_kdl_node(
                        &updated,
                        "min-data-release",
                        &format!("min-data-release {min_data_rel_floor}"),
                    );
                }
                addon_shared::config::parse_config(&updated, &addon_id_io)
                    .map_err(|e| PublishError::internal(e.context("validating updated KDL")))?;

                let sync_root = dir_io.join(&addon_id_io);
                let still_referenced = sync_entries
                    .iter()
                    .any(|e| e.path.eq_ignore_ascii_case(&removed.path));
                if !still_referenced {
                    let _ = remove_sync_file_and_prune_dirs(&sync_root, &removed.path);
                }
                write_atomic_file(&kdl_path, updated.as_bytes(), false).map_err(PublishError::internal)?;

                if !any_live {
                    let _ = remove_no_symlink(&dir_io.join(format!("{addon_id_io}.data.sig")));
                }
                Ok((next_rel, any_live, sync_root.join(&removed.path)))
            })
            .await
            .map_err(|e| PublishError::internal(e.into()))??;

        let ids = vec![addon_id.clone()];
        if resign_live {
            sign_data_addons(&dir, self.config.effective_data_signing_key(), &ids, false, true)
                .await
                .map_err(|e| PublishError::internal(e.context("re-signing remaining live synced files")))?;
        }
        sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
            .await
            .map_err(|e| PublishError::internal(e.context("re-signing addon after removing synced file")))?;
        app_state.invalidate_catalog_cache(&[removed_path_full]);

        let mut updated_addon_for_db: Option<PublishedAddonRecord> = None;
        if let Some(addon) = st.addons.get_mut(&addon_id) {
            addon.release = next_release;
            updated_addon_for_db = Some(addon.clone());
        }
        let now_ts = now_unix_secs();
        let sig_for_db = sig_key.clone();
        if let Some(k) = sig_key {
            Self::record_processed_sig(&mut st, k);
        }
        if updated_addon_for_db.is_some() || sig_for_db.is_some() {
            self.commit_tx(st, move |tx| {
                if let Some(ref addon) = updated_addon_for_db {
                    tx.upsert_addon(addon)?;
                }
                if let Some(ref sk) = sig_for_db {
                    tx.put_replay_sig(sk, now_ts)?;
                    tx.prune_replay_sigs(
                        now_ts.saturating_sub(PUBLISH_TIMESTAMP_WINDOW_SECS * 2),
                        MAX_REPLAY_ENTRIES,
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(PublishError::internal)?;
        }

        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action: "sync_file_removed",
            actor_id: member.user.id.clone(),
            actor_name: member.user.username.clone(),
            addon_id: Some(addon_id.clone()),
            target_id: Some(target.clone()),
            outcome: "removed",
            detail: format!("release={next_release}"),
        })
        .await;

        Ok(AddonManageResponse {
            status: "removed".into(),
            release: Some(next_release),
            message: format!("Removed synced file {target} from {addon_id}."),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_owner_collab_signature(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        action: &str,
        addon_id: &str,
        collab_id: &str,
        timestamp: i64,
        signature: &str,
    ) -> Result<String, PublishError> {
        let reg = st.keys.get(&member.user.id).ok_or_else(|| {
            PublishError::forbidden("Link an author signing key before managing collaborators.")
        })?;
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        verify_collaborator_action(action, &member.user.id, addon_id, collab_id, timestamp, signature, &vk)
            .map_err(|p| PublishError::forbidden(format!("Owner signature verification failed: {p}.")))?;
        Self::check_timestamp_and_not_replayed(st, &member.user.id, timestamp, signature)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_owner_or_reviewer_manage_action(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        addon: &PublishedAddonRecord,
        action: &str,
        addon_id: &str,
        target: &str,
        timestamp: i64,
        signature: &str,
    ) -> Result<Option<String>, PublishError> {
        let is_owner = addon.owner_id == member.user.id;
        let is_reviewer = self.is_reviewer(member);
        if !is_owner && !is_reviewer {
            return Err(PublishError::forbidden(
                "Only the addon owner or a server reviewer can perform this action.",
            ));
        }
        // Moderators with a reviewer role may act with fresh Discord auth alone when no author signature is supplied.
        if is_reviewer && signature.trim().is_empty() {
            return Ok(None);
        }
        let reg = st.keys.get(&member.user.id).ok_or_else(|| {
            PublishError::forbidden("Link an author signing key before managing published addons.")
        })?;
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        verify_addon_manage_action(action, &member.user.id, addon_id, target, timestamp, signature, &vk)
            .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
        let key = Self::check_timestamp_and_not_replayed(st, &member.user.id, timestamp, signature)?;
        Ok(Some(key))
    }

    /// Atomically publishes an addon under `listing_build`, preserves operator KDL directives,
    /// archives the previous live release into history, and returns the monotonic release number.
    async fn publish_into_catalog(
        &self,
        app_state: &AppState,
        record: &mut PublishedAddonRecord,
        zip_bytes: Arc<Vec<u8>>,
        icon_data: Option<(String, Vec<u8>)>,
    ) -> Result<u64, PublishError> {
        let _listing_guard = app_state.listing_build.lock().await;
        let dir = app_state.dir.clone();
        let zip_path = dir.join(format!("{}.zip", record.id));
        let kdl_path = dir.join(format!("{}.kdl", record.id));
        let pub_path = dir.join(crate::PUBLISHER_KEY_FILE);
        let history_dir = self.history_addon_dir(&record.id);
        let expected_vk = self.config.signing_key.verifying_key();
        let id = record.id.clone();

        // Read existing KDL (to preserve operator policies and monotonic release), verify publisher.pub,
        // and verify the incoming zip does not collide with any existing server-synced files.
        let (existing_cfg, disk_release, min_data_release_floor) = {
            let dir_check = (*dir).clone();
            let kdl_check = kdl_path.clone();
            let pub_check = pub_path.clone();
            let id_check = id.clone();
            let zip_check = Arc::clone(&zip_bytes);
            tokio::task::spawn_blocking(move || -> Result<(Option<Config>, u64, u64), PublishError> {
                if let Some(pub_bytes) = read_no_symlink(&pub_check).map_err(PublishError::internal)? {
                    let pub_text = std::str::from_utf8(&pub_bytes)
                        .map_err(|e| PublishError::internal(anyhow::anyhow!("{} is not valid UTF-8: {e}", pub_check.display())))?;
                    if parse_public_key(pub_text) != Some(expected_vk) {
                        return Err(PublishError::internal(anyhow::anyhow!(
                            "{} does not match the configured --publish-key; refusing to write unsigned catalog files",
                            pub_check.display()
                        )));
                    }
                }
                let existing_cfg = match read_no_symlink(&kdl_check).map_err(PublishError::internal)? {
                    Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => {
                        let text = std::str::from_utf8(&bytes)
                            .map_err(|e| PublishError::internal(anyhow::anyhow!("{} is not valid UTF-8: {e}", kdl_check.display())))?;
                        Some(
                            addon_shared::config::parse_config(text, &id_check)
                                .map_err(PublishError::internal)?,
                        )
                    }
                    Some(_) => {
                        return Err(PublishError::internal(anyhow::anyhow!(
                            "{} exceeds maximum KDL size",
                            kdl_check.display()
                        )));
                    }
                    None => None,
                };
                if let Some(ref cfg) = existing_cfg {
                    if !cfg.sync.is_empty() {
                        if let Some((zip_entry, sync_target)) =
                            zip_bytes_conflicts_with_sync(&zip_check, &cfg.sync).map_err(PublishError::internal)?
                        {
                            return Err(PublishError::conflict(format!(
                                "Archive entry {zip_entry:?} conflicts with existing server-synced file {sync_target:?}; remove the synced file first or omit it from the zip."
                            )));
                        }
                    }
                }
                let disk_rel = existing_cfg.as_ref().and_then(|c| c.release).unwrap_or(0);
                let current_data_rel = read_current_data_sig_release(&dir_check, &id_check);
                let min_dr = existing_cfg
                    .as_ref()
                    .and_then(|c| c.min_data_release)
                    .unwrap_or(0)
                    .max(current_data_rel);
                Ok((existing_cfg, disk_rel, min_dr))
            })
            .await
            .map_err(|e| PublishError::internal(anyhow::Error::from(e).context("inspecting existing catalog files failed")))??
        };

        let prev_release = record.release.max(disk_release);
        let next_release = prev_release.saturating_add(1).max(1);
        record.release = next_release;

        let kdl_text = build_addon_kdl(
            record,
            existing_cfg.as_ref(),
            icon_data.is_some(),
            (min_data_release_floor > 0).then_some(min_data_release_floor),
        );
        addon_shared::config::parse_config(&kdl_text, &record.id)
            .with_context(|| format!("generated invalid KDL for {}", record.id))
            .map_err(PublishError::internal)?;

        let dir_for_io = (*dir).clone();
        let id_for_io = id.clone();
        let zip_path_for_cache = zip_path.clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            if prev_release > 0 {
                let _ = archive_live_release(&dir_for_io, &history_dir, &id_for_io, prev_release);
            }
            write_atomic_file(&zip_path, &zip_bytes, false)?;
            write_atomic_file(&kdl_path, kdl_text.as_bytes(), false)?;
            if let Some((ext, bytes)) = icon_data {
                for old_ext in ICON_EXTENSIONS {
                    if *old_ext != ext.as_str() {
                        let _ = remove_no_symlink(&dir_for_io.join(format!("{id_for_io}.{old_ext}")));
                    }
                }
                write_atomic_file(&dir_for_io.join(format!("{id_for_io}.{ext}")), &bytes, false)?;
            }
            Ok(())
        })
        .await
        .map_err(|e| PublishError::internal(anyhow::Error::from(e).context("writing published addon files failed")))?
        .map_err(PublishError::internal)?;

        let ids = vec![record.id.clone()];
        sign_addons_with_options(
            &dir,
            &self.config.signing_key,
            &ids,
            &SignOptions::default(),
        )
        .await
        .with_context(|| format!("counter-signing published addon {}", record.id))
        .map_err(PublishError::internal)?;

        app_state.invalidate_catalog_cache(&[zip_path_for_cache]);
        Ok(next_release)
    }
}

struct SyncUpsertDiskOutcome {
    new_release: Option<u64>,
    any_live: bool,
    existed: bool,
    mutated_paths: Vec<PathBuf>,
}

fn find_tracked_addon_ci(st: &PersistedState, raw_id: &str) -> Option<(String, PublishedAddonRecord)> {
    if let Some(rec) = st.addons.get(raw_id) {
        return Some((raw_id.to_string(), rec.clone()));
    }
    st.addons
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(raw_id))
        .map(|(k, v)| (k.clone(), v.clone()))
}

fn resolve_disk_addon_id(catalog_dir: &Path, raw_id: &str) -> Option<String> {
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

fn is_disallowed_native_executable(rel: &str) -> bool {
    let Some(ext) = Path::new(rel).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "com"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "vbe"
            | "js"
            | "jse"
            | "wsf"
            | "wsh"
            | "scr"
            | "msi"
            | "msp"
            | "mst"
            | "pif"
            | "lnk"
            | "cpl"
            | "hta"
            | "jar"
            | "sh"
            | "app"
            | "command"
            | "so"
            | "dylib"
    )
}

fn verify_publisher_key_matches(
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

fn read_current_data_sig_release(catalog_dir: &Path, addon_id: &str) -> u64 {
    let sig_path = catalog_dir.join(format!("{addon_id}.data.sig"));
    let Ok(Some(bytes)) = read_no_symlink(&sig_path) else {
        return 0;
    };
    if bytes.len() > crate::MAX_SIG_BYTES as usize {
        return 0;
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return 0;
    };
    addon_shared::config::parse_data_signature_file(text)
        .map_or(0, |d| d.release)
}

fn verify_live_data_key_compatible(
    catalog_dir: &Path,
    cfg: &Config,
    expected_vk: ed25519_dalek::VerifyingKey,
) -> Result<(), PublishError> {
    if let Some(ref pinned_dk) = cfg.data_key {
        if parse_public_key(pinned_dk) != Some(expected_vk) {
            return Err(PublishError::bad_request(
                "This addon pins an external data-key; update its live files with that key or remove data-key from its KDL.",
            ));
        }
        return Ok(());
    }
    // If no per-addon `data-key` is pinned, check server-wide `data.pub` so we never silently override an external live key.
    let data_pub_path = catalog_dir.join(crate::DATA_KEY_FILE);
    if let Some(bytes) = read_no_symlink(&data_pub_path).map_err(PublishError::internal)? {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Some(existing_dk) = parse_public_key(text) {
                if existing_dk != expected_vk {
                    return Err(PublishError::bad_request(
                        "This server uses a dedicated external data.pub key for live synced files; manage live files with `addon-server sign-data` or pin this addon's data-key.",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn paths_overlap_ci(a: &str, b: &str) -> bool {
    let al = a.trim_end_matches('/').to_ascii_lowercase();
    let bl = b.trim_end_matches('/').to_ascii_lowercase();
    al == bl || al.starts_with(&format!("{bl}/")) || bl.starts_with(&format!("{al}/"))
}

fn sync_summaries_from_config(catalog_dir: &Path, addon_id: &str, sync: &[SyncConfigEntry]) -> Vec<PublishedSyncFileSummary> {
    let sync_root = catalog_dir.join(addon_id);
    sync.iter()
        .map(|entry| {
            let size = std::fs::symlink_metadata(sync_root.join(&entry.path))
                .ok()
                .filter(|m| !m.file_type().is_symlink() && m.is_file())
                .map_or(0, |m| m.len());
            PublishedSyncFileSummary {
                path: entry.path.clone(),
                target: entry.target.clone(),
                size,
                live: entry.live,
            }
        })
        .collect()
}

fn read_catalog_sync_files(catalog_dir: &Path, addon_id: &str) -> Vec<PublishedSyncFileSummary> {
    let kdl_path = catalog_dir.join(format!("{addon_id}.kdl"));
    let Ok(Some(bytes)) = read_no_symlink(&kdl_path) else {
        return Vec::new();
    };
    if bytes.len() > crate::MAX_KDL_BYTES as usize {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let Ok(cfg) = addon_shared::config::parse_config(text, addon_id) else {
        return Vec::new();
    };
    sync_summaries_from_config(catalog_dir, addon_id, &cfg.sync)
}

fn scan_untracked_catalog_addons(catalog_dir: &Path, seen_ids: &HashSet<String>) -> Vec<PublishedAddonSummary> {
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
            Ok(Some(b)) if b.len() <= crate::MAX_KDL_BYTES as usize => {
                String::from_utf8(b).unwrap_or_default()
            }
            _ => String::new(),
        };
        let Ok(cfg) = addon_shared::config::parse_config(&kdl_text, id) else {
            continue;
        };
        let sync_files = sync_summaries_from_config(catalog_dir, id, &cfg.sync);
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
        });
    }
    out
}

fn collect_zip_entry_paths<R: Read + std::io::Seek>(archive: &mut ZipArchive<R>) -> anyhow::Result<Vec<String>> {
    let mut paths = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        if let Some(enclosed) = entry.enclosed_name() {
            let rel = enclosed
                .components()
                .filter_map(|c| match c {
                    std::path::Component::Normal(s) => s.to_str(),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if !rel.is_empty() {
                paths.push(rel);
            }
        }
    }
    Ok(paths)
}

fn zip_file_conflicts_with_path(zip_path: &Path, target: &str) -> anyhow::Result<Option<String>> {
    let file = std::fs::File::open(zip_path).with_context(|| format!("opening {}", zip_path.display()))?;
    let mut archive = ZipArchive::new(file).with_context(|| format!("reading {}", zip_path.display()))?;
    for rel in collect_zip_entry_paths(&mut archive)? {
        if paths_overlap_ci(&rel, target) {
            return Ok(Some(rel));
        }
    }
    Ok(None)
}

fn zip_bytes_conflicts_with_sync(
    zip_bytes: &[u8],
    sync: &[SyncConfigEntry],
) -> anyhow::Result<Option<(String, String)>> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("reading addon zip")?;
    for rel in collect_zip_entry_paths(&mut archive)? {
        for entry in sync {
            if paths_overlap_ci(&rel, &entry.target) {
                return Ok(Some((rel, entry.target.clone())));
            }
        }
    }
    Ok(None)
}

fn write_sync_file_no_symlink(sync_root: &Path, rel: &str, bytes: &[u8]) -> anyhow::Result<()> {
    // Reject symlinks on sync_root and every path component down to the target file.
    if let Ok(m) = std::fs::symlink_metadata(sync_root) {
        if m.file_type().is_symlink() || !m.is_dir() {
            bail!("{} is a symlink or not a directory", sync_root.display());
        }
    } else {
        std::fs::create_dir_all(sync_root)
            .with_context(|| format!("creating {}", sync_root.display()))?;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let mut cur = sync_root.to_path_buf();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match std::fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("refusing to write through symlink directory {}", cur.display());
            }
            Ok(m) if !m.is_dir() => {
                bail!("{} exists and is not a directory", cur.display());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&cur).with_context(|| format!("creating {}", cur.display()))?;
            }
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", cur.display())),
        }
    }
    let file_path = sync_root.join(rel);
    if let Ok(m) = std::fs::symlink_metadata(&file_path) {
        if m.file_type().is_symlink() || m.is_dir() {
            bail!("refusing to overwrite symlink or directory {}", file_path.display());
        }
    }
    write_atomic_file(&file_path, bytes, false)
}

fn remove_sync_file_and_prune_dirs(sync_root: &Path, rel: &str) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(sync_root) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing to remove through symlink {}", sync_root.display());
        }
        Ok(m) if !m.is_dir() => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", sync_root.display())),
    }
    let mut cur = sync_root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        if let Ok(m) = std::fs::symlink_metadata(&cur) {
            if m.file_type().is_symlink() {
                bail!("refusing to remove through symlink {}", cur.display());
            }
        }
    }
    let target = sync_root.join(rel);
    remove_no_symlink(&target)?;
    // Prune empty parent folders inside sync_root (including sync_root itself if empty).
    let mut parent = target.parent();
    while let Some(dir) = parent {
        if !dir.starts_with(sync_root) {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        if dir == sync_root {
            break;
        }
        parent = dir.parent();
    }
    Ok(())
}

/// Recursively removes `dir` without following symlinks (used during `unpublish_addon`).
fn remove_dir_no_symlink(dir: &Path) -> anyhow::Result<()> {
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

struct ValidatedZip {
    root_name: String,
    main_lua: main_lua::MainLuaInfo,
}

fn validate_publish_zip(zip_bytes: &[u8]) -> anyhow::Result<ValidatedZip> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("not a valid zip file")?;
    if archive.len() > MAX_ZIP_ENTRIES {
        bail!("zip holds {} entries (max {MAX_ZIP_ENTRIES})", archive.len());
    }
    let mut declared_unpacked: u64 = 0;
    let mut all_files: Vec<(usize, String)> = Vec::new();
    let mut all_dirs: Vec<String> = Vec::new();
    let mut seen_files_lower: HashSet<String> = HashSet::new();
    let mut seen_dirs_lower: HashSet<String> = HashSet::new();
    let mut roots: HashMap<String, usize> = HashMap::new();

    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        declared_unpacked = declared_unpacked.saturating_add(entry.size());
        if declared_unpacked > MAX_UNPACKED_BYTES {
            bail!(
                "zip unpacks to more than {} MiB",
                MAX_UNPACKED_BYTES / (1024 * 1024)
            );
        }
        let raw_name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        if entry.is_symlink() {
            bail!("zip contains a symbolic link ({raw_name}), which is not allowed");
        }
        if let Some(mode) = entry.unix_mode() {
            let ftype = mode & 0o170000;
            if ftype != 0 && ftype != 0o040000 && ftype != 0o100000 {
                bail!("zip contains a special file ({raw_name}), which is not allowed");
            }
        }
        let Some(enclosed) = entry.enclosed_name() else {
            bail!("zip contains an unsafe path: {raw_name:?}");
        };
        let rel = enclosed
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => s.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        if rel.is_empty() || clean_rel_path(&rel).as_deref() != Some(rel.as_str()) {
            bail!("zip contains an invalid path: {raw_name:?}");
        }
        for seg in rel.split('/') {
            if let Some(why) = zip_segment_problem(seg) {
                bail!("zip contains a disallowed file name ({rel:?}: {why})");
            }
            if seg.eq_ignore_ascii_case(".data")
                || seg.eq_ignore_ascii_case(".git")
                || seg.eq_ignore_ascii_case("__macosx")
            {
                bail!("zip contains a disallowed metadata directory ({rel:?})");
            }
        }
        let low = rel.to_ascii_lowercase();
        if entry.is_dir() {
            if seen_files_lower.contains(&low) {
                bail!("zip has a file/directory collision at {rel:?}");
            }
            let mut prefix = String::new();
            for seg in rel.split('/') {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(&seg.to_ascii_lowercase());
                if seen_files_lower.contains(&prefix) {
                    bail!("zip has a file/directory collision at {rel:?}");
                }
                seen_dirs_lower.insert(prefix.clone());
            }
            all_dirs.push(rel);
        } else {
            if !seen_files_lower.insert(low.clone()) || seen_dirs_lower.contains(&low) {
                bail!("zip contains duplicate or colliding file/directory names ({rel:?})");
            }
            // Register every parent directory segment and check for prefix collisions.
            let mut prefix = String::new();
            let parts: Vec<&str> = rel.split('/').collect();
            for seg in &parts[..parts.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(&seg.to_ascii_lowercase());
                if seen_files_lower.contains(&prefix) {
                    bail!("zip has a file/directory collision at {rel:?}");
                }
                seen_dirs_lower.insert(prefix.clone());
            }
            if let Some((top, "main.lua")) = rel.split_once('/') {
                roots.insert(top.to_string(), i);
            }
            all_files.push((i, rel));
        }
    }

    let mut root_names: Vec<String> = roots.keys().cloned().collect();
    root_names.sort();
    let Some(root_name) = root_names.first().cloned() else {
        bail!("invalid addon zip: no top-level folder contains main.lua");
    };
    if root_names.len() > 1 {
        bail!(
            "invalid addon zip: multiple top-level folders contain main.lua ({:?} and {:?})",
            root_names[0],
            root_names[1]
        );
    }

    // Reject any entry outside `<root_name>/` (exact case) so stray files/dirs cannot hide outside validation.
    let prefix = format!("{root_name}/");
    for (_, rel) in &all_files {
        if !rel.starts_with(&prefix) {
            bail!("zip contains file {rel:?} outside the addon folder {root_name:?}");
        }
    }
    for rel in &all_dirs {
        if rel != &root_name && !rel.starts_with(&prefix) {
            bail!("zip contains directory {rel:?} outside the addon folder {root_name:?}");
        }
    }

    let mut actual_unpacked: u64 = 0;
    let read_lua = |archive: &mut ZipArchive<Cursor<&[u8]>>,
                    idx: usize,
                    label: &str,
                    total_unpacked: &mut u64|
     -> anyhow::Result<Vec<u8>> {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("reading {label} from zip"))?;
        let declared = entry.size();
        if declared > main_lua::MAX_MAIN_LUA_BYTES as u64 {
            bail!("{label} exceeds maximum Lua script size");
        }
        let mut bytes = Vec::with_capacity((declared as usize).min(64 * 1024));
        let limit = (main_lua::MAX_MAIN_LUA_BYTES as u64).min(declared) + 1;
        Read::take(&mut entry, limit)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {label} from zip"))?;
        if bytes.len() as u64 != declared {
            bail!("{label} in zip has mismatched uncompressed size");
        }
        *total_unpacked = total_unpacked.saturating_add(bytes.len() as u64);
        if *total_unpacked > MAX_UNPACKED_BYTES {
            bail!(
                "zip unpacks to more than {} MiB",
                MAX_UNPACKED_BYTES / (1024 * 1024)
            );
        }
        Ok(bytes)
    };

    let main_bytes = read_lua(&mut archive, roots[&root_name], "main.lua", &mut actual_unpacked)?;
    let mut sub_files = Vec::new();
    let mut extra_lints: Vec<(String, main_lua::ScriptLint)> = Vec::new();
    let mut total_lua_bytes: u64 = main_bytes.len() as u64;
    let mut lua_script_count: usize = 1;

    for (idx, rel) in &all_files {
        let sub = rel.strip_prefix(&prefix).expect("checked above");
        if sub.eq_ignore_ascii_case("main.lua") {
            sub_files.push(sub.to_string());
            continue;
        }
        if !main_lua::is_skipped_addon_subpath(sub) {
            sub_files.push(sub.to_string());
        }
        if !main_lua::is_skipped_addon_subpath(sub) && main_lua::is_lua_rel_path(sub) {
            lua_script_count += 1;
            if lua_script_count > MAX_LUA_SCRIPTS {
                bail!("zip contains more than {MAX_LUA_SCRIPTS} Lua scripts");
            }
            let bytes = read_lua(&mut archive, *idx, rel, &mut actual_unpacked)?;
            total_lua_bytes = total_lua_bytes.saturating_add(bytes.len() as u64);
            if total_lua_bytes > MAX_TOTAL_LUA_BYTES {
                bail!(
                    "total Lua script size exceeds {} MiB",
                    MAX_TOTAL_LUA_BYTES / (1024 * 1024)
                );
            }
            let lint = main_lua::lint_lua_script(&bytes)
                .map_err(|why| anyhow::anyhow!("invalid ArcheAge Classic addon ({why})"))?;
            extra_lints.push((sub.to_string(), lint));
        } else {
            // Stream-decompress non-Lua entries to verify actual size and CRC32 against zip bombs.
            let mut entry = archive
                .by_index(*idx)
                .with_context(|| format!("reading {rel} from zip"))?;
            let declared = entry.size();
            let remaining = MAX_UNPACKED_BYTES.saturating_sub(actual_unpacked);
            let limit = declared.min(remaining).saturating_add(1);
            let copied = std::io::copy(&mut Read::take(&mut entry, limit), &mut std::io::sink())
                .with_context(|| format!("decompressing {rel} from zip"))?;
            if copied != declared {
                bail!("{rel} in zip has mismatched uncompressed size");
            }
            actual_unpacked = actual_unpacked.saturating_add(copied);
            if actual_unpacked > MAX_UNPACKED_BYTES {
                bail!(
                    "zip unpacks to more than {} MiB",
                    MAX_UNPACKED_BYTES / (1024 * 1024)
                );
            }
        }
    }

    let main_lua = main_lua::finalize_addon_validation(&root_name, &main_bytes, &sub_files, extra_lints)
        .map_err(|why| anyhow::anyhow!("invalid ArcheAge Classic addon ({why})"))?;

    Ok(ValidatedZip { root_name, main_lua })
}

fn inspect_zip_files(zip_path: &Path, expected_sha: &str) -> anyhow::Result<Vec<SubmissionFileEntry>> {
    let bytes = read_no_symlink(zip_path)?
        .ok_or_else(|| anyhow::anyhow!("staged zip {} missing", zip_path.display()))?;
    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha) {
        bail!("staged zip hash mismatch");
    }
    let mut archive = ZipArchive::new(Cursor::new(bytes)).context("opening staged zip")?;
    let mut items: Vec<(String, usize)> = Vec::new();
    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        if entry.is_dir() {
            continue;
        }
        let rel = entry
            .enclosed_name()
            .and_then(|p| p.to_str().map(|s| s.replace('\\', "/")))
            .unwrap_or_else(|| String::from_utf8_lossy(entry.name_raw()).into_owned());
        items.push((rel, i));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));

    let mut total_preview_bytes: usize = 0;
    let mut out = Vec::with_capacity(items.len());
    for (rel, idx) in items {
        let mut entry = archive.by_index(idx).context("reading zip entry")?;
        let size = entry.size();
        let is_text = is_previewable_text_path(&rel);
        let mut hasher = Sha256::new();
        let mut preview_buf = Vec::new();
        let mut truncated = false;
        let max_preview = if is_text {
            MAX_INSPECT_FILE_PREVIEW_BYTES
                .min(MAX_INSPECT_TOTAL_PREVIEW_BYTES.saturating_sub(total_preview_bytes))
        } else {
            0
        };
        let mut buf = [0u8; 8192];
        loop {
            let n = entry.read(&mut buf).context("reading staged zip file")?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            if is_text {
                if preview_buf.len() < max_preview {
                    let take = n.min(max_preview - preview_buf.len());
                    preview_buf.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        let preview = if is_text && (!preview_buf.is_empty() || size == 0) {
            total_preview_bytes = total_preview_bytes.saturating_add(preview_buf.len());
            // Trim any trailing incomplete UTF-8 sequence caused by byte truncation.
            let text = String::from_utf8(preview_buf)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            Some(text)
        } else {
            None
        };
        out.push(SubmissionFileEntry {
            path: rel,
            size,
            sha256,
            preview,
            truncated,
        });
    }
    Ok(out)
}

fn is_previewable_text_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    matches!(
        lower.rsplit('.').next(),
        Some("lua" | "txt" | "md" | "kdl" | "json" | "cfg" | "ini" | "toc" | "xml" | "yml" | "yaml")
    )
}

fn archive_live_release(dir: &Path, history_dir: &Path, id: &str, release: u64) -> anyhow::Result<()> {
    let live_zip = dir.join(format!("{id}.zip"));
    let Some(zip_bytes) = read_no_symlink(&live_zip)? else {
        return Ok(());
    };
    let live_kdl = dir.join(format!("{id}.kdl"));
    let kdl_bytes = read_no_symlink(&live_kdl)?;
    std::fs::create_dir_all(history_dir)?;
    write_atomic_file(&history_dir.join(format!("r{release}.zip")), &zip_bytes, true)?;
    if let Some(kb) = kdl_bytes {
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

fn read_history_entries(history_dir: &Path, addon_id: &str) -> anyhow::Result<Vec<AddonHistoryEntry>> {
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
        let Ok(Some(zip_bytes)) = read_no_symlink(&zip_path) else {
            continue;
        };
        let size = zip_bytes.len() as u64;
        let sha256 = hex::encode(Sha256::digest(&zip_bytes));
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

fn build_addon_kdl(
    r: &PublishedAddonRecord,
    existing: Option<&Config>,
    new_icon_uploaded: bool,
    min_data_release: Option<u64>,
) -> String {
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
        let list = r
            .keywords
            .iter()
            .map(|k| kdl_quote(k))
            .collect::<Vec<_>>()
            .join(" ");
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
        if let Some(ref data_key) = cfg.data_key {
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
        if !cfg.sync.is_empty() {
            out.push_str("sync {\n");
            for entry in &cfg.sync {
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
    }
    out
}

fn validate_tags(items: &[String]) -> Result<Vec<String>, PublishError> {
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

fn clean_keywords(items: &[String], max_items: usize, max_len: usize) -> Vec<String> {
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

fn clean_string_list(items: &[String], max_items: usize, max_len: usize) -> Vec<String> {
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

fn sweep_orphaned_staged_files(staged_dir: &Path, submissions: &[StoredSubmission]) {
    let active: HashSet<&str> = submissions
        .iter()
        .filter(|s| s.status == "pending")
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
            .any(|id| s == format!("{id}.zip") || s.starts_with(&format!("{id}.icon.")));
        if !keep {
            let _ = remove_no_symlink(&entry.path());
        }
    }
}

async fn remove_files_best_effort(paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        for p in paths {
            let _ = remove_no_symlink(&p);
        }
    })
    .await;
}

fn remove_no_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Ok(()),
        Ok(_) => std::fs::remove_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn append_private_line(path: &Path, line: &[u8]) -> anyhow::Result<()> {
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

pub(crate) fn read_no_symlink(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlink {}", path.display());
    }
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(Some(bytes))
}

fn write_atomic_file(path: &Path, bytes: &[u8], private_mode: bool) -> anyhow::Result<()> {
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
    if private_mode {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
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

fn random_hex(num_bytes: usize) -> anyhow::Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
    Ok(hex::encode(buf))
}

fn is_safe_hex_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_reserved_addon_id(id: &str) -> bool {
    let low = id.to_ascii_lowercase();
    matches!(low.as_str(), "client" | "publisher" | "data")
        || low.ends_with(".data")
        || zip_segment_problem(id).is_some()
}

fn catalog_has_id_or_path_collision(dir: &Path, id: &str, folder: &str) -> anyhow::Result<Option<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading catalog dir {}", dir.display())),
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if (ext.eq_ignore_ascii_case("zip") || ext.eq_ignore_ascii_case("sig"))
            && stem.eq_ignore_ascii_case(id)
        {
            return Ok(Some(format!("Addon ID {id:?} is already taken on this server.")));
        }
        if ext.eq_ignore_ascii_case("kdl") {
            if stem.eq_ignore_ascii_case(id) {
                return Ok(Some(format!("Addon ID {id:?} is already taken on this server.")));
            }
            if let Ok(Some(bytes)) = read_no_symlink(&path) {
                if bytes.len() <= crate::MAX_KDL_BYTES as usize {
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
    }
    Ok(None)
}

fn canonical_sig_key(user_id: &str, sig_b64: &str) -> Result<String, PublishError> {
    let raw = B64
        .decode(sig_b64.trim())
        .map_err(|_| PublishError::bad_request("Malformed signature."))?;
    Ok(format!("{user_id}:{}", hex::encode(raw)))
}

fn has_valid_image_magic(ext: &str, bytes: &[u8]) -> bool {
    match ext {
        "png" => bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "jpg" | "jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    }
}

pub(crate) fn zip_segment_problem(seg: &str) -> Option<&'static str> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Some("empty or traversal segment");
    }
    if seg.ends_with(' ') || seg.ends_with('.') {
        return Some("trailing space or dot (unsafe on Windows)");
    }
    if seg
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*'))
    {
        return Some("disallowed Windows path or control character");
    }
    // Reject Windows shell CLSID junction folders like `Addon.{21EC2020-3AEA-1069-A2DD-08002B30309D}`.
    if seg.contains(".{") && seg.ends_with('}') {
        return Some("Windows shell CLSID folder name");
    }
    // Reject macOS executable bundle suffixes that Finder/LaunchServices execute on open.
    let lower = seg.to_ascii_lowercase();
    if [
        ".app",
        ".workflow",
        ".action",
        ".pkg",
        ".mpkg",
        ".prefpane",
        ".bundle",
        ".command",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
    {
        return Some("disallowed macOS bundle suffix");
    }
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Some("reserved Windows device name");
    }
    None
}

fn sanitize_single_line(s: &str, max_chars: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_multiline(s: &str, max_bytes: usize) -> String {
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

fn is_valid_repo(repo: &str) -> bool {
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

fn is_valid_branch(branch: &str) -> bool {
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

fn is_valid_kofi(handle: &str) -> bool {
    !handle.is_empty()
        && handle.len() <= 64
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn prune_history<T>(items: &mut Vec<T>, max_len: usize, can_drop: impl Fn(&T) -> bool) -> Vec<T> {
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

fn dir_total_bytes(dir: &Path, skip_dir: Option<&Path>) -> u64 {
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

/// Verifies publish SQLite/state consistency against the live catalog directory (`addon-server verify`).
/// Returns `Ok(None)` if no publish state exists in `publish_dir`, or `Ok(Some(issues))`.
pub fn verify_publish_consistency(catalog_dir: &Path, publish_dir: &Path) -> anyhow::Result<Option<Vec<String>>> {
    let mut issues = Vec::new();
    let state = if let Some(db) = PublishDb::open_readonly(publish_dir)? {
        if let Err(e) = db.integrity_check() {
            issues.push(format!("{e:#}"));
        }
        db.load_all()?
    } else if let Some(bytes) = read_no_symlink(&publish_dir.join(crate::publish_db::LEGACY_STATE_JSON_FILE))? {
        serde_json::from_slice::<PersistedState>(&bytes)
            .with_context(|| format!("parsing legacy state.json in {}", publish_dir.display()))?
    } else {
        return Ok(None);
    };

    for (id, rec) in &state.addons {
        let zip_path = catalog_dir.join(format!("{id}.zip"));
        let kdl_path = catalog_dir.join(format!("{id}.kdl"));
        let sig_path = catalog_dir.join(format!("{id}.sig"));
        if !zip_path.is_file() {
            issues.push(format!("published addon {id:?} in DB is missing live {}", zip_path.display()));
        }
        if !sig_path.is_file() {
            issues.push(format!("published addon {id:?} in DB is missing live {}", sig_path.display()));
        }
        match read_no_symlink(&kdl_path) {
            Ok(Some(bytes)) => match std::str::from_utf8(&bytes)
                .ok()
                .and_then(|t| addon_shared::config::parse_config(t, id).ok())
            {
                Some(cfg) => {
                    if cfg.release != Some(rec.release) {
                        issues.push(format!(
                            "published addon {id:?} release mismatch: DB has {}, live KDL has {:?}",
                            rec.release, cfg.release
                        ));
                    }
                    if cfg.path != rec.path {
                        issues.push(format!(
                            "published addon {id:?} path mismatch: DB has {:?}, live KDL has {:?}",
                            rec.path, cfg.path
                        ));
                    }
                }
                None => issues.push(format!("published addon {id:?} has unreadable/invalid live KDL")),
            },
            Ok(None) => issues.push(format!("published addon {id:?} in DB is missing live {}", kdl_path.display())),
            Err(e) => issues.push(format!("published addon {id:?} KDL error: {e:#}")),
        }
    }

    let staged_dir = publish_dir.join("staged");
    let mut active_ids = HashSet::new();
    for sub in state.submissions.iter().filter(|s| s.status == "pending") {
        active_ids.insert(sub.submission_id.as_str());
        let staged_zip = staged_dir.join(format!("{}.zip", sub.submission_id));
        match read_no_symlink(&staged_zip) {
            Ok(Some(bytes)) => {
                let actual = hex::encode(Sha256::digest(&bytes));
                if !actual.eq_ignore_ascii_case(&sub.zip_sha256) {
                    issues.push(format!(
                        "pending submission {} ({}) staged zip SHA-256 mismatch",
                        sub.submission_id, sub.addon_id
                    ));
                }
            }
            Ok(None) => issues.push(format!(
                "pending submission {} ({}) is missing staged zip {}",
                sub.submission_id,
                sub.addon_id,
                staged_zip.display()
            )),
            Err(e) => issues.push(format!(
                "pending submission {} staged zip error: {e:#}",
                sub.submission_id
            )),
        }
    }

    if let Ok(rd) = std::fs::read_dir(&staged_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let keep = active_ids
                .iter()
                .any(|id| s == format!("{id}.zip") || s.starts_with(&format!("{id}.icon.")));
            if !keep {
                issues.push(format!("orphaned file in staged/: {s}"));
            }
        }
    }

    Ok(Some(issues))
}
