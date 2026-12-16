//! Per-server addon publishing, Ed25519 author key registration, and moderator review queue.

mod catalog_write;
mod collaborators;
mod keys;
mod manage;
mod promote;
mod quotas;
mod review;
mod submissions;
mod sync_files;
mod types;
mod zip_inspect;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, UNIX_EPOCH},
};

use addon_shared::{
    clean_rel_path,
    config::{Config, SyncConfigEntry},
    format_public_key, format_utc_timestamp_secs, has_valid_image_magic, is_safe_live_data_path,
    is_valid_discord_snowflake, is_valid_id, kdl_quote, main_lua, now_unix_secs, parse_public_key,
    path_segment_problem,
    publish::{
        verify_addon_manage_action, verify_collaborator_action, verify_key_registration, verify_submit_with_sync,
        verify_sync_file_remove, verify_sync_file_upsert, AddonHistoryEntry, AddonHistoryResponse, AddonManageResponse,
        AddonPublishMeta, CollaboratorActionRequest, CollaboratorActionResponse, CollaboratorInfo,
        CollaboratorRequestInfo, KeyChallengeResponse, PublishStatus, PublishSubmitRequest, PublishSubmitResponse,
        PublishSyncFileRemoveRequest, PublishSyncFileUpsertRequest, PublishedAddonSummary, PublishedSyncFileSummary,
        RegisterKeyRequest, RegisterKeyResponse, ReviewDecisionRequest, ReviewDecisionResponse, RollbackAddonRequest,
        SubmissionDiffLine, SubmissionDiffSummary, SubmissionFileEntry, SubmissionFilesResponse, SubmissionSummary,
        SubmitSyncDigestEntry, SubmitVerifyInput, SyncFileUpsertVerifyInput, TransferOwnerRequest,
        UnpublishAddonRequest, UpdateAddonPolicyRequest, MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_SYNC_FILE_BYTES,
        MAX_PUBLISH_ZIP_BYTES, PUBLISH_TIMESTAMP_WINDOW_SECS,
    },
};
use anyhow::{bail, Context};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, Semaphore};
use zeroize::Zeroizing;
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

use catalog_write::*;
pub(crate) use catalog_write::{is_reserved_addon_id, read_no_symlink, read_no_symlink_bounded};
use promote::{prune_unpublished_quarantine, CatalogRollbackSnapshot};
use sync_files::*;
pub use types::{validate_publish_webhook_url, PublishConfig, PublishError, PublishQuotas};
use types::{webhook_embed_for, PendingChallenge, PublishWebhook, SignedAction, StorageQuotaCheck};
pub(crate) use types::{
    AuditEntry, PersistedState, PublishMutationGuard, PublishedAddonRecord, RegisteredAuthorKey, StagedSyncFile,
    StoredSubmission, UploadPermit,
};
use zip_inspect::*;
pub(crate) use zip_inspect::{format_executable_warning, is_disallowed_native_executable};

pub(super) async fn run_blocking<F, T>(f: F) -> Result<T, PublishError>
where
    F: FnOnce() -> Result<T, PublishError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| PublishError::internal(e.into()))?
}

pub(super) async fn run_blocking_io<F, T>(f: F) -> Result<T, PublishError>
where
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| PublishError::internal(e.into()))?
        .map_err(PublishError::internal)
}

pub(super) async fn lookup_guild_username(
    auth: Option<&DiscordAuth>,
    user_id: &str,
    not_member_msg: &str,
) -> Result<Option<String>, PublishError> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    match auth.lookup_guild_member_username(user_id).await {
        Ok(Some(name)) => Ok(Some(name)),
        Ok(None) => Err(PublishError::bad_request(not_member_msg)),
        Err(_) => Err(PublishError::service_unavailable(
            "Could not verify Discord guild membership right now; please retry shortly.",
        )),
    }
}
const MAX_SYNC_FILES_PER_ADDON: usize = 32;

const MAX_CHALLENGES: usize = 512;
const MAX_CHALLENGES_PER_USER: usize = 5;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const MAX_REPLAY_ENTRIES: usize = 4_096;
const MAX_ZIP_ENTRIES: usize = 20_000;
const MAX_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TOTAL_LUA_BYTES: u64 = 32 * 1024 * 1024;
const MAX_LUA_SCRIPTS: usize = 512;
const MAX_CONCURRENT_SUBMITS: usize = 3;
const MAX_CONCURRENT_INSPECTS: usize = 2;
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

pub struct PublishService {
    config: PublishConfig,
    quotas: PublishQuotas,
    webhook: Option<Arc<PublishWebhook>>,
    /// SQLite WAL backing store (`state_dir/publish.db`).
    db: Arc<PublishDb>,
    /// Serializes state mutations, file writes, and counter-signing.
    write_lock: tokio::sync::Mutex<()>,
    /// In-memory mirror of SQLite state so read endpoints never block on disk I/O or writes.
    state: Arc<RwLock<PersistedState>>,
    /// Caps concurrent CPU/memory-heavy base64 + zip + Lua validation work.
    submit_semaphore: Arc<Semaphore>,
    /// Caps each Discord user to at most 1 in-flight upload so one user cannot starve `submit_semaphore`.
    active_uploaders: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Caps concurrent reviewer zip diff / file inspection jobs.
    inspect_semaphore: Arc<Semaphore>,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    /// Maps `action:user_id` to expiration instants (`now + window`) so heterogeneous windows prune cleanly.
    rate_limits: Mutex<HashMap<String, Vec<Instant>>>,
    expired_submissions_total: AtomicU64,
    /// Set once graceful shutdown starts; rejects new publish mutations with 503 Service Unavailable.
    shutting_down: AtomicBool,
    /// Read-locked by active detached publish mutations and write-locked during shutdown to drain them.
    mutation_gate: Arc<RwLock<()>>,
}

impl PublishService {
    pub fn new(config: PublishConfig) -> anyhow::Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(config.state_dir.join("staged"))
            .with_context(|| format!("creating publish state dir {}", config.state_dir.display()))?;
        std::fs::create_dir_all(config.state_dir.join("history"))
            .with_context(|| format!("creating publish history dir {}", config.state_dir.display()))?;
        let db = Arc::new(PublishDb::open(&config.state_dir)?);
        let mut initial = db.load_all()?;
        for sub in &mut initial.submissions {
            if sub.status != "pending" && !sub.meta.long_description.is_empty() {
                sub.meta.long_description.clear();
                sub.meta.long_description.shrink_to_fit();
            }
        }
        sweep_orphaned_staged_files(&config.state_dir.join("staged"), &initial.submissions);
        Ok(PublishService {
            config,
            quotas: PublishQuotas::default(),
            webhook: None,
            db,
            write_lock: tokio::sync::Mutex::new(()),
            state: Arc::new(RwLock::new(initial)),
            submit_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SUBMITS)),
            active_uploaders: Arc::default(),
            inspect_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_INSPECTS)),
            challenges: Mutex::default(),
            rate_limits: Mutex::default(),
            expired_submissions_total: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
            mutation_gate: Arc::new(RwLock::new(())),
        })
    }

    /// Configures per-user/global storage & count quotas and pending submission expiration TTL.
    pub fn with_quotas(mut self, quotas: PublishQuotas) -> Self {
        self.quotas = quotas;
        self
    }

    /// Configures an optional Discord webhook notified asynchronously on moderation & catalog events.
    pub fn with_webhook_url(mut self, url: &str, allow_loopback_http: bool) -> anyhow::Result<Self> {
        let validated = validate_publish_webhook_url(url, allow_loopback_http)?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(30))
            .user_agent(concat!("addon-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("building publish webhook HTTP client")?;
        self.webhook = Some(Arc::new(PublishWebhook {
            url: Zeroizing::new(validated),
            http,
        }));
        Ok(self)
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
        !self.config.reviewer_roles.is_empty() && member.roles.iter().any(|r| self.config.reviewer_roles.contains(r))
    }

    /// Number of non-expired pending addon submissions and collaborator requests awaiting review.
    pub async fn pending_review_count(&self) -> usize {
        let st = self.state.read().await;
        let ttl_secs = self.quotas.pending_ttl.as_secs() as i64;
        let cutoff = (ttl_secs > 0).then(|| now_unix_secs().saturating_sub(ttl_secs));
        let subs = st
            .submissions
            .iter()
            .filter(|s| {
                if s.status != "pending" {
                    return false;
                }
                if let Some(cutoff) = cutoff {
                    let created = addon_shared::parse_utc_timestamp_secs(&s.created_at).unwrap_or(0);
                    if created > 0 && created <= cutoff {
                        return false;
                    }
                }
                true
            })
            .count();
        let collabs = st
            .collaborator_requests
            .iter()
            .filter(|c| c.status == "pending")
            .count();
        subs + collabs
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

    fn staged_sync_dir(&self, submission_id: &str) -> PathBuf {
        self.config
            .state_dir
            .join("staged")
            .join(format!("{submission_id}_sync"))
    }

    fn collect_staged_cleanup_paths(&self, sub: &StoredSubmission, out: &mut Vec<PathBuf>) {
        out.push(self.staged_zip_path(&sub.submission_id));
        if let Some(ref ext) = sub.icon_ext {
            out.push(self.staged_icon_path(&sub.submission_id, ext));
        }
        if !sub.sync_files.is_empty() {
            out.push(self.staged_sync_dir(&sub.submission_id));
        }
    }

    fn history_addon_dir(&self, addon_id: &str) -> PathBuf {
        self.config.state_dir.join("history").join(addon_id)
    }

    pub(super) fn unpublished_quarantine_dir(&self) -> PathBuf {
        self.config.state_dir.join("unpublished")
    }

    fn acquire_upload_permit(&self, user_id: &str) -> Result<UploadPermit, PublishError> {
        {
            let mut active = self.active_uploaders.lock().unwrap();
            if !active.insert(user_id.to_string()) {
                return Err(PublishError::too_many_requests(
                    "You already have an upload in progress; wait for it to finish before starting another.",
                ));
            }
        }
        match self.submit_semaphore.clone().try_acquire_owned() {
            Ok(permit) => Ok(UploadPermit {
                _permit: permit,
                active_uploaders: Arc::clone(&self.active_uploaders),
                user_id: user_id.to_string(),
            }),
            Err(_) => {
                self.active_uploaders.lock().unwrap().remove(user_id);
                Err(PublishError::too_many_requests(
                    "Server is busy validating other addon uploads; please retry in a moment.",
                ))
            }
        }
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Registers an in-flight publish mutation, rejecting new mutations once graceful shutdown begins.
    pub(crate) fn begin_mutation(&self) -> Result<PublishMutationGuard, PublishError> {
        if self.shutting_down.load(Ordering::SeqCst) {
            return Err(PublishError::service_unavailable(
                "Server is shutting down; please retry shortly.",
            ));
        }
        let permit = Arc::clone(&self.mutation_gate)
            .try_read_owned()
            .map_err(|_| PublishError::service_unavailable("Server is shutting down; please retry shortly."))?;
        if self.shutting_down.load(Ordering::SeqCst) {
            drop(permit);
            return Err(PublishError::service_unavailable(
                "Server is shutting down; please retry shortly.",
            ));
        }
        Ok(PublishMutationGuard { _permit: permit })
    }

    /// Pre-body guard for `POST /api/publish/submit`: checks publish role, per-user rate limit,
    /// linked author key, and acquires an owned validation semaphore permit BEFORE buffering 48 MiB.
    pub(crate) async fn acquire_submit_precheck(&self, member: &VerifiedMember) -> Result<UploadPermit, PublishError> {
        if self.is_shutting_down() {
            return Err(PublishError::service_unavailable(
                "Server is shutting down; please retry shortly.",
            ));
        }
        self.check_can_submit(member)?;
        self.check_user_rate_limit("submit", &member.user.id, 20, Duration::from_secs(600))?;
        {
            let st = self.state.read().await;
            if !st.keys.contains_key(&member.user.id) {
                return Err(PublishError::forbidden(
                    "No author signing key is linked to your Discord account on this server. Link a key first.",
                ));
            }
        }
        self.acquire_upload_permit(&member.user.id)
    }

    /// Pre-body guard for `POST /api/publish/addon/sync/upsert`: checks publish role, per-user rate limit,
    /// review-updates policy, author key presence for non-reviewers, and acquires a semaphore permit
    /// BEFORE buffering 12 MiB.
    pub(crate) async fn acquire_sync_upsert_precheck(
        &self,
        member: &VerifiedMember,
    ) -> Result<UploadPermit, PublishError> {
        if self.is_shutting_down() {
            return Err(PublishError::service_unavailable(
                "Server is shutting down; please retry shortly.",
            ));
        }
        self.check_user_rate_limit("sync_file", &member.user.id, 30, Duration::from_secs(60))?;
        self.check_can_submit(member)?;
        let is_reviewer = self.is_reviewer(member);
        if !is_reviewer && self.config.review_updates {
            return Err(PublishError::forbidden(
                "This server requires moderator review for addon updates; ask a server reviewer to manage synced files.",
            ));
        }
        if !is_reviewer {
            let st = self.state.read().await;
            let reg = st
                .keys
                .get(&member.user.id)
                .ok_or_else(|| PublishError::forbidden("Link an author signing key before managing synced files."))?;
            if reg.force_review_next {
                return Err(PublishError::forbidden(
                    "Your author key was recently rotated and requires a moderator-approved submission before managing synced files.",
                ));
            }
        }
        self.acquire_upload_permit(&member.user.id)
    }

    pub(crate) async fn snapshot_state(&self) -> PersistedState {
        self.state.read().await.clone()
    }

    /// Commits a targeted ACID SQLite WAL transaction on a blocking thread and updates the in-memory mirror
    /// inside an uncancellable task so dropping the caller future cannot diverge SQLite from `self.state`.
    pub(crate) async fn commit_tx<F>(&self, state: PersistedState, tx_fn: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut DbTx<'_>) -> anyhow::Result<()> + Send + 'static,
    {
        let db = Arc::clone(&self.db);
        let mut state_guard = Arc::clone(&self.state).write_owned().await;
        tokio::spawn(async move {
            tokio::task::spawn_blocking(move || db.write_tx(tx_fn))
                .await
                .context("SQLite publish transaction task failed")??;
            *state_guard = state;
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("publish commit task panicked")?
    }

    pub(super) async fn audit(
        &self,
        action: &'static str,
        actor: &VerifiedMember,
        addon_id: Option<&str>,
        target_id: Option<&str>,
        outcome: &'static str,
        detail: impl Into<String>,
    ) {
        self.append_audit_log(AuditEntry {
            timestamp: format_utc_timestamp_secs(now_unix_secs()),
            action,
            actor_id: actor.user.id.clone(),
            actor_name: actor.user.username.clone(),
            addon_id: addon_id.map(str::to_string),
            target_id: target_id.map(str::to_string),
            outcome,
            detail: detail.into(),
        })
        .await;
    }

    async fn append_audit_log(&self, entry: AuditEntry) {
        tracing::info!(
            action = entry.action,
            actor_id = %entry.actor_id,
            actor = %entry.actor_name,
            addon_id = ?entry.addon_id,
            target_id = ?entry.target_id,
            outcome = entry.outcome,
            detail = %entry.detail,
            "publish audit event"
        );
        if let (Some(wh), Some(payload)) = (self.webhook.as_ref().map(Arc::clone), webhook_embed_for(&entry)) {
            let action = entry.action;
            tokio::spawn(async move {
                match wh.http.post(wh.url.as_str()).json(&payload).send().await {
                    Ok(resp) if !resp.status().is_success() => {
                        tracing::warn!(
                            action,
                            status = resp.status().as_u16(),
                            "Discord publish webhook returned non-success status"
                        );
                    }
                    Err(e) => {
                        let err = e.without_url();
                        tracing::warn!(action, error = %err, "Discord publish webhook delivery failed");
                    }
                    Ok(_) => {}
                }
            });
        }
        let db = Arc::clone(&self.db);
        let res = tokio::task::spawn_blocking(move || db.insert_audit_entry(&entry)).await;
        if let Err(e) = res {
            tracing::error!(error = %e, "publish audit log join error");
        } else if let Ok(Err(e)) = res {
            tracing::error!(error = %format!("{e:#}"), "publish audit log write error");
        }
    }

    /// Expires abandoned pending submissions older than `quotas.pending_ttl` and deletes their staged files.
    /// Also prunes old quarantined directories under `state_dir/unpublished/`.
    pub async fn sweep_expired_submissions(&self) -> usize {
        if self.is_shutting_down() {
            return 0;
        }
        let unpublished_dir = self.unpublished_quarantine_dir();
        let _ = tokio::task::spawn_blocking(move || prune_unpublished_quarantine(&unpublished_dir)).await;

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

    /// Marks the service as shutting down, waits for any in-flight publish mutations and commits,
    /// and truncates the SQLite WAL cleanly before shutdown.
    /// Returns `(busy, log, checkpointed)` from `PRAGMA wal_checkpoint(TRUNCATE)`.
    pub async fn shutdown(&self) -> anyhow::Result<(i64, i64, i64)> {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _mutation_gate = match tokio::time::timeout(Duration::from_secs(10), self.mutation_gate.write()).await {
            Ok(g) => Some(g),
            Err(_) => {
                tracing::warn!("timed out waiting for in-flight publish mutations during shutdown");
                None
            }
        };
        let _write_guard = match tokio::time::timeout(Duration::from_secs(10), self.write_lock.lock()).await {
            Ok(g) => Some(g),
            Err(_) => {
                tracing::warn!("timed out acquiring publish write lock during shutdown");
                None
            }
        };
        let _state_guard = match tokio::time::timeout(Duration::from_secs(10), self.state.write()).await {
            Ok(g) => Some(g),
            Err(_) => {
                tracing::warn!("timed out acquiring publish state write lock during shutdown");
                None
            }
        };
        let db = Arc::clone(&self.db);
        tokio::task::spawn_blocking(move || db.checkpoint_truncate())
            .await
            .context("SQLite publish WAL checkpoint task failed")?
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
                sub.mark_terminal("expired");
                sub.review_note = "Expired: pending submission exceeded review TTL.".into();
                self.collect_staged_cleanup_paths(sub, &mut paths);
                expired.push(sub.clone());
            }
        }
        (expired, paths)
    }

    /// Periodically prunes expired challenges/rate limits, shrinks map slack, and trims SQLite WAL/cache.
    pub async fn sweep_idle_memory(&self) {
        let now = Instant::now();
        {
            let mut ch = self.challenges.lock().unwrap();
            ch.retain(|_, c| now.duration_since(c.created_at) < CHALLENGE_TTL);
            if ch.capacity() > 64 && ch.len() * 4 < ch.capacity() {
                ch.shrink_to(64);
            }
        }
        {
            let mut rl = self.rate_limits.lock().unwrap();
            rl.retain(|_, expiries| {
                expiries.retain(|exp| now < *exp);
                !expiries.is_empty()
            });
            if rl.capacity() > 64 && rl.len() * 4 < rl.capacity() {
                rl.shrink_to(64);
            }
        }
        let db = Arc::clone(&self.db);
        let _ = tokio::task::spawn_blocking(move || db.trim_memory()).await;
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
            (dir_total_bytes(&staged_dir, None), dir_total_bytes(&history_dir, None))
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
                let is_collab = addon.collaborators.iter().any(|c| c.discord_id == member.user.id);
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
                my_addons.push(addon.to_summary(is_owner, is_collab, pending_collaborators));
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
            if let Ok((mut meta_map, extra)) = tokio::task::spawn_blocking(move || {
                let mut map: HashMap<String, CatalogAddonOverlay> = HashMap::new();
                for aid in tracked_ids {
                    if let Some(overlay) = read_catalog_addon_overlay(&dir, &aid) {
                        map.insert(aid, overlay);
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
                    if let Some(overlay) = meta_map.remove(&addon.id) {
                        overlay.apply(addon);
                    }
                }
                my_addons.extend(extra);
            }
        }
        my_addons.sort_by(|a, b| a.id.cmp(&b.id));

        let guild_roles = if is_reviewer {
            if let Some(auth) = app_state.and_then(|s| s.auth.as_deref()) {
                auth.list_guild_roles().await
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        Ok(PublishStatus {
            enabled: true,
            review_updates: self.config.review_updates,
            is_reviewer,
            registered_key,
            my_addons,
            my_submissions,
            pending_reviews,
            pending_collaborator_reviews,
            guild_roles,
        })
    }
}

/// Reads recorded audit action names from `publish_dir/publish.db` (empty when absent).
#[doc(hidden)]
pub fn read_audit_actions(publish_dir: &Path) -> anyhow::Result<Vec<String>> {
    match PublishDb::open_readonly(publish_dir)? {
        Some(db) => db.list_audit_actions(),
        None => Ok(Vec::new()),
    }
}

/// Verifies publish SQLite consistency against the live catalog directory (`addon-server verify`).
/// Returns `Ok(None)` if no `publish.db` exists in `publish_dir`, or `Ok(Some(issues))`.
pub fn verify_publish_consistency(catalog_dir: &Path, publish_dir: &Path) -> anyhow::Result<Option<Vec<String>>> {
    let Some(db) = PublishDb::open_readonly(publish_dir)? else {
        return Ok(None);
    };
    let mut issues = Vec::new();
    if let Err(e) = db.integrity_check() {
        issues.push(format!("{e:#}"));
    }
    let state = db.load_all()?;

    for (id, rec) in &state.addons {
        let zip_path = catalog_dir.join(format!("{id}.zip"));
        let kdl_path = catalog_dir.join(format!("{id}.kdl"));
        let sig_path = catalog_dir.join(format!("{id}.sig"));
        if !zip_path.is_file() {
            issues.push(format!(
                "published addon {id:?} in DB is missing live {}",
                zip_path.display()
            ));
        }
        if !sig_path.is_file() {
            issues.push(format!(
                "published addon {id:?} in DB is missing live {}",
                sig_path.display()
            ));
        }
        match read_catalog_kdl(catalog_dir, id) {
            Ok(Some((_, cfg))) => {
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
            Ok(None) => issues.push(format!(
                "published addon {id:?} in DB is missing live {}",
                kdl_path.display()
            )),
            Err(e) => issues.push(format!("published addon {id:?} KDL error: {e:#}")),
        }
    }

    let staged_dir = publish_dir.join("staged");
    let mut active_ids = HashSet::new();
    let mut active_sync_ids = HashSet::new();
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
        if !sub.sync_files.is_empty() {
            active_sync_ids.insert(sub.submission_id.as_str());
            let sync_dir = staged_dir.join(format!("{}_sync", sub.submission_id));
            for sf in &sub.sync_files {
                let sf_path = sync_dir.join(&sf.staged_name);
                match read_no_symlink(&sf_path) {
                    Ok(Some(bytes)) => {
                        let actual = hex::encode(Sha256::digest(&bytes));
                        if !actual.eq_ignore_ascii_case(&sf.sha256) {
                            issues.push(format!(
                                "pending submission {} ({}) staged sync file {:?} SHA-256 mismatch",
                                sub.submission_id, sub.addon_id, sf.target
                            ));
                        }
                    }
                    Ok(None) => issues.push(format!(
                        "pending submission {} ({}) is missing staged sync file {}",
                        sub.submission_id,
                        sub.addon_id,
                        sf_path.display()
                    )),
                    Err(e) => issues.push(format!(
                        "pending submission {} staged sync file {:?} error: {e:#}",
                        sub.submission_id, sf.target
                    )),
                }
            }
        }
    }

    if let Ok(rd) = std::fs::read_dir(&staged_dir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let keep = active_ids
                .iter()
                .any(|id| s == format!("{id}.zip") || s.starts_with(&format!("{id}.icon.")))
                || active_sync_ids.iter().any(|id| s == format!("{id}_sync"));
            if !keep {
                issues.push(format!("orphaned file in staged/: {s}"));
            }
        }
    }

    Ok(Some(issues))
}
