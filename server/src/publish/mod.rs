//! Per-server addon publishing, Ed25519 author key registration, and moderator review queue.

mod catalog_write;
mod collaborators;
mod manage;
mod review;
mod submissions;
mod sync_files;
mod zip_inspect;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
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
        CollaboratorActionRequest, CollaboratorActionResponse, CollaboratorInfo, CollaboratorRequestInfo,
        KeyChallengeResponse, PublishStatus, PublishSubmitRequest, PublishSubmitResponse, PublishSyncFileRemoveRequest,
        PublishSyncFileUpsertRequest, PublishedAddonSummary, PublishedSyncFileSummary, RegisterKeyRequest,
        RegisterKeyResponse, ReviewDecisionRequest, ReviewDecisionResponse, RollbackAddonRequest, SubmissionDiffLine,
        SubmissionDiffSummary, SubmissionFileEntry, SubmissionFilesResponse, SubmissionSummary, SubmitSyncDigestEntry,
        SubmitVerifyInput, SyncFileUpsertVerifyInput, TransferOwnerRequest, UnpublishAddonRequest,
        UpdateAddonPolicyRequest, MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_SYNC_FILE_BYTES, MAX_PUBLISH_ZIP_BYTES,
        PUBLISH_TIMESTAMP_WINDOW_SECS,
    },
};
use anyhow::{bail, Context};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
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
use sync_files::*;
pub(crate) use zip_inspect::is_disallowed_native_executable;
use zip_inspect::*;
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
        tracing::error!(error = %format!("{err:#}"), "internal publish error");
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
pub(crate) struct StagedSyncFile {
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) live: bool,
    pub(crate) size: u64,
    pub(crate) sha256: String,
    pub(crate) staged_name: String,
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
    #[serde(default)]
    pub(crate) submitter_key: String,
    pub(crate) is_update: bool,
    pub(crate) status: String,
    pub(crate) zip_size: u64,
    pub(crate) zip_sha256: String,
    #[serde(default)]
    pub(crate) icon_ext: Option<String>,
    #[serde(default)]
    pub(crate) lua_warnings: Vec<String>,
    #[serde(default)]
    pub(crate) sync_files: Vec<StagedSyncFile>,
    pub(crate) created_at: String,
    #[serde(default)]
    pub(crate) review_note: String,
}

impl StoredSubmission {
    pub(crate) fn mark_terminal(&mut self, status: &str) {
        self.status = status.into();
        self.long_description.clear();
        self.long_description.shrink_to_fit();
    }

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
            sync_files: self
                .sync_files
                .iter()
                .map(|sf| PublishedSyncFileSummary {
                    path: sf.target.clone(),
                    target: sf.target.clone(),
                    live: sf.live,
                    size: sf.size,
                })
                .collect(),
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

struct PublishWebhook {
    url: Zeroizing<String>,
    http: reqwest::Client,
}

/// Validates a Discord webhook URL (`https://discord.com/api/webhooks/<id>/<token>`).
/// When `allow_loopback_http` is true (`--dev-http` / tests), loopback `http://` URLs are also permitted.
pub fn validate_publish_webhook_url(raw: &str, allow_loopback_http: bool) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        bail!("publish webhook URL must be a non-empty URL without control characters");
    }
    let url = reqwest::Url::parse(trimmed).context("publish webhook URL is not a valid URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("publish webhook URL must not contain embedded credentials");
    }
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    match url.scheme() {
        "https" => {
            let allowed_host = matches!(
                host.as_str(),
                "discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com"
            );
            if !allowed_host {
                bail!("publish webhook URL must point to discord.com/api/webhooks/...");
            }
            let rest = url
                .path()
                .strip_prefix("/api/webhooks/")
                .ok_or_else(|| anyhow::anyhow!("publish webhook URL path must start with /api/webhooks/"))?;
            let mut parts = rest.split('/').filter(|s| !s.is_empty());
            let (Some(id), Some(tok)) = (parts.next(), parts.next()) else {
                bail!("publish webhook URL must include both webhook ID and token");
            };
            if !is_valid_discord_snowflake(id) || tok.len() < 16 {
                bail!("publish webhook URL has an invalid webhook ID or token");
            }
        }
        "http" if allow_loopback_http && addon_shared::is_loopback_host(&host) => {}
        _ => bail!("publish webhook URL must use https://discord.com/api/webhooks/..."),
    }
    Ok(url.into())
}

fn webhook_embed_for(entry: &AuditEntry) -> Option<serde_json::Value> {
    let (title, color) = match entry.action {
        "submit_queued" => ("New addon submission pending review", 0xF59E0Bu32),
        "submit_published" => ("Addon update published", 0x22C55Eu32),
        "collab_requested" => ("Collaborator request pending review", 0xF59E0Bu32),
        "review_submission_approved" => ("Addon submission approved", 0x22C55Eu32),
        "review_submission_rejected" => ("Addon submission rejected", 0xEF4444u32),
        "review_collab_approved" => ("Collaborator request approved", 0x22C55Eu32),
        "review_collab_rejected" => ("Collaborator request rejected", 0xEF4444u32),
        "addon_unpublished" => ("Addon unpublished", 0xEF4444u32),
        "addon_transferred" => ("Addon ownership transferred", 0x3B82F6u32),
        "addon_rolled_back" => ("Addon rolled back", 0xF59E0Bu32),
        _ => return None,
    };
    let mut fields = vec![serde_json::json!({
        "name": "Actor",
        "value": format!("{} (`{}`)", entry.actor_name, entry.actor_id),
        "inline": true,
    })];
    if let Some(ref addon_id) = entry.addon_id {
        fields.push(serde_json::json!({
            "name": "Addon",
            "value": format!("`{addon_id}`"),
            "inline": true,
        }));
    }
    if let Some(ref target_id) = entry.target_id {
        fields.push(serde_json::json!({
            "name": "Target",
            "value": format!("`{target_id}`"),
            "inline": true,
        }));
    }
    let detail = if entry.detail.is_empty() {
        entry.outcome.to_string()
    } else {
        entry.detail.chars().take(1000).collect()
    };
    Some(serde_json::json!({
        "allowed_mentions": { "parse": [] },
        "embeds": [{
            "title": title,
            "description": detail,
            "color": color,
            "fields": fields,
            "timestamp": entry.timestamp,
        }]
    }))
}

/// Owned upload concurrency guard combining a global semaphore permit and a per-user active-upload slot.
pub(crate) struct UploadPermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
    active_uploaders: Arc<Mutex<std::collections::HashSet<String>>>,
    user_id: String,
}

impl Drop for UploadPermit {
    fn drop(&mut self) {
        let mut active = self.active_uploaders.lock().unwrap();
        active.remove(&self.user_id);
        if active.capacity() > 64 && active.len() * 4 < active.capacity() {
            active.shrink_to(64);
        }
    }
}

pub struct PublishService {
    config: PublishConfig,
    quotas: PublishQuotas,
    webhook: Option<Arc<PublishWebhook>>,
    /// SQLite WAL backing store (`state_dir/publish.db`).
    db: Arc<PublishDb>,
    /// Serializes state mutations, file writes, and counter-signing.
    write_lock: tokio::sync::Mutex<()>,
    /// In-memory mirror of SQLite state so read endpoints never block on disk I/O or writes.
    state: RwLock<PersistedState>,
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
            if sub.status != "pending" && !sub.long_description.is_empty() {
                sub.long_description.clear();
                sub.long_description.shrink_to_fit();
            }
        }
        sweep_orphaned_staged_files(&config.state_dir.join("staged"), &initial.submissions);
        Ok(PublishService {
            config,
            quotas: PublishQuotas::default(),
            webhook: None,
            db,
            write_lock: tokio::sync::Mutex::new(()),
            state: RwLock::new(initial),
            submit_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SUBMITS)),
            active_uploaders: Arc::default(),
            inspect_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_INSPECTS)),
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

    /// Pre-body guard for `POST /api/publish/submit`: checks publish role, per-user rate limit,
    /// linked author key, and acquires an owned validation semaphore permit BEFORE buffering 48 MiB.
    pub(crate) async fn acquire_submit_precheck(&self, member: &VerifiedMember) -> Result<UploadPermit, PublishError> {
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
                        tracing::warn!(action, error = %e, "Discord publish webhook delivery failed");
                    }
                    Ok(_) => {}
                }
            });
        }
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
            tracing::error!(error = %e, "publish audit log join error");
        } else if let Ok(Err(e)) = res {
            tracing::error!(error = %format!("{e:#}"), "publish audit log write error");
        }
    }

    /// Expires abandoned pending submissions older than `quotas.pending_ttl` and deletes their staged files.
    /// Also prunes old quarantined directories under `state_dir/unpublished/`.
    pub async fn sweep_expired_submissions(&self) -> usize {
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
                    require_auth: false,
                    require_roles: Vec::new(),
                    warning: String::new(),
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
            if let Ok((meta_map, extra)) = tokio::task::spawn_blocking(move || {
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
                    if let Some(overlay) = meta_map.get(&addon.id) {
                        addon.sync_files = overlay.sync_files.clone();
                        addon.require_auth = overlay.require_auth;
                        addon.require_roles = overlay.require_roles.clone();
                        addon.warning = overlay.warning.clone();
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
        let mut force_review_next =
            !self.is_reviewer(member) && st.keys.get(&member.user.id).is_some_and(|k| k.force_review_next);
        let mut audit_action: &'static str = "key_register";
        let mut audit_detail = String::new();
        if let Some(existing) = st.keys.get(&member.user.id) {
            if existing.public_key != canonical_pub {
                if !req.replace {
                    return Err(PublishError::conflict(
                        "Your Discord account already has a different signing key linked. Use Replace Key to rotate it.",
                    ));
                }
                if let Some(old_sig) = req
                    .old_key_signature
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let old_vk = parse_public_key(&existing.public_key)
                        .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
                    verify_key_registration(&member.user.id, &challenge.nonce, &canonical_pub, old_sig, &old_vk)
                        .map_err(|p| {
                            PublishError::forbidden(format!("Previous key continuity signature failed: {p}."))
                        })?;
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
}

struct SignedAction<'a> {
    action: &'a str,
    addon_id: &'a str,
    target: &'a str,
    timestamp: i64,
    signature: &'a str,
}

impl PublishService {
    fn verify_owner_collab_signature(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        act: &SignedAction<'_>,
    ) -> Result<String, PublishError> {
        let reg = st
            .keys
            .get(&member.user.id)
            .ok_or_else(|| PublishError::forbidden("Link an author signing key before managing collaborators."))?;
        if !self.is_reviewer(member) && reg.force_review_next {
            return Err(PublishError::forbidden(
                "Your author key was recently rotated and requires a moderator-approved submission before managing collaborators.",
            ));
        }
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        verify_collaborator_action(
            act.action,
            &member.user.id,
            act.addon_id,
            act.target,
            act.timestamp,
            act.signature,
            &vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Owner signature verification failed: {p}.")))?;
        Self::check_timestamp_and_not_replayed(st, &member.user.id, act.timestamp, act.signature)
    }

    fn verify_owner_or_reviewer_manage_action(
        &self,
        st: &PersistedState,
        member: &VerifiedMember,
        addon: &PublishedAddonRecord,
        act: &SignedAction<'_>,
    ) -> Result<Option<String>, PublishError> {
        let is_owner = addon.owner_id == member.user.id;
        let is_reviewer = self.is_reviewer(member);
        if !is_owner && !is_reviewer {
            return Err(PublishError::forbidden(
                "Only the addon owner or a server reviewer can perform this action.",
            ));
        }
        // Moderators with a reviewer role may act with fresh Discord auth alone when no author signature is supplied.
        if is_reviewer && act.signature.trim().is_empty() {
            return Ok(None);
        }
        let reg = st
            .keys
            .get(&member.user.id)
            .ok_or_else(|| PublishError::forbidden("Link an author signing key before managing published addons."))?;
        if !is_reviewer && reg.force_review_next {
            return Err(PublishError::forbidden(
                "Your author key was recently rotated and requires a moderator-approved submission before managing published addons.",
            ));
        }
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        verify_addon_manage_action(
            act.action,
            &member.user.id,
            act.addon_id,
            act.target,
            act.timestamp,
            act.signature,
            &vk,
        )
        .map_err(|p| PublishError::forbidden(format!("Author signature verification failed: {p}.")))?;
        let key = Self::check_timestamp_and_not_replayed(st, &member.user.id, act.timestamp, act.signature)?;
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
        staged_sync_files: Vec<(String, bool, Vec<u8>)>,
    ) -> Result<u64, PublishError> {
        let _listing_guard = app_state.listing_build.lock().await;
        let dir = app_state.dir.clone();
        let zip_path = dir.join(format!("{}.zip", record.id));
        let kdl_path = dir.join(format!("{}.kdl", record.id));
        let pub_path = dir.join(crate::PUBLISHER_KEY_FILE);
        let history_dir = self.history_addon_dir(&record.id);
        let expected_vk = self.config.signing_key.verifying_key();
        let expected_data_vk = self.config.effective_data_signing_key().verifying_key();
        let our_data_pub = format_public_key(&expected_data_vk);
        let id = record.id.clone();

        // Read existing KDL (to preserve operator policies and monotonic release), verify publisher.pub,
        // merge any incoming synced files, and verify the incoming zip does not collide with synced files.
        let incoming_sync_meta: Vec<(String, bool)> = staged_sync_files
            .iter()
            .map(|(t, live, _)| (t.clone(), *live))
            .collect();
        struct PreparedCatalogSync {
            existing_cfg: Option<Config>,
            merged_sync: Vec<SyncConfigEntry>,
            case_rename_removals: Vec<String>,
            old_paths_to_prune: Vec<String>,
            touched_live: bool,
            has_existing_data_sig: bool,
            disk_release: u64,
            min_data_release_floor: u64,
        }
        let prepared = {
            let dir_check = (*dir).clone();
            let kdl_check = kdl_path.clone();
            let pub_check = pub_path.clone();
            let id_check = id.clone();
            let zip_check = Arc::clone(&zip_bytes);
            tokio::task::spawn_blocking(
                move || -> Result<PreparedCatalogSync, PublishError> {
                    if let Some(pub_bytes) = read_no_symlink(&pub_check).map_err(PublishError::internal)? {
                        let pub_text = std::str::from_utf8(&pub_bytes).map_err(|e| {
                            PublishError::internal(anyhow::anyhow!("{} is not valid UTF-8: {e}", pub_check.display()))
                        })?;
                        if parse_public_key(pub_text) != Some(expected_vk) {
                            return Err(PublishError::internal(anyhow::anyhow!(
                                "{} does not match the configured --publish-key; refusing to write unsigned catalog files",
                                pub_check.display()
                            )));
                        }
                    }
                    let existing_cfg = match read_no_symlink(&kdl_check).map_err(PublishError::internal)? {
                        Some(bytes) if bytes.len() <= crate::MAX_KDL_BYTES as usize => {
                            let text = std::str::from_utf8(&bytes).map_err(|e| {
                                PublishError::internal(anyhow::anyhow!("{} is not valid UTF-8: {e}", kdl_check.display()))
                            })?;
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
                    let existing_sync = existing_cfg
                        .as_ref()
                        .map(|c| c.sync.as_slice())
                        .unwrap_or(&[]);
                    let plan = plan_sync_merge(existing_sync, &incoming_sync_meta)?;
                    let any_live_after = plan.merged_sync.iter().any(|e| e.live);
                    let has_existing_data_sig = read_no_symlink(&dir_check.join(format!("{id_check}.data.sig")))
                        .map_err(PublishError::internal)?
                        .is_some();
                    let need_data_key_check =
                        plan.touched_live || (!incoming_sync_meta.is_empty() && any_live_after && !has_existing_data_sig);
                    if need_data_key_check {
                        if let Some(ref cfg) = existing_cfg {
                            verify_live_data_key_compatible(&dir_check, cfg, expected_data_vk)?;
                        } else {
                            let dummy_cfg = Config::default();
                            verify_live_data_key_compatible(&dir_check, &dummy_cfg, expected_data_vk)?;
                        }
                    }
                    if !plan.merged_sync.is_empty() {
                        if let Some((zip_entry, sync_target)) =
                            zip_bytes_conflicts_with_sync(&zip_check, &plan.merged_sync).map_err(PublishError::internal)?
                        {
                            return Err(PublishError::conflict(format!(
                                "Archive entry {zip_entry:?} conflicts with synced file {sync_target:?}; remove the synced file or omit it from the zip."
                            )));
                        }
                    }
                    let disk_rel = existing_cfg.as_ref().and_then(|c| c.release).unwrap_or(0);
                    let current_data_rel = read_current_data_sig_release(&dir_check, &id_check);
                    let min_dr = existing_cfg
                        .as_ref()
                        .and_then(|c| c.min_data_release)
                        .unwrap_or(0)
                        .max(current_data_rel);
                    Ok(PreparedCatalogSync {
                        existing_cfg,
                        merged_sync: plan.merged_sync,
                        case_rename_removals: plan.case_rename_removals,
                        old_paths_to_prune: plan.old_paths_to_prune,
                        touched_live: plan.touched_live,
                        has_existing_data_sig,
                        disk_release: disk_rel,
                        min_data_release_floor: min_dr,
                    })
                },
            )
            .await
            .map_err(|e| PublishError::internal(anyhow::Error::from(e).context("inspecting existing catalog files failed")))??
        };
        let PreparedCatalogSync {
            existing_cfg,
            merged_sync,
            case_rename_removals,
            old_paths_to_prune: old_sync_paths_to_prune,
            touched_live,
            has_existing_data_sig,
            disk_release,
            min_data_release_floor,
        } = prepared;

        let prev_release = record.release.max(disk_release);
        let next_release = prev_release.saturating_add(1).max(1);
        record.release = next_release;

        let any_live = merged_sync.iter().any(|e| e.live);
        let has_new_sync_files = !staged_sync_files.is_empty();
        let should_sign_data = any_live && (touched_live || (has_new_sync_files && !has_existing_data_sig));
        let data_key_override = if should_sign_data {
            Some(our_data_pub.as_str())
        } else {
            None
        };
        let kdl_text = build_addon_kdl(
            record,
            &BuildKdlOptions {
                existing: existing_cfg.as_ref(),
                new_icon_uploaded: icon_data.is_some(),
                min_data_release: (min_data_release_floor > 0).then_some(min_data_release_floor),
                sync_override: has_new_sync_files.then_some(merged_sync.as_slice()),
                data_key_override,
            },
        );
        addon_shared::config::parse_config(&kdl_text, &record.id)
            .with_context(|| format!("generated invalid KDL for {}", record.id))
            .map_err(PublishError::internal)?;

        let dir_for_io = (*dir).clone();
        let id_for_io = id.clone();
        let has_new_icon = icon_data.is_some();
        let snapshot_res = tokio::task::spawn_blocking({
            let dir_snap = dir_for_io.clone();
            let id_snap = id_for_io.clone();
            let sync_targets_snap: Vec<String> = staged_sync_files.iter().map(|(t, _, _)| t.clone()).collect();
            let case_renames_snap = case_rename_removals.clone();
            let prune_snap = old_sync_paths_to_prune.clone();
            move || -> anyhow::Result<CatalogRollbackSnapshot> {
                let mut top_paths = vec![
                    dir_snap.join(format!("{id_snap}.zip")),
                    dir_snap.join(format!("{id_snap}.kdl")),
                    dir_snap.join(format!("{id_snap}.sig")),
                    dir_snap.join(format!("{id_snap}.data.sig")),
                ];
                for ext in ICON_EXTENSIONS {
                    top_paths.push(dir_snap.join(format!("{id_snap}.{ext}")));
                }
                let sync_root = dir_snap.join(&id_snap);
                let mut sync_rels: Vec<String> = sync_targets_snap
                    .into_iter()
                    .chain(case_renames_snap)
                    .chain(prune_snap)
                    .collect();
                if has_new_icon {
                    for ext in ICON_EXTENSIONS {
                        sync_rels.push(format!("icon.{ext}"));
                    }
                }
                CatalogRollbackSnapshot::capture(&top_paths, sync_root, &sync_rels)
            }
        })
        .await
        .map_err(|e| PublishError::internal(anyhow::Error::from(e).context("snapshotting live catalog failed")))?
        .map_err(PublishError::internal)?;

        let invalidate_paths = snapshot_res.all_paths();
        let write_result = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            if prev_release > 0 {
                let _ = archive_live_release(&dir_for_io, &history_dir, &id_for_io, prev_release);
            }
            write_atomic_file(&zip_path, &zip_bytes, false)?;
            write_atomic_file(&kdl_path, kdl_text.as_bytes(), false)?;
            if let Some((ext, bytes)) = icon_data {
                let sync_root = dir_for_io.join(&id_for_io);
                for old_ext in ICON_EXTENSIONS {
                    if *old_ext != ext.as_str() {
                        let _ = remove_no_symlink(&dir_for_io.join(format!("{id_for_io}.{old_ext}")));
                    }
                    // Remove any legacy `<id>/icon.<ext>` from adopted disk-only addons so it cannot shadow `<id>.<ext>`.
                    let _ = remove_no_symlink(&sync_root.join(format!("icon.{old_ext}")));
                }
                write_atomic_file(&dir_for_io.join(format!("{id_for_io}.{ext}")), &bytes, false)?;
            }
            if !staged_sync_files.is_empty() {
                let sync_root = dir_for_io.join(&id_for_io);
                for old_rel in &case_rename_removals {
                    remove_sync_file_and_prune_dirs(&sync_root, old_rel)?;
                }
                for (target, _, bytes) in &staged_sync_files {
                    write_sync_file_no_symlink(&sync_root, target, bytes)?;
                }
                for old_rel in &old_sync_paths_to_prune {
                    let _ = remove_sync_file_and_prune_dirs(&sync_root, old_rel);
                }
                if touched_live && !any_live {
                    let _ = remove_no_symlink(&dir_for_io.join(format!("{id_for_io}.data.sig")));
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| PublishError::internal(anyhow::Error::from(e).context("writing published addon files failed")))
        .and_then(|inner| inner.map_err(PublishError::internal));

        let ids = vec![record.id.clone()];
        let publish_result: Result<(), PublishError> = match write_result {
            Err(e) => Err(e),
            Ok(()) => {
                async {
                    if should_sign_data {
                        sign_data_addons(&dir, self.config.effective_data_signing_key(), &ids, false, true)
                            .await
                            .with_context(|| format!("signing live synced files for {}", record.id))
                            .map_err(PublishError::internal)?;
                        // Pin `min-data-release` to the newly signed `data_release` before counter-signing `<id>.kdl`.
                        let dir_kdl = (*dir).clone();
                        let id_kdl = record.id.clone();
                        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
                            let signed_data_rel = read_current_data_sig_release(&dir_kdl, &id_kdl);
                            if signed_data_rel > 0 {
                                let kdl_p = dir_kdl.join(format!("{id_kdl}.kdl"));
                                if let Some(bytes) = read_no_symlink(&kdl_p)? {
                                    let text = String::from_utf8(bytes)?;
                                    let updated = set_top_level_kdl_node(
                                        &text,
                                        "min-data-release",
                                        &format!("min-data-release {signed_data_rel}"),
                                    );
                                    addon_shared::config::parse_config(&updated, &id_kdl)?;
                                    write_atomic_file(&kdl_p, updated.as_bytes(), false)?;
                                }
                            }
                            Ok(())
                        })
                        .await
                        .map_err(|e| PublishError::internal(e.into()))?
                        .map_err(PublishError::internal)?;
                    }
                    sign_addons_with_options(&dir, &self.config.signing_key, &ids, &SignOptions::default())
                        .await
                        .with_context(|| format!("counter-signing published addon {}", record.id))
                        .map(|_| ())
                        .map_err(PublishError::internal)
                }
                .await
            }
        };

        if let Err(err) = publish_result {
            let _ = tokio::task::spawn_blocking(move || snapshot_res.restore()).await;
            app_state.invalidate_catalog_cache(&invalidate_paths);
            return Err(err);
        }

        app_state.invalidate_catalog_cache(&invalidate_paths);
        Ok(next_release)
    }
}

/// Snapshots live catalog files before mutation so a failed write or signing step can roll back cleanly.
pub(super) struct CatalogRollbackSnapshot {
    top_level: Vec<(PathBuf, Option<Vec<u8>>)>,
    sync_root: PathBuf,
    sync_entries: Vec<(String, Option<Vec<u8>>)>,
}

impl CatalogRollbackSnapshot {
    pub(super) fn capture(top_paths: &[PathBuf], sync_root: PathBuf, sync_rels: &[String]) -> anyhow::Result<Self> {
        let mut top_level = Vec::with_capacity(top_paths.len());
        for p in top_paths {
            let old = read_no_symlink(p)?;
            top_level.push((p.clone(), old));
        }
        let mut dedup_rels: Vec<String> = Vec::new();
        for rel in sync_rels {
            if !dedup_rels.iter().any(|existing| existing == rel) {
                dedup_rels.push(rel.clone());
            }
        }
        let mut sync_entries = Vec::with_capacity(dedup_rels.len());
        for rel in dedup_rels {
            let old = read_no_symlink(&sync_root.join(&rel))?;
            sync_entries.push((rel, old));
        }
        Ok(Self {
            top_level,
            sync_root,
            sync_entries,
        })
    }

    pub(super) fn all_paths(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self.top_level.iter().map(|(p, _)| p.clone()).collect();
        for (rel, _) in &self.sync_entries {
            out.push(self.sync_root.join(rel));
        }
        out
    }

    pub(super) fn restore(self) {
        for (path, old_bytes) in self.top_level {
            match old_bytes {
                Some(bytes) => {
                    let _ = write_atomic_file(&path, &bytes, false);
                }
                None => {
                    let _ = remove_no_symlink(&path);
                }
            }
        }
        for (rel, old_bytes) in self.sync_entries {
            match old_bytes {
                Some(bytes) => {
                    let _ = write_sync_file_no_symlink(&self.sync_root, &rel, &bytes);
                }
                None => {
                    let _ = remove_sync_file_and_prune_dirs(&self.sync_root, &rel);
                }
            }
        }
    }
}

/// Prunes quarantined unpublished history directories older than 30 days and caps total entries at 64.
pub(super) fn prune_unpublished_quarantine(unpublished_root: &Path) {
    const MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
    const MAX_ENTRIES: usize = 64;
    let Ok(rd) = std::fs::read_dir(unpublished_root) else {
        return;
    };
    let now = std::time::SystemTime::now();
    let mut kept: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let _ = std::fs::remove_file(&p);
            continue;
        }
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        let expired = now.duration_since(mtime).is_ok_and(|age| age.as_secs() > MAX_AGE_SECS);
        if expired {
            let _ = remove_dir_no_symlink(&p);
        } else {
            kept.push((mtime, p));
        }
    }
    if kept.len() > MAX_ENTRIES {
        kept.sort_by_key(|(mtime, _)| *mtime);
        let to_drop = kept.len() - MAX_ENTRIES;
        for (_, p) in kept.into_iter().take(to_drop) {
            let _ = remove_dir_no_symlink(&p);
        }
    }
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
