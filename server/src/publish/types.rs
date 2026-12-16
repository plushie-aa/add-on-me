//! Configuration, error, persisted state, quota, webhook, and permit types for per-server publishing.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use addon_shared::{
    is_valid_discord_snowflake,
    publish::{
        AddonPublishMeta, CollaboratorInfo, CollaboratorRequestInfo, PublishedAddonSummary, PublishedSyncFileSummary,
        SubmissionSummary,
    },
};
use anyhow::{bail, Context};
use axum::http::StatusCode;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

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

pub(super) struct PendingChallenge {
    pub(super) user_id: String,
    pub(super) nonce: String,
    pub(super) created_at: Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct RegisteredAuthorKey {
    pub(crate) public_key: String,
    pub(crate) username: String,
    pub(crate) registered_at: String,
    /// Set when a key was rotated without proving possession of the previous key; forces
    /// moderator review on the user's next submission even when `review_updates` is false.
    pub(crate) force_review_next: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PublishedAddonRecord {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) release: u64,
    pub(crate) path: String,
    pub(crate) meta: AddonPublishMeta,
    pub(crate) owner_id: String,
    pub(crate) owner_name: String,
    pub(crate) collaborators: Vec<CollaboratorInfo>,
}

impl PublishedAddonRecord {
    pub(super) fn to_summary(
        &self,
        is_owner: bool,
        is_collaborator: bool,
        pending_collaborators: Vec<CollaboratorRequestInfo>,
    ) -> PublishedAddonSummary {
        let meta = self.meta.clone();
        PublishedAddonSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            release: self.release,
            path: self.path.clone(),
            author: meta.author,
            description: meta.description,
            repo: meta.repo,
            branch: meta.branch,
            tags: meta.tags,
            keywords: meta.keywords,
            dependencies: meta.dependencies,
            library: meta.library,
            kofi: meta.kofi.unwrap_or_default(),
            owner_id: self.owner_id.clone(),
            owner_name: self.owner_name.clone(),
            is_owner,
            is_collaborator,
            collaborators: self.collaborators.clone(),
            pending_collaborators,
            sync_files: Vec::new(),
            require_auth: false,
            require_roles: Vec::new(),
            warning: String::new(),
        }
    }
}

impl std::ops::Deref for PublishedAddonRecord {
    type Target = AddonPublishMeta;
    fn deref(&self) -> &Self::Target {
        &self.meta
    }
}

impl std::ops::DerefMut for PublishedAddonRecord {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.meta
    }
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
    #[serde(flatten)]
    pub(crate) meta: AddonPublishMeta,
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
        self.meta.long_description.clear();
        self.meta.long_description.shrink_to_fit();
    }

    pub(super) fn to_summary(&self) -> SubmissionSummary {
        SubmissionSummary {
            submission_id: self.submission_id.clone(),
            addon_id: self.addon_id.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
            path: self.path.clone(),
            description: self.meta.description.clone(),
            author: self.meta.author.clone(),
            repo: self.meta.repo.clone(),
            tags: self.meta.tags.clone(),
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

#[derive(Debug, Clone, Default)]
pub(crate) struct PersistedState {
    pub(crate) keys: BTreeMap<String, RegisteredAuthorKey>,
    pub(crate) addons: BTreeMap<String, PublishedAddonRecord>,
    pub(crate) submissions: Vec<StoredSubmission>,
    pub(crate) collaborator_requests: Vec<CollaboratorRequestInfo>,
    /// Replay cache persisted across restarts (`user_id:sig_hex -> unix_secs`).
    pub(crate) recent_sigs: BTreeMap<String, i64>,
}

#[derive(Debug)]
pub(crate) struct AuditEntry {
    pub(crate) timestamp: String,
    pub(crate) action: &'static str,
    pub(crate) actor_id: String,
    pub(crate) actor_name: String,
    pub(crate) addon_id: Option<String>,
    pub(crate) target_id: Option<String>,
    pub(crate) outcome: &'static str,
    pub(crate) detail: String,
}

pub(super) struct PublishWebhook {
    pub(super) url: Zeroizing<String>,
    pub(super) http: reqwest::Client,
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

pub(super) fn webhook_embed_for(entry: &AuditEntry) -> Option<serde_json::Value> {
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
    pub(super) _permit: tokio::sync::OwnedSemaphorePermit,
    pub(super) active_uploaders: Arc<Mutex<std::collections::HashSet<String>>>,
    pub(super) user_id: String,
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

/// Tracks an active uncancellable publish mutation so graceful shutdown waits for it before checkpointing SQLite.
pub(crate) struct PublishMutationGuard {
    pub(super) _permit: tokio::sync::OwnedRwLockReadGuard<()>,
}

pub(super) struct SignedAction<'a> {
    pub(super) action: &'a str,
    pub(super) addon_id: &'a str,
    pub(super) target: &'a str,
    pub(super) timestamp: i64,
    pub(super) signature: &'a str,
}

pub(super) struct StorageQuotaCheck<'a> {
    pub(super) catalog_dir: &'a Path,
    pub(super) owner_id: &'a str,
    /// When `Some`, excludes this addon's live zip and pending submissions (replacing an existing release).
    pub(super) replacing_addon_id: Option<&'a str>,
    /// Sync targets inside `replacing_addon_id` being overwritten during a full submit.
    pub(super) replacing_sync_targets: Vec<String>,
    /// Single existing sync file being overwritten in place (used by sync upsert).
    pub(super) replacing_single_file: Option<PathBuf>,
    pub(super) is_update: bool,
    pub(super) incoming_bytes: u64,
    pub(super) label: &'static str,
}
