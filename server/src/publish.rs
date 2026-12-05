//! Per-server addon publishing, author Ed25519 key registration, moderator-approved
//! collaborators, and in-client review queue backed by atomic JSON state files.

use std::{
    collections::{BTreeMap, HashMap},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use addon_shared::{
    clean_rel_path, format_utc_timestamp_secs, is_valid_discord_snowflake, is_valid_id, kdl_quote, main_lua,
    parse_public_key,
    publish::{
        verify_collaborator_action, verify_key_registration, verify_submit, CollaboratorActionRequest,
        CollaboratorActionResponse, CollaboratorInfo, CollaboratorRequestInfo, KeyChallengeResponse,
        PublishStatus, PublishSubmitRequest, PublishSubmitResponse, PublishedAddonSummary, RegisterKeyRequest,
        RegisterKeyResponse, ReviewDecisionRequest, ReviewDecisionResponse, SubmissionSummary,
        MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_ZIP_BYTES, PUBLISH_TIMESTAMP_WINDOW_SECS,
    },
};
use anyhow::{bail, Context};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use crate::{
    auth::VerifiedMember,
    catalog::{AppState, ICON_EXTENSIONS},
    signing::{sign_addons_with_options, SignOptions},
};

const MAX_CHALLENGES: usize = 512;
const MAX_CHALLENGES_PER_USER: usize = 5;
const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const MAX_REPLAY_ENTRIES: usize = 4_096;
const MAX_ZIP_ENTRIES: usize = 20_000;
const MAX_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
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

/// Configuration for per-server addon publishing on `addon-server`.
#[derive(Clone)]
pub struct PublishConfig {
    /// Server's Ed25519 publisher signing key used to counter-sign approved
    /// addons and authorized updates into `<id>.sig`.
    pub signing_key: SigningKey,
    /// Discord role snowflakes allowed to review & approve/reject pending
    /// addon submissions and collaborator requests.
    pub reviewer_roles: Vec<String>,
    /// Optional Discord role snowflakes required to submit addons or link keys.
    /// When empty, any authenticated member of the server's Discord guild can submit.
    pub allowed_roles: Vec<String>,
    /// When true, updates to already-approved addons also enter the review queue
    /// instead of publishing immediately.
    pub review_updates: bool,
    /// Writable directory for `state.json` and staged pending `.zip` uploads
    /// (defaults to `<addon_dir>/.publish`).
    pub state_dir: PathBuf,
}

impl std::fmt::Debug for PublishConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublishConfig")
            .field("public_key", &addon_shared::format_public_key(&self.signing_key.verifying_key()))
            .field("reviewer_roles", &self.reviewer_roles)
            .field("allowed_roles", &self.allowed_roles)
            .field("review_updates", &self.review_updates)
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl PublishConfig {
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

/// Typed HTTP error returned by publish handlers.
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
struct RegisteredAuthorKey {
    public_key: String,
    username: String,
    registered_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublishedAddonRecord {
    id: String,
    name: String,
    version: String,
    release: u64,
    path: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    long_description: String,
    #[serde(default)]
    author: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    library: bool,
    #[serde(default)]
    kofi: Option<String>,
    owner_id: String,
    owner_name: String,
    #[serde(default)]
    collaborators: Vec<CollaboratorInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSubmission {
    submission_id: String,
    addon_id: String,
    name: String,
    version: String,
    path: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    long_description: String,
    #[serde(default)]
    author: String,
    #[serde(default)]
    repo: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    dependencies: Vec<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    library: bool,
    #[serde(default)]
    kofi: Option<String>,
    #[serde(default)]
    notes: String,
    submitter_id: String,
    submitter_name: String,
    is_update: bool,
    status: String,
    zip_size: u64,
    zip_sha256: String,
    #[serde(default)]
    icon_ext: Option<String>,
    #[serde(default)]
    lua_warnings: Vec<String>,
    created_at: String,
    #[serde(default)]
    review_note: String,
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

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedState {
    #[serde(default)]
    keys: BTreeMap<String, RegisteredAuthorKey>,
    #[serde(default)]
    addons: BTreeMap<String, PublishedAddonRecord>,
    #[serde(default)]
    submissions: Vec<StoredSubmission>,
    #[serde(default)]
    collaborator_requests: Vec<CollaboratorRequestInfo>,
}

/// Stateful publishing & review service attached to `AppState`.
pub struct PublishService {
    config: PublishConfig,
    /// Serializes state mutations, file writes, and counter-signing.
    write_lock: tokio::sync::Mutex<()>,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    recent_sigs: Mutex<HashMap<String, Instant>>,
    rate_limits: Mutex<HashMap<String, Vec<Instant>>>,
}

impl PublishService {
    pub fn new(config: PublishConfig) -> anyhow::Result<Self> {
        config.validate()?;
        std::fs::create_dir_all(config.state_dir.join("staged"))
            .with_context(|| format!("creating publish state dir {}", config.state_dir.display()))?;
        Ok(PublishService {
            config,
            write_lock: tokio::sync::Mutex::new(()),
            challenges: Mutex::default(),
            recent_sigs: Mutex::default(),
            rate_limits: Mutex::default(),
        })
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
            map.retain(|_, times| {
                times.retain(|t| now.duration_since(*t) < window);
                !times.is_empty()
            });
            if map.len() >= MAX_RATE_BUCKETS {
                return Err(PublishError::too_many_requests(
                    "Server is handling too many publishing requests; please retry shortly.",
                ));
            }
        }
        let key = format!("{action}:{user_id}");
        let entry = map.entry(key).or_default();
        entry.retain(|t| now.duration_since(*t) < window);
        if entry.len() >= max_hits {
            return Err(PublishError::too_many_requests(
                "Too many publishing requests; please wait a few minutes and try again.",
            ));
        }
        entry.push(now);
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

    fn state_path(&self) -> PathBuf {
        self.config.state_dir.join("state.json")
    }

    fn staged_zip_path(&self, submission_id: &str) -> PathBuf {
        self.config.state_dir.join("staged").join(format!("{submission_id}.zip"))
    }

    fn staged_icon_path(&self, submission_id: &str, ext: &str) -> PathBuf {
        self.config
            .state_dir
            .join("staged")
            .join(format!("{submission_id}.icon.{ext}"))
    }

    fn load_state(&self) -> anyhow::Result<PersistedState> {
        let path = self.state_path();
        match read_no_symlink(&path) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing {}", path.display())),
            Ok(None) => Ok(PersistedState::default()),
            Err(e) => Err(e),
        }
    }

    fn save_state(&self, state: &PersistedState) -> anyhow::Result<()> {
        let path = self.state_path();
        let parent = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let bytes = serde_json::to_vec_pretty(state)?;
        write_atomic_file(&path, &bytes, true)
    }

    fn check_timestamp_and_not_replayed(&self, user_id: &str, timestamp: i64, sig: &str) -> Result<(), PublishError> {
        let now = now_unix_secs();
        if (now - timestamp).abs() > PUBLISH_TIMESTAMP_WINDOW_SECS {
            return Err(PublishError::bad_request(
                "Signed request timestamp is too far from server clock (check your system clock and retry).",
            ));
        }
        let key = canonical_sig_key(user_id, sig)?;
        let mut recent = self.recent_sigs.lock().unwrap();
        let cutoff = Duration::from_secs((PUBLISH_TIMESTAMP_WINDOW_SECS * 2) as u64);
        recent.retain(|_, seen_at| seen_at.elapsed() < cutoff);
        if recent.contains_key(&key) {
            return Err(PublishError::conflict("This signed request was already processed."));
        }
        Ok(())
    }

    fn record_processed_sig(&self, user_id: &str, sig: &str) {
        let Ok(key) = canonical_sig_key(user_id, sig) else {
            return;
        };
        let mut recent = self.recent_sigs.lock().unwrap();
        let cutoff = Duration::from_secs((PUBLISH_TIMESTAMP_WINDOW_SECS * 2) as u64);
        recent.retain(|_, seen_at| seen_at.elapsed() < cutoff);
        // Never wipe active replay state; evict only the oldest entry if full.
        if recent.len() >= MAX_REPLAY_ENTRIES {
            if let Some(oldest_key) = recent
                .iter()
                .min_by_key(|(_, seen_at)| *seen_at)
                .map(|(k, _)| k.clone())
            {
                recent.remove(&oldest_key);
            }
        }
        recent.insert(key, Instant::now());
    }

    /// Returns the authenticated user's publishing status, owned/collaborated addons,
    /// own submissions, and (for reviewers) the pending review queues.
    pub async fn status(&self, member: &VerifiedMember) -> Result<PublishStatus, PublishError> {
        let _guard = self.write_lock.lock().await;
        let st = self.load_state().map_err(PublishError::internal)?;
        let is_reviewer = self.is_reviewer(member);
        let registered_key = st.keys.get(&member.user.id).map(|k| k.public_key.clone());

        let mut my_addons = Vec::new();
        for addon in st.addons.values() {
            let is_owner = addon.owner_id == member.user.id;
            let is_collab = addon
                .collaborators
                .iter()
                .any(|c| c.discord_id == member.user.id);
            if !is_owner && !is_collab {
                continue;
            }
            let pending_collaborators: Vec<CollaboratorRequestInfo> = st
                .collaborator_requests
                .iter()
                .filter(|r| r.addon_id == addon.id && r.status == "pending")
                .cloned()
                .collect();
            my_addons.push(PublishedAddonSummary {
                id: addon.id.clone(),
                name: addon.name.clone(),
                version: addon.version.clone(),
                release: addon.release,
                path: addon.path.clone(),
                description: addon.description.clone(),
                repo: addon.repo.clone(),
                branch: addon.branch.clone(),
                tags: addon.tags.clone(),
                owner_id: addon.owner_id.clone(),
                owner_name: addon.owner_name.clone(),
                is_owner,
                collaborators: addon.collaborators.clone(),
                pending_collaborators,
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

    /// Issues a single-use random challenge nonce for linking a client-generated
    /// Ed25519 author public key to the signed-in Discord user.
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

    /// Verifies a signed key-registration challenge and binds the public key to
    /// the authenticated Discord account.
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
            map.remove(&req.challenge_id)
        }
        .ok_or_else(|| PublishError::bad_request("Key registration challenge expired or invalid."))?;

        if challenge.user_id != member.user.id {
            return Err(PublishError::forbidden(
                "Key registration challenge belongs to a different Discord account.",
            ));
        }
        let vk = parse_public_key(&req.public_key)
            .ok_or_else(|| PublishError::bad_request("Invalid Ed25519 public key (expected ed25519:<base64>)."))?;
        let canonical_pub = addon_shared::format_public_key(&vk);
        verify_key_registration(&member.user.id, &challenge.nonce, &canonical_pub, &req.signature, &vk)
            .map_err(|p| PublishError::bad_request(format!("Key challenge signature failed: {p}.")))?;

        let _guard = self.write_lock.lock().await;
        let mut st = self.load_state().map_err(PublishError::internal)?;
        if let Some(existing) = st.keys.get(&member.user.id) {
            if existing.public_key != canonical_pub && !req.replace {
                return Err(PublishError::conflict(
                    "Your Discord account already has a different signing key linked. Use Replace Key to rotate it.",
                ));
            }
        }
        st.keys.insert(
            member.user.id.clone(),
            RegisteredAuthorKey {
                public_key: canonical_pub.clone(),
                username: member.user.username.clone(),
                registered_at: format_utc_timestamp_secs(now_unix_secs()),
            },
        );
        self.save_state(&st).map_err(PublishError::internal)?;
        Ok(RegisterKeyResponse {
            public_key: canonical_pub,
            message: format!("Linked author signing key to Discord account {}.", member.user.username),
        })
    }

    /// Accepts a signed addon zip upload: queues new addons for moderator review,
    /// and publishes updates from the owner or an approved collaborator directly
    /// (unless `review_updates` is enabled).
    pub(crate) async fn submit(
        &self,
        app_state: &AppState,
        member: &VerifiedMember,
        req: PublishSubmitRequest,
    ) -> Result<PublishSubmitResponse, PublishError> {
        self.check_can_submit(member)?;
        self.check_user_rate_limit("submit", &member.user.id, 20, Duration::from_secs(600))?;
        let id = req.id.trim().to_string();
        if !is_valid_id(&id) || is_reserved_addon_id(&id) {
            return Err(PublishError::bad_request(
                "Addon ID must be 1–64 safe characters (letters, digits, hyphens, underscores) and not a reserved name.",
            ));
        }
        // Fail fast on stale timestamps or malformed/replayed signatures BEFORE
        // decoding up to 28 MiB of base64 or spawning blocking LuaJIT validation.
        self.check_timestamp_and_not_replayed(&member.user.id, req.timestamp, &req.signature)?;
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
        let long_description = sanitize_multiline(&req.long_description, MAX_LONG_DESCRIPTION_BYTES);
        let dependencies: Vec<String> = clean_string_list(&req.dependencies, 32, 64)
            .into_iter()
            .filter(|d| is_valid_id(d))
            .collect();

        // Decode zip & optional icon before acquiring write_lock.
        let zip_bytes = B64
            .decode(req.zip_base64.trim())
            .map_err(|_| PublishError::bad_request("zip_base64 is not valid base64."))?;
        if zip_bytes.is_empty() || zip_bytes.len() > MAX_PUBLISH_ZIP_BYTES {
            return Err(PublishError::bad_request(format!(
                "Addon zip must be between 1 byte and {} MiB.",
                MAX_PUBLISH_ZIP_BYTES / (1024 * 1024)
            )));
        }
        let zip_sha256 = hex::encode(Sha256::digest(&zip_bytes));

        let icon_data = match (req.icon_base64.as_deref(), req.icon_ext.as_deref()) {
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

        // Validate zip & Lua scripts on a blocking thread.
        let zip_for_validate = zip_bytes.clone();
        let validated = tokio::task::spawn_blocking(move || validate_publish_zip(&zip_for_validate))
            .await
            .map_err(|e| PublishError::internal(e.into()))?
            .map_err(|e| PublishError::bad_request(format!("{e:#}")))?;

        if validated.root_name != path {
            return Err(PublishError::bad_request(format!(
                "Zip top-level folder ({:?}) must match the addon folder path ({:?}).",
                validated.root_name, path
            )));
        }

        let _guard = self.write_lock.lock().await;
        let mut st = self.load_state().map_err(PublishError::internal)?;

        // Verify caller's registered Ed25519 author key & signature.
        let reg = st.keys.get(&member.user.id).ok_or_else(|| {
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
        self.check_timestamp_and_not_replayed(&member.user.id, req.timestamp, &req.signature)?;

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
            if !addon.path.eq_ignore_ascii_case(&path) {
                return Err(PublishError::bad_request(format!(
                    "Updates cannot rename an addon's install folder (expected {:?}, got {:?}).",
                    addon.path, path
                )));
            }
        } else {
            // New addon: block case-insensitive ID or folder collisions with any
            // managed addon, pending submission, or unmanaged catalog file on disk.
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
            if let Some(reason) = catalog_has_id_or_path_collision(&app_state.dir, &id, &path)
                .map_err(PublishError::internal)?
            {
                return Err(PublishError::conflict(reason));
            }
        }

        let mut author = sanitize_single_line(&req.author, MAX_AUTHOR_CHARS);
        let mut version_eff = version;
        let mut description = sanitize_single_line(&req.description, MAX_DESCRIPTION_CHARS);
        addon_shared::apply_lua_fallbacks(&mut author, &mut version_eff, &mut description, &validated.main_lua);
        author = sanitize_single_line(&author, MAX_AUTHOR_CHARS);
        description = sanitize_single_line(&description, MAX_DESCRIPTION_CHARS);
        if author.is_empty() {
            author = member.user.username.clone();
        }
        let lua_warnings: Vec<String> = validated
            .main_lua
            .warnings_for(req.library)
            .into_iter()
            .map(str::to_string)
            .collect();

        // Direct publish path for authorized updates when review_updates == false.
        if is_update && !self.config.review_updates {
            let addon = existing_addon.expect("checked above");
            let next_release = addon.release.saturating_add(1).max(1);
            let updated = PublishedAddonRecord {
                id: id.clone(),
                name: name.clone(),
                version: version_eff.clone(),
                release: next_release,
                path: addon.path,
                description,
                long_description,
                author,
                repo,
                branch,
                tags: clean_string_list(&req.tags, 16, 32),
                dependencies,
                keywords: clean_string_list(&req.keywords, 24, 32),
                library: req.library,
                kofi,
                owner_id: addon.owner_id,
                owner_name: addon.owner_name,
                collaborators: addon.collaborators,
            };
            self.publish_into_catalog(app_state, &updated, &zip_bytes, icon_data.as_ref())
                .await
                .map_err(PublishError::internal)?;
            st.addons.insert(id.clone(), updated);
            self.save_state(&st).map_err(PublishError::internal)?;
            self.record_processed_sig(&member.user.id, &req.signature);
            return Ok(PublishSubmitResponse {
                status: "published".into(),
                submission_id: None,
                release: Some(next_release),
                message: format!("Published {name} {version_eff} (release {next_release})."),
            });
        }

        // Enforce pending-queue quotas (excluding any older pending submission for the
        // same addon by the same submitter that this request will supersede).
        let total_pending = st
            .submissions
            .iter()
            .filter(|s| s.status == "pending" && !(s.addon_id == id && s.submitter_id == member.user.id))
            .count();
        if total_pending >= MAX_PENDING_SUBMISSIONS_TOTAL {
            return Err(PublishError::too_many_requests(
                "The server's review queue is currently full; please try again later.",
            ));
        }
        let user_pending = st
            .submissions
            .iter()
            .filter(|s| s.status == "pending" && s.submitter_id == member.user.id && s.addon_id != id)
            .count();
        if user_pending >= MAX_PENDING_SUBMISSIONS_PER_USER {
            return Err(PublishError::too_many_requests(format!(
                "You already have {MAX_PENDING_SUBMISSIONS_PER_USER} pending submissions waiting for review."
            )));
        }

        // Queue submission for moderator review (new addons, or updates when review_updates == true).
        let submission_id = random_hex(12).map_err(PublishError::internal)?;
        write_atomic_file(&self.staged_zip_path(&submission_id), &zip_bytes, true)
            .map_err(PublishError::internal)?;
        let icon_ext = if let Some((ext, bytes)) = icon_data {
            write_atomic_file(&self.staged_icon_path(&submission_id, &ext), &bytes, true)
                .map_err(PublishError::internal)?;
            Some(ext)
        } else {
            None
        };

        // Supersede any older pending submission for the same addon by the same submitter.
        for prev in &mut st.submissions {
            if prev.addon_id == id && prev.submitter_id == member.user.id && prev.status == "pending" {
                prev.status = "superseded".into();
                let _ = std::fs::remove_file(self.staged_zip_path(&prev.submission_id));
                if let Some(ref ext) = prev.icon_ext {
                    let _ = std::fs::remove_file(self.staged_icon_path(&prev.submission_id, ext));
                }
            }
        }

        st.submissions.push(StoredSubmission {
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
            tags: clean_string_list(&req.tags, 16, 32),
            dependencies,
            keywords: clean_string_list(&req.keywords, 24, 32),
            library: req.library,
            kofi,
            notes: sanitize_multiline(&req.notes, 1000),
            submitter_id: member.user.id.clone(),
            submitter_name: member.user.username.clone(),
            is_update,
            status: "pending".into(),
            zip_size: zip_bytes.len() as u64,
            zip_sha256,
            icon_ext,
            lua_warnings,
            created_at: format_utc_timestamp_secs(now_unix_secs()),
            review_note: String::new(),
        });
        prune_history(&mut st.submissions, MAX_SUBMISSIONS_HISTORY, |s| s.status != "pending");
        self.save_state(&st).map_err(PublishError::internal)?;
        self.record_processed_sig(&member.user.id, &req.signature);

        Ok(PublishSubmitResponse {
            status: "pending_review".into(),
            submission_id: Some(submission_id),
            release: None,
            message: format!("Submitted {name} {version_eff} for moderator review."),
        })
    }

    /// Requests adding a collaborator to an addon (owner-only, signed, enters
    /// moderator review queue).
    pub async fn request_collaborator(
        &self,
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

        let _guard = self.write_lock.lock().await;
        let mut st = self.load_state().map_err(PublishError::internal)?;
        self.verify_owner_collab_signature(&st, member, "request", &addon_id, &collab_id, req.timestamp, &req.signature)?;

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
        let collab_name = req.collaborator_name.trim().chars().take(64).collect::<String>();
        let addon_name = addon.name.clone();
        st.collaborator_requests.push(CollaboratorRequestInfo {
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
        });
        prune_history(&mut st.collaborator_requests, MAX_COLLAB_HISTORY, |r| {
            r.status != "pending"
        });
        self.save_state(&st).map_err(PublishError::internal)?;
        self.record_processed_sig(&member.user.id, &req.signature);

        Ok(CollaboratorActionResponse {
            status: "pending_review".into(),
            request_id: Some(request_id),
            message: format!(
                "Requested collaborator {collab_id} for {addon_name} (awaiting moderator approval)."
            ),
        })
    }

    /// Immediately revokes an approved collaborator or cancels a pending request
    /// (owner-only, signed).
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
        let mut st = self.load_state().map_err(PublishError::internal)?;
        self.verify_owner_collab_signature(&st, member, "remove", &addon_id, &collab_id, req.timestamp, &req.signature)?;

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

        let mut cancelled_pending = false;
        for r in &mut st.collaborator_requests {
            if r.addon_id == addon_id && r.collaborator_id == collab_id && r.status == "pending" {
                r.status = "cancelled".into();
                cancelled_pending = true;
            }
        }
        // Also cancel any pending update submissions from the revoked collaborator
        // so a moderator cannot later approve an update from a removed user.
        if removed_active {
            for s in &mut st.submissions {
                if s.addon_id == addon_id
                    && s.is_update
                    && s.submitter_id == collab_id
                    && s.status == "pending"
                {
                    s.status = "cancelled".into();
                    s.review_note = "Cancelled: collaborator access was revoked by the addon owner.".into();
                    let _ = std::fs::remove_file(self.staged_zip_path(&s.submission_id));
                    if let Some(ref ext) = s.icon_ext {
                        let _ = std::fs::remove_file(self.staged_icon_path(&s.submission_id, ext));
                    }
                }
            }
        }
        if !removed_active && !cancelled_pending {
            return Err(PublishError::not_found(
                "No matching collaborator or pending request found on this addon.",
            ));
        }
        self.save_state(&st).map_err(PublishError::internal)?;
        self.record_processed_sig(&member.user.id, &req.signature);

        Ok(CollaboratorActionResponse {
            status: "removed".into(),
            request_id: None,
            message: format!("Removed collaborator {collab_id} from {addon_name}."),
        })
    }

    /// Approves or rejects a pending addon submission (reviewer-only).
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
        let mut st = self.load_state().map_err(PublishError::internal)?;
        let idx = st
            .submissions
            .iter()
            .position(|s| s.submission_id == req.id && s.status == "pending")
            .ok_or_else(|| PublishError::not_found("Pending submission not found."))?;
        let sub = st.submissions[idx].clone();
        let note = req.note.trim().chars().take(500).collect::<String>();

        if !req.approve {
            st.submissions[idx].status = "rejected".into();
            st.submissions[idx].review_note = note;
            let _ = std::fs::remove_file(self.staged_zip_path(&sub.submission_id));
            if let Some(ref ext) = sub.icon_ext {
                let _ = std::fs::remove_file(self.staged_icon_path(&sub.submission_id, ext));
            }
            self.save_state(&st).map_err(PublishError::internal)?;
            return Ok(ReviewDecisionResponse {
                status: "rejected".into(),
                release: None,
                message: format!("Rejected submission {} ({}).", sub.name, sub.addon_id),
            });
        }

        let zip_path = self.staged_zip_path(&sub.submission_id);
        let zip_bytes = read_no_symlink(&zip_path)
            .map_err(PublishError::internal)?
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("staged zip {} missing", zip_path.display())))?;
        let actual_sha256 = hex::encode(Sha256::digest(&zip_bytes));
        if !actual_sha256.eq_ignore_ascii_case(&sub.zip_sha256) {
            return Err(PublishError::internal(anyhow::anyhow!(
                "staged zip hash mismatch for submission {}",
                sub.submission_id
            )));
        }
        let icon_data = match &sub.icon_ext {
            Some(ext) => {
                let icon_path = self.staged_icon_path(&sub.submission_id, ext);
                read_no_symlink(&icon_path)
                    .ok()
                    .flatten()
                    .map(|b| (ext.clone(), b))
            }
            None => None,
        };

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
            if let Some(reason) = catalog_has_id_or_path_collision(&app_state.dir, &sub.addon_id, &sub.path)
                .map_err(PublishError::internal)?
            {
                return Err(PublishError::conflict(reason));
            }
        }
        let next_release = existing.as_ref().map_or(1, |a| a.release.saturating_add(1).max(1));
        let (owner_id, owner_name, collaborators, effective_path) = match existing {
            Some(a) => (a.owner_id, a.owner_name, a.collaborators, a.path),
            None => (
                sub.submitter_id.clone(),
                sub.submitter_name.clone(),
                Vec::new(),
                sub.path.clone(),
            ),
        };
        let record = PublishedAddonRecord {
            id: sub.addon_id.clone(),
            name: sub.name.clone(),
            version: sub.version.clone(),
            release: next_release,
            path: effective_path,
            description: sub.description.clone(),
            long_description: sub.long_description.clone(),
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

        self.publish_into_catalog(app_state, &record, &zip_bytes, icon_data.as_ref())
            .await
            .map_err(PublishError::internal)?;

        st.addons.insert(sub.addon_id.clone(), record);
        st.submissions[idx].status = "approved".into();
        st.submissions[idx].review_note = note;
        let _ = std::fs::remove_file(&zip_path);
        if let Some(ref ext) = sub.icon_ext {
            let _ = std::fs::remove_file(self.staged_icon_path(&sub.submission_id, ext));
        }
        self.save_state(&st).map_err(PublishError::internal)?;

        Ok(ReviewDecisionResponse {
            status: "approved".into(),
            release: Some(next_release),
            message: format!(
                "Approved and published {} {} (release {next_release}).",
                sub.name, sub.version
            ),
        })
    }

    /// Approves or rejects a pending collaborator request (reviewer-only).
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
        let mut st = self.load_state().map_err(PublishError::internal)?;
        let idx = st
            .collaborator_requests
            .iter()
            .position(|r| r.request_id == req.id && r.status == "pending")
            .ok_or_else(|| PublishError::not_found("Pending collaborator request not found."))?;
        let cr = st.collaborator_requests[idx].clone();
        let note = req.note.trim().chars().take(500).collect::<String>();

        if !req.approve {
            st.collaborator_requests[idx].status = "rejected".into();
            st.collaborator_requests[idx].review_note = note;
            self.save_state(&st).map_err(PublishError::internal)?;
            return Ok(ReviewDecisionResponse {
                status: "rejected".into(),
                release: None,
                message: format!(
                    "Rejected collaborator {} for {}.",
                    cr.collaborator_id, cr.addon_name
                ),
            });
        }

        let addon = st
            .addons
            .get_mut(&cr.addon_id)
            .ok_or_else(|| PublishError::not_found(format!("Addon {:?} no longer exists.", cr.addon_id)))?;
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
        st.collaborator_requests[idx].status = "approved".into();
        st.collaborator_requests[idx].review_note = note;
        self.save_state(&st).map_err(PublishError::internal)?;

        Ok(ReviewDecisionResponse {
            status: "approved".into(),
            release: None,
            message: format!(
                "Approved collaborator {} on {}.",
                cr.collaborator_id, cr.addon_name
            ),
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
    ) -> Result<(), PublishError> {
        let reg = st.keys.get(&member.user.id).ok_or_else(|| {
            PublishError::forbidden("Link an author signing key before managing collaborators.")
        })?;
        let vk = parse_public_key(&reg.public_key)
            .ok_or_else(|| PublishError::internal(anyhow::anyhow!("stored author key is corrupt")))?;
        verify_collaborator_action(action, &member.user.id, addon_id, collab_id, timestamp, signature, &vk)
            .map_err(|p| PublishError::forbidden(format!("Owner signature verification failed: {p}.")))?;
        self.check_timestamp_and_not_replayed(&member.user.id, timestamp, signature)
    }

    /// Writes `<id>.zip`, `<id>.kdl`, optional `<id>.<ext>` icon, counter-signs
    /// `<id>.sig` with the server's `signing_key`, and invalidates `listing_cache`.
    async fn publish_into_catalog(
        &self,
        app_state: &AppState,
        record: &PublishedAddonRecord,
        zip_bytes: &[u8],
        icon_data: Option<&(String, Vec<u8>)>,
    ) -> anyhow::Result<()> {
        let dir = app_state.dir.clone();
        let zip_path = dir.join(format!("{}.zip", record.id));
        let kdl_path = dir.join(format!("{}.kdl", record.id));

        let kdl_text = build_addon_kdl(record);
        // Validate KDL and publisher.pub compatibility BEFORE mutating any live catalog files.
        addon_shared::config::parse_config(&kdl_text, &record.id)
            .with_context(|| format!("generated invalid KDL for {}", record.id))?;
        let pub_path = dir.join(crate::PUBLISHER_KEY_FILE);
        if let Ok(existing_pub) = std::fs::read_to_string(&pub_path) {
            if parse_public_key(&existing_pub) != Some(self.config.signing_key.verifying_key()) {
                bail!(
                    "{} does not match the configured --publish-key; refusing to write unsigned catalog files",
                    pub_path.display()
                );
            }
        }
        let zip_owned = zip_bytes.to_vec();
        let icon_owned = icon_data.cloned();
        let id = record.id.clone();
        let dir_for_io = (*dir).clone();
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            write_atomic_file(&zip_path, &zip_owned, false)?;
            write_atomic_file(&kdl_path, kdl_text.as_bytes(), false)?;
            if let Some((ext, bytes)) = icon_owned {
                for old_ext in ICON_EXTENSIONS {
                    if *old_ext != ext.as_str() {
                        let _ = std::fs::remove_file(dir_for_io.join(format!("{id}.{old_ext}")));
                    }
                }
                write_atomic_file(&dir_for_io.join(format!("{id}.{ext}")), &bytes, false)?;
            }
            Ok(())
        })
        .await
        .context("writing published addon files failed")??;

        let ids = vec![record.id.clone()];
        sign_addons_with_options(
            &dir,
            &self.config.signing_key,
            &ids,
            &SignOptions::default(),
        )
        .await
        .with_context(|| format!("counter-signing published addon {}", record.id))?;

        // Invalidate the listing cache so `GET /api/addons` serves the new release immediately.
        *app_state.listing_cache.lock().unwrap() = None;
        Ok(())
    }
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
    let mut unpacked: u64 = 0;
    let mut all_files: Vec<(usize, String)> = Vec::new();
    let mut seen_lower = std::collections::HashSet::new();
    let mut roots: HashMap<String, usize> = HashMap::new();

    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading zip entry")?;
        unpacked = unpacked.saturating_add(entry.size());
        if unpacked > MAX_UNPACKED_BYTES {
            bail!("zip unpacks to more than {} MiB", MAX_UNPACKED_BYTES / (1024 * 1024));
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
        }
        if !entry.is_dir() {
            if !seen_lower.insert(rel.to_ascii_lowercase()) {
                bail!("zip contains duplicate or case-colliding file names ({rel:?})");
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

    let read_lua = |archive: &mut ZipArchive<Cursor<&[u8]>>, idx: usize, label: &str| -> anyhow::Result<Vec<u8>> {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("reading {label} from zip"))?;
        let declared = entry.size();
        let cap = (main_lua::MAX_MAIN_LUA_BYTES as u64).min(declared);
        let mut bytes = Vec::with_capacity(cap.min(64 * 1024) as usize);
        let limit = (main_lua::MAX_MAIN_LUA_BYTES as u64) + 1;
        Read::take(&mut entry, limit.min(declared.saturating_add(1)))
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {label} from zip"))?;
        if bytes.len() as u64 > declared {
            bail!("{label} in zip is larger than declared");
        }
        Ok(bytes)
    };

    let main_bytes = read_lua(&mut archive, roots[&root_name], "main.lua")?;
    let prefix = format!("{root_name}/");
    let mut sub_files = Vec::new();
    let mut extra_lua = Vec::new();
    for (idx, rel) in &all_files {
        let Some(sub) = rel.strip_prefix(&prefix) else {
            continue;
        };
        if main_lua::is_skipped_addon_subpath(sub) {
            continue;
        }
        sub_files.push(sub.to_string());
        if !sub.eq_ignore_ascii_case("main.lua") && main_lua::is_lua_rel_path(sub) {
            let bytes = read_lua(&mut archive, *idx, rel)?;
            extra_lua.push((sub.to_string(), bytes));
        }
    }

    let main_lua = main_lua::validate_addon_scripts(&root_name, &main_bytes, &sub_files, &extra_lua)
        .map_err(|why| anyhow::anyhow!("invalid ArcheAge Classic addon ({why})"))?;

    Ok(ValidatedZip { root_name, main_lua })
}

fn build_addon_kdl(r: &PublishedAddonRecord) -> String {
    let mut out = String::new();
    out.push_str(&format!("name {}\n", kdl_quote(&r.name)));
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

fn read_no_symlink(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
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
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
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

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_reserved_addon_id(id: &str) -> bool {
    let low = id.to_ascii_lowercase();
    matches!(low.as_str(), "client" | "publisher" | "data") || zip_segment_problem(id).is_some()
}

/// Checks whether any existing `.zip` or `.kdl` file in `dir` collides
/// case-insensitively with `id` or declares a `path` matching `folder`.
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
        if ext.eq_ignore_ascii_case("zip") && stem.eq_ignore_ascii_case(id) {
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

fn zip_segment_problem(seg: &str) -> Option<&'static str> {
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
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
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
    if branch.is_empty() || branch.len() > 128 || branch.starts_with('/') || branch.ends_with('/') || branch.contains("..") {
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

fn prune_history<T>(items: &mut Vec<T>, max_len: usize, can_drop: impl Fn(&T) -> bool) {
    while items.len() > max_len {
        if let Some(pos) = items.iter().position(&can_drop) {
            items.remove(pos);
        } else {
            break;
        }
    }
}
