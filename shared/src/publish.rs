//! DTOs, route constants, and Ed25519 signing helpers for per-server addon publishing.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::SignatureProblem;

pub const PUBLISH_STATUS_PATH: &str = "/api/publish/status";
pub const PUBLISH_KEY_CHALLENGE_PATH: &str = "/api/publish/key/challenge";
pub const PUBLISH_KEY_REGISTER_PATH: &str = "/api/publish/key/register";
pub const PUBLISH_SUBMIT_PATH: &str = "/api/publish/submit";
pub const PUBLISH_COLLAB_REQUEST_PATH: &str = "/api/publish/collaborators/request";
pub const PUBLISH_COLLAB_REMOVE_PATH: &str = "/api/publish/collaborators/remove";
pub const PUBLISH_REVIEW_SUBMISSION_PATH: &str = "/api/publish/review/submission";
pub const PUBLISH_REVIEW_COLLAB_PATH: &str = "/api/publish/review/collaborator";
pub const PUBLISH_UNPUBLISH_PATH: &str = "/api/publish/addon/unpublish";
pub const PUBLISH_TRANSFER_PATH: &str = "/api/publish/addon/transfer";
pub const PUBLISH_ROLLBACK_PATH: &str = "/api/publish/addon/rollback";
pub const PUBLISH_POLICY_PATH: &str = "/api/publish/addon/policy";
pub const PUBLISH_SYNC_UPSERT_PATH: &str = "/api/publish/addon/sync/upsert";
pub const PUBLISH_SYNC_REMOVE_PATH: &str = "/api/publish/addon/sync/remove";

pub fn publish_review_files_path(submission_id: &str) -> String {
    format!("{PUBLISH_REVIEW_SUBMISSION_PATH}/{submission_id}/files")
}

pub fn publish_review_download_path(submission_id: &str) -> String {
    format!("{PUBLISH_REVIEW_SUBMISSION_PATH}/{submission_id}/download")
}

pub fn publish_addon_history_path(addon_id: &str) -> String {
    format!("/api/publish/addon/{addon_id}/history")
}

pub const MAX_PUBLISH_ZIP_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PUBLISH_ICON_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PUBLISH_SYNC_FILE_BYTES: usize = 8 * 1024 * 1024;
/// Replay window for signed publishing requests (±5 minutes).
pub const PUBLISH_TIMESTAMP_WINDOW_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorInfo {
    pub discord_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub approved_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorRequestInfo {
    pub request_id: String,
    pub addon_id: String,
    pub addon_name: String,
    pub owner_id: String,
    pub owner_name: String,
    pub collaborator_id: String,
    #[serde(default)]
    pub collaborator_name: String,
    /// `"pending"`, `"approved"`, or `"rejected"`.
    pub status: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub review_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedSyncFileSummary {
    pub path: String,
    pub target: String,
    pub size: u64,
    #[serde(default)]
    pub live: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuildRoleInfo {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAddonPolicyRequest {
    pub addon_id: String,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default)]
    pub require_roles: Vec<String>,
    #[serde(default)]
    pub warning: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedAddonSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub release: u64,
    pub path: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub library: bool,
    #[serde(default)]
    pub kofi: String,
    pub owner_id: String,
    pub owner_name: String,
    pub is_owner: bool,
    #[serde(default)]
    pub is_collaborator: bool,
    #[serde(default)]
    pub collaborators: Vec<CollaboratorInfo>,
    #[serde(default)]
    pub pending_collaborators: Vec<CollaboratorRequestInfo>,
    #[serde(default)]
    pub sync_files: Vec<PublishedSyncFileSummary>,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_roles: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub warning: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionSummary {
    pub submission_id: String,
    pub addon_id: String,
    pub name: String,
    pub version: String,
    pub path: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    pub submitter_id: String,
    pub submitter_name: String,
    pub is_update: bool,
    /// `"pending"`, `"approved"`, or `"rejected"`.
    pub status: String,
    pub zip_size: u64,
    pub zip_sha256: String,
    #[serde(default)]
    pub lua_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_files: Vec<PublishedSyncFileSummary>,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub review_note: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishStatus {
    pub enabled: bool,
    #[serde(default)]
    pub review_updates: bool,
    #[serde(default)]
    pub is_reviewer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_key: Option<String>,
    #[serde(default)]
    pub my_addons: Vec<PublishedAddonSummary>,
    #[serde(default)]
    pub my_submissions: Vec<SubmissionSummary>,
    #[serde(default)]
    pub pending_reviews: Vec<SubmissionSummary>,
    #[serde(default)]
    pub pending_collaborator_reviews: Vec<CollaboratorRequestInfo>,
    /// Discord guild roles cached by the server for reviewers (empty when unavailable or in `--dev-auth`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guild_roles: Vec<GuildRoleInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChallengeResponse {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterKeyRequest {
    pub challenge_id: String,
    pub public_key: String,
    pub signature: String,
    /// Must be `true` to replace an already-linked key.
    #[serde(default)]
    pub replace: bool,
    /// Optional signature by the previously registered Ed25519 key proving key continuity on rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key_signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionDiffLine {
    /// `"hunk"`, `"ctx"`, `"add"`, or `"del"`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_line: Option<u32>,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionDiffSummary {
    pub files_added: usize,
    pub files_modified: usize,
    pub files_removed: usize,
    pub files_unchanged: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionFileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    #[serde(default)]
    pub truncated: bool,
    /// Change vs. live addon when inspecting an update: `"added"`, `"modified"`, `"removed"`, `"unchanged"`, or `""`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub change: String,
    /// Unified-style diff lines (populated for modified text files on update submissions).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<SubmissionDiffLine>,
    /// True when the diff was omitted or capped due to size, line budget, or timeout.
    #[serde(default)]
    pub diff_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionFilesResponse {
    pub submission_id: String,
    pub addon_id: String,
    pub zip_sha256: String,
    pub files: Vec<SubmissionFileEntry>,
    #[serde(default)]
    pub is_update: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_release: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_summary: Option<SubmissionDiffSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpublishAddonRequest {
    pub addon_id: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOwnerRequest {
    pub addon_id: String,
    pub new_owner_id: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackAddonRequest {
    pub addon_id: String,
    pub target_release: u64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonHistoryEntry {
    pub release: u64,
    pub version: String,
    pub zip_sha256: String,
    pub zip_size: u64,
    pub archived_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonHistoryResponse {
    pub addon_id: String,
    pub current_release: u64,
    pub history: Vec<AddonHistoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonManageResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterKeyResponse {
    pub public_key: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishSubmitSyncFile {
    pub target: String,
    #[serde(default)]
    pub live: bool,
    pub content_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishSubmitRequest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub long_description: String,
    pub path: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub library: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kofi: Option<String>,
    #[serde(default)]
    pub notes: String,
    pub zip_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_base64: Option<String>,
    /// `"png"`, `"webp"`, `"jpg"`, or `"jpeg"` when `icon_base64` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_ext: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_files: Vec<PublishSubmitSyncFile>,
    pub timestamp: i64,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishSubmitResponse {
    /// `"pending_review"` or `"published"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorActionRequest {
    pub addon_id: String,
    pub collaborator_id: String,
    #[serde(default)]
    pub collaborator_name: String,
    pub timestamp: i64,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorActionResponse {
    /// `"pending_review"` or `"removed"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecisionRequest {
    pub id: String,
    pub approve: bool,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecisionResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<u64>,
    pub message: String,
}

/// Domain-separated payload signed to link an author key to a Discord user.
pub fn key_registration_payload(discord_user_id: &str, nonce: &str, public_key: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        discord_user_id: &'a str,
        nonce: &'a str,
        public_key: &'a str,
    }
    let mut out = b"addon-manager-author-key-v1\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            discord_user_id,
            nonce,
            public_key,
        })
        .expect("serializing key registration payload"),
    );
    out
}

pub fn sign_key_registration(discord_user_id: &str, nonce: &str, key: &SigningKey) -> String {
    let pub_text = crate::format_public_key(&key.verifying_key());
    let payload = key_registration_payload(discord_user_id, nonce, &pub_text);
    B64.encode(key.sign(&payload).to_bytes())
}

pub fn verify_key_registration(
    discord_user_id: &str,
    nonce: &str,
    public_key: &str,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = key_registration_payload(discord_user_id, nonce, public_key);
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Domain-separated payload signed for a zip upload.
pub fn submit_payload(
    discord_user_id: &str,
    addon_id: &str,
    version: &str,
    path: &str,
    zip_sha256: &str,
    timestamp: i64,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        discord_user_id: &'a str,
        addon_id: &'a str,
        version: &'a str,
        path: &'a str,
        zip_sha256: String,
        timestamp: i64,
    }
    let mut out = b"addon-manager-publish-submit-v1\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            discord_user_id,
            addon_id,
            version,
            path,
            zip_sha256: zip_sha256.to_ascii_lowercase(),
            timestamp,
        })
        .expect("serializing publish submit payload"),
    );
    out
}

pub fn sign_submit(
    discord_user_id: &str,
    addon_id: &str,
    version: &str,
    path: &str,
    zip_sha256: &str,
    timestamp: i64,
    key: &SigningKey,
) -> String {
    let payload = submit_payload(discord_user_id, addon_id, version, path, zip_sha256, timestamp);
    B64.encode(key.sign(&payload).to_bytes())
}

/// Synced-file reference bound into a v2 submission signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubmitSyncDigestEntry<'a> {
    pub target: &'a str,
    pub live: bool,
    pub sha256: &'a str,
}

/// Domain-separated payload signed for a zip upload (uses v1 when `sync_files` is empty for backwards compatibility,
/// and v2 binding sorted `(target, live, sha256)` entries when `sync_files` is non-empty).
pub fn submit_payload_with_sync(
    discord_user_id: &str,
    addon_id: &str,
    version: &str,
    path: &str,
    zip_sha256: &str,
    sync_files: &[SubmitSyncDigestEntry<'_>],
    timestamp: i64,
) -> Vec<u8> {
    if sync_files.is_empty() {
        return submit_payload(discord_user_id, addon_id, version, path, zip_sha256, timestamp);
    }
    #[derive(Serialize)]
    struct SyncEntry<'a> {
        target: &'a str,
        live: bool,
        sha256: String,
    }
    #[derive(Serialize)]
    struct Payload<'a> {
        discord_user_id: &'a str,
        addon_id: &'a str,
        version: &'a str,
        path: &'a str,
        zip_sha256: String,
        sync_files: Vec<SyncEntry<'a>>,
        timestamp: i64,
    }
    let mut sorted: Vec<SyncEntry<'_>> = sync_files
        .iter()
        .map(|s| SyncEntry {
            target: s.target,
            live: s.live,
            sha256: s.sha256.to_ascii_lowercase(),
        })
        .collect();
    sorted.sort_by(|a, b| a.target.cmp(b.target));
    let mut out = b"addon-manager-publish-submit-v2\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            discord_user_id,
            addon_id,
            version,
            path,
            zip_sha256: zip_sha256.to_ascii_lowercase(),
            sync_files: sorted,
            timestamp,
        })
        .expect("serializing publish submit v2 payload"),
    );
    out
}

pub fn sign_submit_with_sync(
    input: &SubmitVerifyInput<'_>,
    sync_files: &[SubmitSyncDigestEntry<'_>],
    key: &SigningKey,
) -> String {
    let payload = submit_payload_with_sync(
        input.discord_user_id,
        input.addon_id,
        input.version,
        input.path,
        input.zip_sha256,
        sync_files,
        input.timestamp,
    );
    B64.encode(key.sign(&payload).to_bytes())
}

pub fn verify_submit_with_sync(
    input: &SubmitVerifyInput<'_>,
    sync_files: &[SubmitSyncDigestEntry<'_>],
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = submit_payload_with_sync(
        input.discord_user_id,
        input.addon_id,
        input.version,
        input.path,
        input.zip_sha256,
        sync_files,
        input.timestamp,
    );
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Parameters for verifying an author's signed addon submission payload.
pub struct SubmitVerifyInput<'a> {
    pub discord_user_id: &'a str,
    pub addon_id: &'a str,
    pub version: &'a str,
    pub path: &'a str,
    pub zip_sha256: &'a str,
    pub timestamp: i64,
}

pub fn verify_submit(
    input: &SubmitVerifyInput<'_>,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = submit_payload(
        input.discord_user_id,
        input.addon_id,
        input.version,
        input.path,
        input.zip_sha256,
        input.timestamp,
    );
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Domain-separated payload signed for collaborator `"request"` or `"remove"`.
pub fn collaborator_action_payload(
    action: &str,
    discord_user_id: &str,
    addon_id: &str,
    collaborator_id: &str,
    timestamp: i64,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        action: &'a str,
        discord_user_id: &'a str,
        addon_id: &'a str,
        collaborator_id: &'a str,
        timestamp: i64,
    }
    let mut out = b"addon-manager-publish-collab-v1\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            action,
            discord_user_id,
            addon_id,
            collaborator_id,
            timestamp,
        })
        .expect("serializing collaborator action payload"),
    );
    out
}

pub fn sign_collaborator_action(
    action: &str,
    discord_user_id: &str,
    addon_id: &str,
    collaborator_id: &str,
    timestamp: i64,
    key: &SigningKey,
) -> String {
    let payload = collaborator_action_payload(action, discord_user_id, addon_id, collaborator_id, timestamp);
    B64.encode(key.sign(&payload).to_bytes())
}

pub fn verify_collaborator_action(
    action: &str,
    discord_user_id: &str,
    addon_id: &str,
    collaborator_id: &str,
    timestamp: i64,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = collaborator_action_payload(action, discord_user_id, addon_id, collaborator_id, timestamp);
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Domain-separated payload signed by an addon owner for `unpublish`, `transfer`, or `rollback`.
pub fn addon_manage_payload(
    action: &str,
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    timestamp: i64,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        action: &'a str,
        discord_user_id: &'a str,
        addon_id: &'a str,
        target: &'a str,
        timestamp: i64,
    }
    let mut out = b"addon-manager-publish-manage-v1\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            action,
            discord_user_id,
            addon_id,
            target,
            timestamp,
        })
        .expect("serializing addon manage payload"),
    );
    out
}

pub fn sign_addon_manage_action(
    action: &str,
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    timestamp: i64,
    key: &SigningKey,
) -> String {
    let payload = addon_manage_payload(action, discord_user_id, addon_id, target, timestamp);
    B64.encode(key.sign(&payload).to_bytes())
}

pub fn verify_addon_manage_action(
    action: &str,
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    timestamp: i64,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = addon_manage_payload(action, discord_user_id, addon_id, target, timestamp);
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishSyncFileUpsertRequest {
    pub addon_id: String,
    pub target: String,
    #[serde(default)]
    pub live: bool,
    pub content_base64: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishSyncFileRemoveRequest {
    pub addon_id: String,
    pub target: String,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub signature: String,
}

/// Domain-separated payload signed by an author for adding/updating a server-synced file.
pub fn sync_file_upsert_payload(
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    live: bool,
    content_sha256: &str,
    timestamp: i64,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        discord_user_id: &'a str,
        addon_id: &'a str,
        target: &'a str,
        live: bool,
        content_sha256: String,
        timestamp: i64,
    }
    let mut out = b"addon-manager-publish-sync-upsert-v1\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            discord_user_id,
            addon_id,
            target,
            live,
            content_sha256: content_sha256.to_ascii_lowercase(),
            timestamp,
        })
        .expect("serializing sync upsert payload"),
    );
    out
}

pub fn sign_sync_file_upsert(
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    live: bool,
    content_sha256: &str,
    timestamp: i64,
    key: &SigningKey,
) -> String {
    let payload = sync_file_upsert_payload(discord_user_id, addon_id, target, live, content_sha256, timestamp);
    B64.encode(key.sign(&payload).to_bytes())
}

/// Parameters for verifying an author's signed synced-file upsert payload.
pub struct SyncFileUpsertVerifyInput<'a> {
    pub discord_user_id: &'a str,
    pub addon_id: &'a str,
    pub target: &'a str,
    pub live: bool,
    pub content_sha256: &'a str,
    pub timestamp: i64,
}

pub fn verify_sync_file_upsert(
    input: &SyncFileUpsertVerifyInput<'_>,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = sync_file_upsert_payload(
        input.discord_user_id,
        input.addon_id,
        input.target,
        input.live,
        input.content_sha256,
        input.timestamp,
    );
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Domain-separated payload signed by an author for removing a server-synced file.
pub fn sync_file_remove_payload(discord_user_id: &str, addon_id: &str, target: &str, timestamp: i64) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        discord_user_id: &'a str,
        addon_id: &'a str,
        target: &'a str,
        timestamp: i64,
    }
    let mut out = b"addon-manager-publish-sync-remove-v1\n".to_vec();
    out.extend_from_slice(
        &serde_json::to_vec(&Payload {
            discord_user_id,
            addon_id,
            target,
            timestamp,
        })
        .expect("serializing sync remove payload"),
    );
    out
}

pub fn sign_sync_file_remove(
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    timestamp: i64,
    key: &SigningKey,
) -> String {
    let payload = sync_file_remove_payload(discord_user_id, addon_id, target, timestamp);
    B64.encode(key.sign(&payload).to_bytes())
}

pub fn verify_sync_file_remove(
    discord_user_id: &str,
    addon_id: &str,
    target: &str,
    timestamp: i64,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = sync_file_remove_payload(discord_user_id, addon_id, target, timestamp);
    key.verify_strict(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_signatures_round_trip_and_reject_tampering() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let vk = key.verifying_key();
        let pub_text = crate::format_public_key(&vk);

        let reg_sig = sign_key_registration("123456789012345678", "nonce-abc", &key);
        assert!(verify_key_registration("123456789012345678", "nonce-abc", &pub_text, &reg_sig, &vk).is_ok());
        assert!(verify_key_registration("999999999999999999", "nonce-abc", &pub_text, &reg_sig, &vk).is_err());

        let sub_sig = sign_submit(
            "123456789012345678",
            "hello",
            "1.0.0",
            "Hello",
            "deadbeef",
            1_700_000_000,
            &key,
        );
        assert!(verify_submit(
            &SubmitVerifyInput {
                discord_user_id: "123456789012345678",
                addon_id: "hello",
                version: "1.0.0",
                path: "Hello",
                zip_sha256: "DEADBEEF",
                timestamp: 1_700_000_000,
            },
            &sub_sig,
            &vk,
        )
        .is_ok());
        assert!(verify_submit(
            &SubmitVerifyInput {
                discord_user_id: "123456789012345678",
                addon_id: "hello",
                version: "1.0.1",
                path: "Hello",
                zip_sha256: "deadbeef",
                timestamp: 1_700_000_000,
            },
            &sub_sig,
            &vk,
        )
        .is_err());

        let col_sig = sign_collaborator_action(
            "request",
            "123456789012345678",
            "hello",
            "234567890123456789",
            1_700_000_000,
            &key,
        );
        assert!(verify_collaborator_action(
            "request",
            "123456789012345678",
            "hello",
            "234567890123456789",
            1_700_000_000,
            &col_sig,
            &vk,
        )
        .is_ok());
        assert!(verify_collaborator_action(
            "remove",
            "123456789012345678",
            "hello",
            "234567890123456789",
            1_700_000_000,
            &col_sig,
            &vk,
        )
        .is_err());

        let sync_up = sign_sync_file_upsert(
            "123456789012345678",
            "hello",
            "Hello/prices.json",
            true,
            "abcd1234",
            1_700_000_000,
            &key,
        );
        assert!(verify_sync_file_upsert(
            &SyncFileUpsertVerifyInput {
                discord_user_id: "123456789012345678",
                addon_id: "hello",
                target: "Hello/prices.json",
                live: true,
                content_sha256: "ABCD1234",
                timestamp: 1_700_000_000,
            },
            &sync_up,
            &vk,
        )
        .is_ok());
        assert!(verify_sync_file_upsert(
            &SyncFileUpsertVerifyInput {
                discord_user_id: "123456789012345678",
                addon_id: "hello",
                target: "Hello/prices.json",
                live: false,
                content_sha256: "abcd1234",
                timestamp: 1_700_000_000,
            },
            &sync_up,
            &vk,
        )
        .is_err());

        let sync_rm = sign_sync_file_remove("123456789012345678", "hello", "Hello/prices.json", 1_700_000_000, &key);
        assert!(verify_sync_file_remove(
            "123456789012345678",
            "hello",
            "Hello/prices.json",
            1_700_000_000,
            &sync_rm,
            &vk,
        )
        .is_ok());
        assert!(verify_sync_file_remove(
            "123456789012345678",
            "hello",
            "Hello/other.json",
            1_700_000_000,
            &sync_rm,
            &vk,
        )
        .is_err());
    }
}
