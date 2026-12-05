//! Shared DTOs, route constants, and domain-separated Ed25519 signing helpers
//! for per-server addon publishing, author key linking, collaborators, and the
//! moderator review queue.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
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

/// Maximum accepted raw zip size for a published addon upload (16 MiB).
pub const MAX_PUBLISH_ZIP_BYTES: usize = 16 * 1024 * 1024;
/// Maximum accepted raw icon size for a published addon upload (2 MiB).
pub const MAX_PUBLISH_ICON_BYTES: usize = 2 * 1024 * 1024;
/// Maximum replay window for signed publishing requests (±5 minutes).
pub const PUBLISH_TIMESTAMP_WINDOW_SECS: i64 = 300;

/// One approved collaborator on a published addon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorInfo {
    pub discord_id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub approved_at: String,
}

/// One pending/reviewed request by an addon owner to add a collaborator.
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

/// Summary of one published addon owned by or shared with the signed-in user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedAddonSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub release: u64,
    pub path: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub owner_id: String,
    pub owner_name: String,
    pub is_owner: bool,
    #[serde(default)]
    pub collaborators: Vec<CollaboratorInfo>,
    #[serde(default)]
    pub pending_collaborators: Vec<CollaboratorRequestInfo>,
}

/// Summary of one addon submission (new addon or reviewed update).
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
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub review_note: String,
}

/// Response from `GET /api/publish/status`.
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
}

/// Response from `POST /api/publish/key/challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyChallengeResponse {
    pub challenge_id: String,
    pub nonce: String,
    pub expires_in_secs: u64,
}

/// Request body for `POST /api/publish/key/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterKeyRequest {
    pub challenge_id: String,
    /// `ed25519:<base64>`
    pub public_key: String,
    /// Base64 Ed25519 signature over [`key_registration_payload`].
    pub signature: String,
    /// Must be `true` to replace an already-linked key for this Discord user.
    #[serde(default)]
    pub replace: bool,
}

/// Response from `POST /api/publish/key/register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterKeyResponse {
    pub public_key: String,
    pub message: String,
}

/// Request body for `POST /api/publish/submit`.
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
    /// UTC Unix seconds when the author signed this upload.
    pub timestamp: i64,
    /// Base64 Ed25519 signature over [`submit_payload`].
    pub signature: String,
}

/// Response from `POST /api/publish/submit`.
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

/// Request body for `POST /api/publish/collaborators/request` and `.../remove`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorActionRequest {
    pub addon_id: String,
    pub collaborator_id: String,
    #[serde(default)]
    pub collaborator_name: String,
    /// UTC Unix seconds when the owner signed this request.
    pub timestamp: i64,
    /// Base64 Ed25519 signature over [`collaborator_action_payload`].
    pub signature: String,
}

/// Response from collaborator request/remove endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollaboratorActionResponse {
    /// `"pending_review"` or `"removed"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub message: String,
}

/// Request body for reviewer approval/rejection endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecisionRequest {
    pub id: String,
    pub approve: bool,
    #[serde(default)]
    pub note: String,
}

/// Response from reviewer approval/rejection endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecisionResponse {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<u64>,
    pub message: String,
}

/// Domain-separated payload signed to prove ownership of an author key when
/// linking it to a Discord user account.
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
    key.verify(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Domain-separated payload signed by an author or collaborator for a zip upload.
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

#[allow(clippy::too_many_arguments)]
pub fn verify_submit(
    discord_user_id: &str,
    addon_id: &str,
    version: &str,
    path: &str,
    zip_sha256: &str,
    timestamp: i64,
    signature_b64: &str,
    key: &VerifyingKey,
) -> Result<(), SignatureProblem> {
    let bytes = B64
        .decode(signature_b64.trim())
        .map_err(|_| SignatureProblem::Malformed)?;
    let sig = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    let payload = submit_payload(discord_user_id, addon_id, version, path, zip_sha256, timestamp);
    key.verify(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

/// Domain-separated payload signed by an addon owner when requesting or removing
/// a collaborator (`action` is `"request"` or `"remove"`).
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
    key.verify(&payload, &sig).map_err(|_| SignatureProblem::Invalid)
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

        let sub_sig = sign_submit("123456789012345678", "hello", "1.0.0", "Hello", "deadbeef", 1_700_000_000, &key);
        assert!(verify_submit(
            "123456789012345678",
            "hello",
            "1.0.0",
            "Hello",
            "DEADBEEF",
            1_700_000_000,
            &sub_sig,
            &vk,
        )
        .is_ok());
        assert!(verify_submit(
            "123456789012345678",
            "hello",
            "1.0.1",
            "Hello",
            "deadbeef",
            1_700_000_000,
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
    }
}
