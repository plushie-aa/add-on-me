//! Addon catalog manifest types, auth protocol DTOs, and API path helpers.

use serde::{Deserialize, Serialize};

pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

/// Addon catalog entry advertised by a server.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AddonInfo {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub alias: String,
    pub version: String,
    /// Monotonic release counter (no downgrades); required for signed addons.
    #[serde(default)]
    pub release: Option<u64>,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub long_description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub library: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kofi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloads: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub like_percentage: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub votes: Option<u64>,
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub sync: Vec<SyncFile>,
    /// Delegated Ed25519 public key (`ed25519:<base64>`) for `live` synced files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_key: Option<String>,
    /// Publisher-signed monotonic floor for `data_release` (prevents pairing a newer addon release with stale live data).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_data_release: Option<u64>,
    /// Monotonic release counter for `live` synced data files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_release: Option<u64>,
    /// Optional UTC expiration (`YYYY-MM-DDTHH:MM:SSZ`) for `live` synced data (anti-freeze protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_expires_at: Option<String>,
    /// Base64 Ed25519 signature over [`crate::data_signing_payload`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_signature: Option<String>,
    /// Display-only access-control flag; not covered by [`crate::signing_payload`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub restricted: bool,
    /// Base64 Ed25519 signature over [`crate::signing_payload`]; `None` if unsigned.
    #[serde(default)]
    pub signature: Option<String>,
}

/// Synced file kept identical to the server's copy.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SyncFile {
    pub path: String,
    pub target: String,
    pub size: u64,
    pub sha256: String,
    /// Signed separately under [`AddonInfo::data_signature`] via [`AddonInfo::data_key`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub live: bool,
}

pub fn has_live_sync(info: &AddonInfo) -> bool {
    info.sync.iter().any(|f| f.live)
}

pub const LIST_PATH: &str = "/api/addons";

pub fn download_path(id: &str) -> String {
    format!("{LIST_PATH}/{id}/download")
}

pub fn icon_path(id: &str) -> String {
    format!("{LIST_PATH}/{id}/icon")
}

/// Unencoded URL path segments for a synced file (callers must percent-encode each segment).
pub fn file_path_segments<'a>(id: &'a str, path: &'a str) -> Vec<&'a str> {
    let mut segs = vec!["api", "addons", id, "files"];
    segs.extend(path.split('/'));
    segs
}

pub const PUBLISHER_KEY_PATH: &str = "/api/publisher-key";
pub const DATA_KEY_PATH: &str = "/api/data-key";
pub const SERVER_ICON_PATH: &str = "/api/icon";
pub const AUTH_INFO_PATH: &str = "/api/auth/info";
pub const AUTH_DISCORD_START_PATH: &str = "/api/auth/discord/start";
pub const AUTH_DISCORD_CALLBACK_PATH: &str = "/api/auth/discord/callback";
pub const AUTH_DISCORD_POLL_PATH: &str = "/api/auth/discord/poll";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUser {
    pub id: String,
    pub username: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthInfo {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// True when authentication is required even to list addons.
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<AuthUser>,
    /// `"ok"`, `"unauthorized"`, `"forbidden"`, or `"unavailable"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub publish_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_reviewer: bool,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub pending_reviews: usize,
    /// Optional server icon URL path (e.g. `"/api/icon?v=..."`) when the server serves a custom emblem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_icon: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordStartRequest {
    pub code_challenge: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordStartResponse {
    pub login_id: String,
    pub auth_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordPollRequest {
    pub login_id: String,
    pub code_verifier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordPollResponse {
    /// `"pending"`, `"ok"`, or `"error"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<AuthUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
