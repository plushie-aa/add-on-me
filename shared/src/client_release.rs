//! Client self-update release manifest types, target helpers, and Ed25519 verification.

use std::borrow::Cow;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::crypto::{
    ascii_lower_cow, check_expiry, domain_json_payload, sign_ed25519, verify_ed25519, SignatureProblem,
};

pub const CLIENT_RELEASE_PATH: &str = "/api/client/release";

/// Dedicated client update key (`client/client.pub`); falls back to `publisher.pub`.
pub const CLIENT_PUBLISHER_KEY_PATH: &str = "/api/client/publisher-key";

pub fn client_download_path(target: &str) -> String {
    format!("/api/client/download/{target}")
}

pub const GITHUB_CLIENT_RELEASE_ASSET: &str = "client-release.json";
pub const GITHUB_CLIENT_KEY_ASSET: &str = "client.pub";

pub fn github_client_asset_name(target: &str) -> String {
    if target.starts_with("windows-") {
        format!("add-on-me-{target}.exe")
    } else {
        format!("add-on-me-{target}")
    }
}

pub fn current_target() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTarget {
    pub target: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRelease {
    pub version: String,
    /// Monotonic release counter (>= 1; prevents rollbacks).
    pub release: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Optional UTC expiration (`YYYY-MM-DDTHH:MM:SSZ`) for anti-freeze protection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub targets: Vec<ClientTarget>,
    /// Base64 Ed25519 signature over [`client_signing_payload`].
    #[serde(default)]
    pub signature: Option<String>,
}

pub fn is_valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 64
        && target.contains('-')
        && !target.starts_with('-')
        && !target.ends_with('-')
        && target
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

/// Domain-separated canonical JSON bytes signed for a [`ClientRelease`].
pub fn client_signing_payload(info: &ClientRelease) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        version: &'a str,
        release: u64,
        #[serde(skip_serializing_if = "str::is_empty")]
        notes: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        expires_at: Option<&'a str>,
        targets: Vec<(&'a str, u64, Cow<'a, str>)>,
    }
    let mut targets: Vec<(&str, u64, Cow<'_, str>)> = info
        .targets
        .iter()
        .map(|t| (t.target.as_str(), t.size, ascii_lower_cow(&t.sha256)))
        .collect();
    if targets.len() > 1 {
        targets.sort_unstable_by(|a, b| a.0.cmp(b.0));
    }
    let payload = Payload {
        version: &info.version,
        release: info.release,
        notes: &info.notes,
        expires_at: info.expires_at.as_deref(),
        targets,
    };
    domain_json_payload(b"addon-manager client-release v1\n", &payload, 256)
}

pub fn sign_client_release(info: &ClientRelease, key: &SigningKey) -> String {
    sign_ed25519(&client_signing_payload(info), key)
}

pub fn verify_client_release(info: &ClientRelease, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    verify_client_release_inner(info, key, None)
}

/// Like [`verify_client_release`], additionally enforcing `expires_at` against `now_unix_secs`.
pub fn verify_client_release_at(
    info: &ClientRelease,
    key: &VerifyingKey,
    now_unix_secs: i64,
) -> Result<(), SignatureProblem> {
    verify_client_release_inner(info, key, Some(now_unix_secs))
}

fn verify_client_release_inner(
    info: &ClientRelease,
    key: &VerifyingKey,
    now_unix_secs: Option<i64>,
) -> Result<(), SignatureProblem> {
    let encoded = info.signature.as_deref().ok_or(SignatureProblem::Missing)?;
    verify_ed25519(&client_signing_payload(info), encoded, key)?;
    if info.release == 0 {
        return Err(SignatureProblem::NoRelease);
    }
    check_expiry(info.expires_at.as_deref(), now_unix_secs)
}
