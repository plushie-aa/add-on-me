//! Ed25519 key parsing/formatting, canonical signing payloads, and release verification.

use std::borrow::Cow;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;

use crate::{
    manifest::{has_live_sync, is_false, AddonInfo},
    time::parse_utc_timestamp_secs,
    validation::is_safe_live_data_path,
};

#[inline]
pub(crate) fn ascii_lower_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(s.to_ascii_lowercase())
    } else {
        Cow::Borrowed(s)
    }
}

#[inline]
fn decode_ed25519_sig(encoded: &str) -> Result<Signature, SignatureProblem> {
    let trimmed = encoded.trim();
    // 64 raw bytes in standard base64 is 86 chars unpadded or 88 chars padded (`==`).
    if trimmed.len() < 86 || trimmed.len() > 88 {
        return Err(SignatureProblem::Malformed);
    }
    let mut buf = [0u8; 66];
    let n = B64
        .decode_slice(trimmed.as_bytes(), &mut buf)
        .map_err(|_| SignatureProblem::Malformed)?;
    if n != 64 {
        return Err(SignatureProblem::Malformed);
    }
    Signature::from_slice(&buf[..64]).map_err(|_| SignatureProblem::Malformed)
}

#[inline]
pub(crate) fn domain_json_payload<T: Serialize>(prefix: &[u8], payload: &T, cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + cap);
    out.extend_from_slice(prefix);
    serde_json::to_writer(&mut out, payload).expect("serialising plain data cannot fail");
    out
}

#[inline]
pub(crate) fn sign_ed25519(payload: &[u8], key: &SigningKey) -> String {
    B64.encode(key.sign(payload).to_bytes())
}

#[inline]
pub(crate) fn verify_ed25519(payload: &[u8], signature_b64: &str, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    let sig = decode_ed25519_sig(signature_b64)?;
    key.verify_strict(payload, &sig).map_err(|_| SignatureProblem::Invalid)
}

pub(crate) fn check_expiry(raw_exp: Option<&str>, now_unix_secs: Option<i64>) -> Result<(), SignatureProblem> {
    if let Some(raw_exp) = raw_exp.filter(|s| !s.is_empty()) {
        let Some(exp_ts) = parse_utc_timestamp_secs(raw_exp) else {
            return Err(SignatureProblem::Malformed);
        };
        if now_unix_secs.is_some_and(|now| now >= exp_ts) {
            return Err(SignatureProblem::Expired);
        }
    }
    Ok(())
}

fn sorted_unique_strs(items: &[String]) -> Vec<&str> {
    let mut out: Vec<&str> = items.iter().map(String::as_str).collect();
    if out.len() > 1 {
        out.sort_unstable();
        out.dedup();
    }
    out
}

fn check_live_sync_paths(info: &AddonInfo) -> Result<(), SignatureProblem> {
    for f in info.sync.iter().filter(|f| f.live) {
        if !is_safe_live_data_path(&f.path) || !is_safe_live_data_path(&f.target) {
            return Err(SignatureProblem::Invalid);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureProblem {
    Missing,
    Malformed,
    Invalid,
    NoRelease,
    Expired,
}

impl std::fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SignatureProblem::Missing => "it is not signed",
            SignatureProblem::Malformed => "its signature is unreadable",
            SignatureProblem::Invalid => "its signature does not match the publisher's key",
            SignatureProblem::NoRelease => "it has no release number",
            SignatureProblem::Expired => "its signature has expired",
        })
    }
}

/// Domain-separated canonical JSON bytes signed for an [`AddonInfo`] (omits empty post-v1 fields for backwards compatibility).
pub fn signing_payload(info: &AddonInfo) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        id: &'a str,
        name: &'a str,
        alias: &'a str,
        version: &'a str,
        release: Option<u64>,
        description: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        long_description: &'a str,
        path: &'a str,
        tags: Vec<&'a str>,
        size: u64,
        sha256: Cow<'a, str>,
        sync: Vec<(&'a str, &'a str, u64, Cow<'a, str>)>,
        #[serde(skip_serializing_if = "str::is_empty")]
        author: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        repo: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        branch: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        icon: Option<&'a str>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        dependencies: Vec<&'a str>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        keywords: Vec<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<&'a str>,
        #[serde(skip_serializing_if = "is_false")]
        library: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        kofi: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        added_at: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        published_at: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        commit: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        downloads: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        like_percentage: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        votes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        data_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        min_data_release: Option<u64>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        live_sync: Vec<(&'a str, &'a str)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        release_notes: Option<&'a str>,
    }
    let tags = sorted_unique_strs(&info.tags);
    let keywords = sorted_unique_strs(&info.keywords);
    let dependencies: Vec<&str> = info.dependencies.iter().map(String::as_str).collect();
    let mut live_sync: Vec<(&str, &str)> = Vec::new();
    let mut static_sync: Vec<(&str, &str, u64, Cow<'_, str>)> = Vec::new();
    for f in &info.sync {
        if f.live {
            live_sync.push((f.path.as_str(), f.target.as_str()));
        } else {
            static_sync.push((f.path.as_str(), f.target.as_str(), f.size, ascii_lower_cow(&f.sha256)));
        }
    }
    if live_sync.len() > 1 {
        live_sync.sort_unstable();
    }
    let payload = Payload {
        id: &info.id,
        name: &info.name,
        alias: &info.alias,
        version: &info.version,
        release: info.release,
        description: &info.description,
        long_description: &info.long_description,
        path: &info.path,
        tags,
        size: info.size,
        sha256: ascii_lower_cow(&info.sha256),
        sync: static_sync,
        author: &info.author,
        repo: &info.repo,
        branch: &info.branch,
        icon: info.icon.as_deref().filter(|s| !s.is_empty()),
        dependencies,
        keywords,
        warning: info.warning.as_deref().filter(|s| !s.is_empty()),
        library: info.library,
        kofi: info.kofi.as_deref().filter(|s| !s.is_empty()),
        added_at: info.added_at.as_deref().filter(|s| !s.is_empty()),
        published_at: info.published_at.as_deref().filter(|s| !s.is_empty()),
        commit: info.commit.as_deref().filter(|s| !s.is_empty()),
        downloads: info.downloads,
        like_percentage: info.like_percentage,
        votes: info.votes,
        data_key: info.data_key.as_deref().filter(|s| !s.is_empty()),
        min_data_release: info.min_data_release.filter(|&r| r > 0),
        live_sync,
        release_notes: info.release_notes.as_deref().filter(|s| !s.is_empty()),
    };
    domain_json_payload(b"addon-manager release v1\n", &payload, 384)
}

pub fn sign(info: &AddonInfo, key: &SigningKey) -> String {
    sign_ed25519(&signing_payload(info), key)
}

pub fn verify(info: &AddonInfo, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    let encoded = info.signature.as_deref().ok_or(SignatureProblem::Missing)?;
    verify_ed25519(&signing_payload(info), encoded, key)?;
    if !info.release.is_some_and(|r| r > 0) {
        return Err(SignatureProblem::NoRelease);
    }
    check_live_sync_paths(info)
}

/// Domain-separated canonical JSON bytes signed by `data.key` for `live` synced files.
pub fn data_signing_payload(info: &AddonInfo) -> Vec<u8> {
    #[derive(Serialize)]
    struct DataPayload<'a> {
        id: &'a str,
        data_release: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        data_expires_at: Option<&'a str>,
        files: Vec<(&'a str, &'a str, u64, String)>,
    }
    let mut files: Vec<(&str, &str, u64, String)> = info
        .sync
        .iter()
        .filter(|f| f.live)
        .map(|f| {
            (
                f.path.as_str(),
                f.target.as_str(),
                f.size,
                f.sha256.to_ascii_lowercase(),
            )
        })
        .collect();
    files.sort_unstable_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));
    let payload = DataPayload {
        id: &info.id,
        data_release: info.data_release,
        data_expires_at: info.data_expires_at.as_deref().filter(|s| !s.is_empty()),
        files,
    };
    domain_json_payload(b"addon-manager data v1\n", &payload, 256)
}

pub fn sign_data(info: &AddonInfo, data_key: &SigningKey) -> String {
    sign_ed25519(&data_signing_payload(info), data_key)
}

pub fn verify_data(info: &AddonInfo, data_key: &VerifyingKey) -> Result<(), SignatureProblem> {
    verify_data_inner(info, data_key, None)
}

/// Like [`verify_data`], additionally enforcing `data_expires_at` against `now_unix_secs`.
pub fn verify_data_at(info: &AddonInfo, data_key: &VerifyingKey, now_unix_secs: i64) -> Result<(), SignatureProblem> {
    verify_data_inner(info, data_key, Some(now_unix_secs))
}

fn verify_data_inner(
    info: &AddonInfo,
    data_key: &VerifyingKey,
    now_unix_secs: Option<i64>,
) -> Result<(), SignatureProblem> {
    if !has_live_sync(info) {
        return Ok(());
    }
    check_live_sync_paths(info)?;
    let encoded = info.data_signature.as_deref().ok_or(SignatureProblem::Missing)?;
    verify_ed25519(&data_signing_payload(info), encoded, data_key)?;
    let Some(data_release) = info.data_release.filter(|&r| r > 0) else {
        return Err(SignatureProblem::NoRelease);
    };
    if let Some(floor) = info.min_data_release.filter(|&r| r > 0) {
        if data_release < floor {
            return Err(SignatureProblem::Invalid);
        }
    }
    check_expiry(info.data_expires_at.as_deref(), now_unix_secs)
}

pub fn parse_public_key(text: &str) -> Option<VerifyingKey> {
    let b64 = text.trim().strip_prefix("ed25519:")?;
    let bytes: [u8; 32] = B64.decode(b64).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok().filter(|vk| !vk.is_weak())
}

pub fn format_public_key(key: &VerifyingKey) -> String {
    format!("ed25519:{}", B64.encode(key.as_bytes()))
}

pub fn parse_secret_key(text: &str) -> Option<SigningKey> {
    let b64 = text.trim().strip_prefix("ed25519-secret:")?;
    let bytes: [u8; 32] = B64.decode(b64).ok()?.try_into().ok()?;
    Some(SigningKey::from_bytes(&bytes))
}

pub fn format_secret_key(key: &SigningKey) -> String {
    format!("ed25519-secret:{}", B64.encode(key.to_bytes()))
}
