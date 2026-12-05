//! Shared protocol types, Ed25519 signing/verification, and validation helpers.

pub mod config;
pub mod main_lua;
pub mod publish;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

fn is_false(b: &bool) -> bool {
    !*b
}

/// Addon catalog entry advertised by a server.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Monotonic release counter for `live` synced data files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_release: Option<u64>,
    /// Base64 Ed25519 signature over [`data_signing_payload`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_signature: Option<String>,
    /// Display-only access-control flag; not covered by [`signing_payload`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub restricted: bool,
    /// Base64 Ed25519 signature over [`signing_payload`]; `None` if unsigned.
    #[serde(default)]
    pub signature: Option<String>,
}

/// Synced file kept identical to the server's copy.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFile {
    pub path: String,
    pub target: String,
    pub size: u64,
    pub sha256: String,
    /// Signed separately under [`AddonInfo::data_signature`] via [`AddonInfo::data_key`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub live: bool,
}

pub const PUBLISHER_KEY_PATH: &str = "/api/publisher-key";
pub const DATA_KEY_PATH: &str = "/api/data-key";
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
        targets: Vec<(&'a str, u64, String)>,
    }
    let mut targets: Vec<(&str, u64, String)> = info
        .targets
        .iter()
        .map(|t| (t.target.as_str(), t.size, t.sha256.to_ascii_lowercase()))
        .collect();
    targets.sort_by(|a, b| a.0.cmp(b.0));
    let payload = Payload {
        version: &info.version,
        release: info.release,
        notes: &info.notes,
        expires_at: info.expires_at.as_deref(),
        targets,
    };
    let mut out = b"addon-manager client-release v1\n".to_vec();
    out.extend(serde_json::to_vec(&payload).expect("serialising plain data cannot fail"));
    out
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix seconds.
pub fn parse_utc_timestamp_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let without_z = s.strip_suffix('Z').or_else(|| s.strip_suffix('z'))?;
    let (date, time_full) = without_z.split_once('T').or_else(|| without_z.split_once('t'))?;
    let time = match time_full.split_once('.') {
        Some((hms, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            hms
        }
        None => time_full,
    };
    let mut d = date.split('-');
    let year: i64 = d.next().filter(|p| p.len() == 4)?.parse().ok()?;
    let month: u32 = d.next().filter(|p| p.len() == 2)?.parse().ok()?;
    let day: u32 = d.next().filter(|p| p.len() == 2)?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }

    let mut t = time.split(':');
    let hour: u32 = t.next().filter(|p| p.len() == 2)?.parse().ok()?;
    let min: u32 = t.next().filter(|p| p.len() == 2)?.parse().ok()?;
    let sec: u32 = t.next().filter(|p| p.len() == 2)?.parse().ok()?;
    if t.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add((hour as i64) * 3600 + (min as i64) * 60 + (sec as i64))
}

pub fn format_utc_timestamp_secs(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

pub fn sign_client_release(info: &ClientRelease, key: &SigningKey) -> String {
    B64.encode(key.sign(&client_signing_payload(info)).to_bytes())
}

pub fn verify_client_release(info: &ClientRelease, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    let encoded = info.signature.as_deref().ok_or(SignatureProblem::Missing)?;
    let bytes = B64.decode(encoded.trim()).map_err(|_| SignatureProblem::Malformed)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    key.verify_strict(&client_signing_payload(info), &signature)
        .map_err(|_| SignatureProblem::Invalid)?;
    if info.release == 0 {
        return Err(SignatureProblem::NoRelease);
    }
    Ok(())
}

/// Compares two SemVer 2.0 strings (optional leading `v`); returns `None` if invalid.
pub fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let a = parse_semver(a)?;
    let b = parse_semver(b)?;
    match a.core.cmp(&b.core) {
        std::cmp::Ordering::Equal => Some(compare_prerelease(a.pre, b.pre)),
        other => Some(other),
    }
}

struct SemVer<'a> {
    core: (u64, u64, u64),
    pre: Option<&'a str>,
}

fn parse_semver(raw: &str) -> Option<SemVer<'_>> {
    let s = raw.trim();
    let s = s.strip_prefix('v').or_else(|| s.strip_prefix('V')).unwrap_or(s);
    // Drop +build metadata (ignored in version precedence per SemVer 2.0).
    let s = s.split_once('+').map_or(s, |(before, _)| before);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p)),
        Some(_) => return None,
        None => (s, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(SemVer {
        core: (major, minor, patch),
        pre,
    })
}

fn compare_prerelease(a: Option<&str>, b: Option<&str>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let mut ai = a.split('.');
            let mut bi = b.split('.');
            loop {
                match (ai.next(), bi.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) => {
                        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                            (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                            (Ok(_), Err(_)) => Ordering::Less,
                            (Err(_), Ok(_)) => Ordering::Greater,
                            (Err(_), Err(_)) => x.cmp(y),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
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
        sha256: String,
        sync: Vec<(&'a str, &'a str, u64, String)>,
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
        #[serde(skip_serializing_if = "Vec::is_empty")]
        live_sync: Vec<(&'a str, &'a str)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        release_notes: Option<&'a str>,
    }
    let mut tags: Vec<&str> = info.tags.iter().map(String::as_str).collect();
    tags.sort_unstable();
    tags.dedup();
    let mut keywords: Vec<&str> = info.keywords.iter().map(String::as_str).collect();
    keywords.sort_unstable();
    keywords.dedup();
    let dependencies: Vec<&str> = info.dependencies.iter().map(String::as_str).collect();
    let mut live_sync: Vec<(&str, &str)> = info
        .sync
        .iter()
        .filter(|f| f.live)
        .map(|f| (f.path.as_str(), f.target.as_str()))
        .collect();
    live_sync.sort_unstable();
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
        sha256: info.sha256.to_ascii_lowercase(),
        sync: info
            .sync
            .iter()
            .filter(|f| !f.live)
            .map(|f| (f.path.as_str(), f.target.as_str(), f.size, f.sha256.to_ascii_lowercase()))
            .collect(),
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
        live_sync,
        release_notes: info.release_notes.as_deref().filter(|s| !s.is_empty()),
    };
    let mut out = b"addon-manager release v1\n".to_vec();
    out.extend(serde_json::to_vec(&payload).expect("serialising plain data cannot fail"));
    out
}

pub fn has_live_sync(info: &AddonInfo) -> bool {
    info.sync.iter().any(|f| f.live)
}

/// Rejects Lua and native/script executable extensions for `live` data paths.
pub fn is_safe_live_data_path(path: &str) -> bool {
    let Some(clean) = clean_rel_path(path) else {
        return false;
    };
    let leaf = clean.rsplit('/').next().unwrap_or("");
    let lower = leaf.to_ascii_lowercase();
    const FORBIDDEN_EXTS: &[&str] = &[
        ".lua", ".luac", ".dll", ".exe", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js",
        ".jse", ".mjs", ".cjs", ".wsf", ".wsh", ".sh", ".so", ".dylib", ".com", ".msi", ".msp",
        ".scr", ".pif", ".jar", ".py", ".rb", ".pl", ".lnk", ".url", ".hta", ".chm", ".cpl",
        ".reg", ".scf", ".msc", ".command", ".desktop", ".appimage", ".pkg", ".app", ".workflow",
        ".action",
    ];
    !FORBIDDEN_EXTS.iter().any(|ext| lower.ends_with(ext))
}

pub fn is_valid_discord_snowflake(s: &str) -> bool {
    (15..=22).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Domain-separated canonical JSON bytes signed by `data.key` for `live` synced files.
pub fn data_signing_payload(info: &AddonInfo) -> Vec<u8> {
    #[derive(Serialize)]
    struct DataPayload<'a> {
        id: &'a str,
        data_release: Option<u64>,
        files: Vec<(&'a str, &'a str, u64, String)>,
    }
    let mut files: Vec<(&str, &str, u64, String)> = info
        .sync
        .iter()
        .filter(|f| f.live)
        .map(|f| (f.path.as_str(), f.target.as_str(), f.size, f.sha256.to_ascii_lowercase()))
        .collect();
    files.sort_unstable_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)));
    let payload = DataPayload {
        id: &info.id,
        data_release: info.data_release,
        files,
    };
    let mut out = b"addon-manager data v1\n".to_vec();
    out.extend(serde_json::to_vec(&payload).expect("serialising plain data cannot fail"));
    out
}

pub fn sign_data(info: &AddonInfo, data_key: &SigningKey) -> String {
    B64.encode(data_key.sign(&data_signing_payload(info)).to_bytes())
}

pub fn verify_data(info: &AddonInfo, data_key: &VerifyingKey) -> Result<(), SignatureProblem> {
    if !has_live_sync(info) {
        return Ok(());
    }
    for f in info.sync.iter().filter(|f| f.live) {
        if !is_safe_live_data_path(&f.path) || !is_safe_live_data_path(&f.target) {
            return Err(SignatureProblem::Invalid);
        }
    }
    let encoded = info.data_signature.as_deref().ok_or(SignatureProblem::Missing)?;
    let bytes = B64.decode(encoded.trim()).map_err(|_| SignatureProblem::Malformed)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    data_key
        .verify_strict(&data_signing_payload(info), &signature)
        .map_err(|_| SignatureProblem::Invalid)?;
    if !info.data_release.is_some_and(|r| r > 0) {
        return Err(SignatureProblem::NoRelease);
    }
    Ok(())
}

pub fn sign(info: &AddonInfo, key: &SigningKey) -> String {
    B64.encode(key.sign(&signing_payload(info)).to_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureProblem {
    Missing,
    Malformed,
    Invalid,
    NoRelease,
}

impl std::fmt::Display for SignatureProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SignatureProblem::Missing => "it is not signed",
            SignatureProblem::Malformed => "its signature is unreadable",
            SignatureProblem::Invalid => "its signature does not match the publisher's key",
            SignatureProblem::NoRelease => "it has no release number",
        })
    }
}

pub fn verify(info: &AddonInfo, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    let encoded = info.signature.as_deref().ok_or(SignatureProblem::Missing)?;
    let bytes = B64.decode(encoded.trim()).map_err(|_| SignatureProblem::Malformed)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    key.verify_strict(&signing_payload(info), &signature)
        .map_err(|_| SignatureProblem::Invalid)?;
    if info.release.is_none() {
        return Err(SignatureProblem::NoRelease);
    }
    if has_live_sync(info) {
        for f in info.sync.iter().filter(|f| f.live) {
            if !is_safe_live_data_path(&f.path) || !is_safe_live_data_path(&f.target) {
                return Err(SignatureProblem::Invalid);
            }
        }
    }
    Ok(())
}

pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub fn kdl_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || matches!(
                    c,
                    '\u{0085}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                ) =>
            {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn apply_lua_fallbacks(
    author: &mut String,
    version: &mut String,
    description: &mut String,
    lua: &main_lua::MainLuaInfo,
) {
    if author.trim().is_empty() {
        if let Some(ref a) = lua.author {
            *author = a.clone();
        }
    }
    if version.trim().is_empty() {
        if let Some(ref v) = lua.version {
            *version = v.clone();
        }
    }
    if description.trim().is_empty() {
        if let Some(ref d) = lua.description {
            *description = d.clone();
        }
    }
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

/// Normalizes a relative path and rejects traversal, absolute paths, backslashes, colons, and control chars.
pub fn clean_rel_path(p: &str) -> Option<String> {
    if p.starts_with('/')
        || p.contains('\\')
        || p.contains(':')
        || p.chars().any(char::is_control)
    {
        return None;
    }
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.is_empty() || parts.contains(&"..") {
        return None;
    }
    Some(parts.join("/"))
}

pub fn is_valid_github_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let valid_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p != "."
            && p != ".."
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    valid_part(owner) && valid_part(name)
}

pub fn is_valid_git_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 128
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && !branch.contains('\\')
        && branch.bytes().all(|b| b > 0x20 && b < 0x7f)
}

pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 100
        && !id.starts_with('.')
        && !id.ends_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(is_valid_id("cool-addon_2.1"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id(".hidden"));
        assert!(!is_valid_id("../etc"));
        assert!(!is_valid_id("a/b"));
        assert!(!is_valid_id("spaces are bad"));
    }

    #[test]
    fn loopback_and_kdl_quote_helpers() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST."));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.42.0.9"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(!is_loopback_host("127.example.com"));
        assert!(!is_loopback_host("addons.example.org"));

        assert_eq!(kdl_quote("hello"), "\"hello\"");
        assert_eq!(kdl_quote("a\"b\\c\n\r\t"), "\"a\\\"b\\\\c\\n\\r\\t\"");
    }

    fn sample() -> AddonInfo {
        AddonInfo {
            id: "hello".into(),
            name: "Hello".into(),
            alias: "HW".into(),
            version: "1.0".into(),
            release: Some(3),
            description: "Says hi".into(),
            long_description: String::new(),
            path: "Hello".into(),
            tags: vec!["ui".into(), "fun".into()],
            size: 10,
            sha256: "ab".repeat(32),
            sync: vec![SyncFile {
                path: "a.txt".into(),
                target: "Hello/a.txt".into(),
                size: 1,
                sha256: "cd".repeat(32),
                live: false,
            }],
            signature: None,
            ..AddonInfo::default()
        }
    }

    #[test]
    fn signing_round_trip_and_tampering() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = parse_public_key(&format_public_key(&key.verifying_key())).unwrap();
        assert_eq!(parse_secret_key(&format_secret_key(&key)).unwrap().to_bytes(), key.to_bytes());

        let mut info = sample();
        assert_eq!(verify(&info, &public), Err(SignatureProblem::Missing));
        info.signature = Some(sign(&info, &key));
        assert_eq!(verify(&info, &public), Ok(()));

        let payload_str = std::str::from_utf8(&signing_payload(&info)).unwrap().to_string();
        assert!(!payload_str.contains("\"author\""));
        assert!(!payload_str.contains("\"library\""));
        assert!(!payload_str.contains("\"dependencies\""));

        let mut same = info.clone();
        same.tags.reverse();
        same.sha256 = same.sha256.to_uppercase();
        assert_eq!(verify(&same, &public), Ok(()));
        for tamper in [
            |i: &mut AddonInfo| i.sha256 = "00".repeat(32),
            |i: &mut AddonInfo| i.release = Some(4),
            |i: &mut AddonInfo| i.path = "Other".into(),
            |i: &mut AddonInfo| i.sync[0].target = "Other/a.txt".into(),
            |i: &mut AddonInfo| i.tags.push("new".into()),
            |i: &mut AddonInfo| i.alias = "X".into(),
            |i: &mut AddonInfo| i.long_description = "More words".into(),
            |i: &mut AddonInfo| i.author = "Alice".into(),
            |i: &mut AddonInfo| i.repo = "alice/hello".into(),
            |i: &mut AddonInfo| i.branch = "dev".into(),
            |i: &mut AddonInfo| i.icon = Some("https://example.org/icon.png".into()),
            |i: &mut AddonInfo| i.dependencies.push("CoreLib".into()),
            |i: &mut AddonInfo| i.keywords.push("greeting".into()),
            |i: &mut AddonInfo| i.warning = Some("Experimental".into()),
            |i: &mut AddonInfo| i.library = true,
            |i: &mut AddonInfo| i.kofi = Some("alice".into()),
            |i: &mut AddonInfo| i.added_at = Some("2026-01-01T00:00:00Z".into()),
            |i: &mut AddonInfo| i.published_at = Some("2026-02-01T00:00:00Z".into()),
            |i: &mut AddonInfo| i.commit = Some("abcdef12".into()),
            |i: &mut AddonInfo| i.downloads = Some(100),
            |i: &mut AddonInfo| i.like_percentage = Some(98),
            |i: &mut AddonInfo| i.votes = Some(50),
        ] {
            let mut t = info.clone();
            tamper(&mut t);
            assert_eq!(verify(&t, &public), Err(SignatureProblem::Invalid));
        }

        let mut rich = sample();
        rich.author = "Alice".into();
        rich.repo = "alice/hello".into();
        rich.branch = "dev".into();
        rich.icon = Some("https://example.org/icon.png".into());
        rich.dependencies = vec!["CoreLib".into()];
        rich.keywords = vec!["beta".into(), "alpha".into()];
        rich.warning = Some("Requires CoreLib".into());
        rich.library = true;
        rich.kofi = Some("alice".into());
        rich.added_at = Some("2026-01-01T00:00:00Z".into());
        rich.published_at = Some("2026-02-01T00:00:00Z".into());
        rich.commit = Some("abcdef12".into());
        rich.downloads = Some(1234);
        rich.like_percentage = Some(96);
        rich.votes = Some(42);
        rich.signature = Some(sign(&rich, &key));
        assert_eq!(verify(&rich, &public), Ok(()));
        let mut rich_same = rich.clone();
        rich_same.keywords.reverse();
        assert_eq!(verify(&rich_same, &public), Ok(()));

        let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
        assert_eq!(verify(&info, &other), Err(SignatureProblem::Invalid));
        let mut unreleased = sample();
        unreleased.release = None;
        unreleased.signature = Some(sign(&unreleased, &key));
        assert_eq!(verify(&unreleased, &public), Err(SignatureProblem::NoRelease));
        assert!(parse_public_key("ed25519:nope").is_none());
    }

    #[test]
    fn rel_paths() {
        assert_eq!(clean_rel_path("a/./b//c.txt").as_deref(), Some("a/b/c.txt"));
        assert_eq!(clean_rel_path("news.txt").as_deref(), Some("news.txt"));
        for bad in ["", "/etc/passwd", "../x", "a/../../x", "a\\b", "C:/x", ".", "a/.."] {
            assert_eq!(clean_rel_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn client_release_signing_and_versions() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let public = key.verifying_key();
        let mut rel = ClientRelease {
            version: "0.2.0".into(),
            release: 2,
            notes: "Self update".into(),
            expires_at: Some("2028-01-01T00:00:00Z".into()),
            targets: vec![
                ClientTarget { target: "windows-x86_64".into(), size: 200, sha256: "cd".repeat(32) },
                ClientTarget { target: "linux-x86_64".into(), size: 100, sha256: "ab".repeat(32) },
            ],
            signature: None,
        };
        assert_eq!(verify_client_release(&rel, &public), Err(SignatureProblem::Missing));
        rel.signature = Some(sign_client_release(&rel, &key));
        assert_eq!(verify_client_release(&rel, &public), Ok(()));

        let mut reordered = rel.clone();
        reordered.targets.reverse();
        reordered.targets[0].sha256 = reordered.targets[0].sha256.to_uppercase();
        assert_eq!(verify_client_release(&reordered, &public), Ok(()));

        for tamper in [
            |r: &mut ClientRelease| r.version = "0.2.1".into(),
            |r: &mut ClientRelease| r.release = 3,
            |r: &mut ClientRelease| r.notes = "Other".into(),
            |r: &mut ClientRelease| r.expires_at = Some("2099-01-01T00:00:00Z".into()),
            |r: &mut ClientRelease| r.expires_at = None,
            |r: &mut ClientRelease| r.targets[0].size = 201,
            |r: &mut ClientRelease| r.targets[0].sha256 = "00".repeat(32),
        ] {
            let mut t = rel.clone();
            tamper(&mut t);
            assert_eq!(verify_client_release(&t, &public), Err(SignatureProblem::Invalid));
        }

        assert_eq!(parse_utc_timestamp_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc_timestamp_secs("2024-02-29T12:34:56Z"), Some(1_709_210_096));
        assert_eq!(format_utc_timestamp_secs(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(parse_utc_timestamp_secs("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_utc_timestamp_secs("2026-12-02T00:00:00+02:00"), None);

        let mut zero = rel.clone();
        zero.release = 0;
        zero.signature = Some(sign_client_release(&zero, &key));
        assert_eq!(verify_client_release(&zero, &public), Err(SignatureProblem::NoRelease));

        assert!(is_valid_target("linux-x86_64"));
        assert!(is_valid_target("windows-x86_64"));
        assert!(!is_valid_target("linux"));
        assert!(!is_valid_target("../linux-x86_64"));
        assert!(!is_valid_target("Linux-x86_64"));

        use std::cmp::Ordering;
        assert_eq!(compare_versions("0.2.0", "0.1.0"), Some(Ordering::Greater));
        assert_eq!(compare_versions("v0.2.0", "0.2.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("0.2.0-beta.2", "0.2.0-beta.10"), Some(Ordering::Less));
        assert_eq!(compare_versions("0.2.0", "0.2.0-rc.1"), Some(Ordering::Greater));
        assert_eq!(compare_versions("0.10.0", "0.2.9"), Some(Ordering::Greater));
        assert_eq!(compare_versions("not-a-version", "0.1.0"), None);

        assert_eq!(clean_rel_path("a/b.txt"), Some("a/b.txt".into()));
        assert_eq!(clean_rel_path("a\nb.txt"), None);
        assert_eq!(clean_rel_path("a\rb.txt"), None);
        assert_eq!(clean_rel_path("a\x1bb.txt"), None);
    }

    #[test]
    fn live_data_signing_delegation_and_role_config() {
        let main_key = SigningKey::from_bytes(&[31u8; 32]);
        let data_key = SigningKey::from_bytes(&[32u8; 32]);
        let data_pub = format_public_key(&data_key.verifying_key());

        let mut info = sample();
        info.sync.push(SyncFile {
            path: "prices.json".into(),
            target: "Hello/prices.json".into(),
            size: 10,
            sha256: "11".repeat(32),
            live: true,
        });
        info.data_key = Some(data_pub.clone());
        info.signature = Some(sign(&info, &main_key));
        info.data_release = Some(1);
        info.data_signature = Some(sign_data(&info, &data_key));

        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Ok(()));

        info.sync[1].size = 42;
        info.sync[1].sha256 = "22".repeat(32);
        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Err(SignatureProblem::Invalid));

        info.data_release = Some(2);
        info.data_signature = Some(sign_data(&info, &data_key));
        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Ok(()));

        let mut swapped = info.clone();
        swapped.data_key = Some(format_public_key(&main_key.verifying_key()));
        assert_eq!(verify(&swapped, &main_key.verifying_key()), Err(SignatureProblem::Invalid));

        assert!(!is_safe_live_data_path("Hello/main.lua"));
        assert!(!is_safe_live_data_path("Hello/payload.DLL"));
        assert!(is_safe_live_data_path("Hello/prices.json"));

        let cfg = config::parse_config(
            &format!(
                "path \"Hello\"\ndata-key \"{data_pub}\"\nrequire-roles \"123456789012345678\"\nsync {{\n  file \"prices.json\" to=\"Hello/prices.json\" live=#true\n}}\n"
            ),
            "hello",
        )
        .unwrap();
        assert!(cfg.require_auth);
        assert_eq!(cfg.require_roles, vec!["123456789012345678"]);
        assert!(cfg.sync[0].live);
        assert!(config::parse_config(
            "path \"Hello\"\nsync {\n  file \"evil.lua\" to=\"Hello/evil.lua\" live=#true\n}\n",
            "hello"
        )
        .is_err());
        assert!(config::parse_config("require-roles \"not-a-snowflake\"\n", "hello").is_err());
    }
}
