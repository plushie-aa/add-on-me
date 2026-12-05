//! Types shared by the addon server and the addon manager client.
//!
//! The server answers `GET /api/addons` with a JSON list of [`AddonInfo`]
//! and serves each addon's zip at `GET /api/addons/{id}/download`. Files an
//! addon's config lists for syncing are at `GET /api/addons/{id}/files/{path}`.
//! The publisher's public key is at `GET /api/publisher-key`.
//!
//! ## Signing
//!
//! A publisher signs each release with an Ed25519 key that never has to be on
//! the server. The signature covers every field of [`AddonInfo`] except the
//! signature itself (see [`signing_payload`]), so the zip's checksum, the
//! synced files' checksums, the install path and the release number can't be
//! changed without the publisher's key.

pub mod config;
pub mod main_lua;
pub mod publish;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

fn is_false(b: &bool) -> bool {
    !*b
}

/// One addon as advertised by a server.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddonInfo {
    /// Unique identifier; the zip's file name without `.zip`.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Another name people know it by (a short name, an old name); may be empty.
    #[serde(default)]
    pub alias: String,
    /// Version string chosen by whoever publishes the addon (display only).
    pub version: String,
    /// Release number: a whole number the publisher raises with every
    /// release. Clients never install a lower one (no downgrades). Required
    /// for signed addons.
    #[serde(default)]
    pub release: Option<u64>,
    /// Short description; may be empty.
    #[serde(default)]
    pub description: String,
    /// Optional longer description (several lines are fine), shown in the
    /// addon's details.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub long_description: String,
    /// The folder, relative to the user's addon folder, that the addon lives
    /// in (e.g. `HelloWorld`). All of its files go inside it.
    #[serde(default)]
    pub path: String,
    /// Labels for searching and grouping, e.g. `ui`, `combat`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Author name; may be empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    /// GitHub repository (`owner/name`); may be empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// Git branch for the repository (empty defaults to `main`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
    /// Optional addon icon URL or relative path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// Folder names of addons this addon depends on (for auto-install and load order).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    /// Extra search keywords (trimmed, lower-cased, sorted, deduplicated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// Optional warning shown prominently on the addon card and details.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// True when this addon is a shared library used by other addons.
    #[serde(default, skip_serializing_if = "is_false")]
    pub library: bool,
    /// Optional Ko-fi username or URL for supporting the author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kofi: Option<String>,
    /// ISO-8601 timestamp when the addon was added to a catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
    /// ISO-8601 timestamp when this release was published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    /// Git commit SHA associated with this release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Total download count, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloads: Option<u64>,
    /// Positive rating percentage (0..=100), if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub like_percentage: Option<u8>,
    /// Total number of rating votes, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub votes: Option<u64>,
    /// Size of the zip in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256 of the zip. The client uses it to verify the
    /// download and to notice when an addon has changed on the server.
    pub sha256: String,
    /// Extra files, listed in the addon's config, that the client keeps
    /// identical to the server's copy.
    #[serde(default)]
    pub sync: Vec<SyncFile>,
    /// Separate Ed25519 public key (`ed25519:<base64>`) authorized by the main
    /// publisher signature to sign `live` synced data files for this addon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_key: Option<String>,
    /// Monotonically increasing release counter for `live` synced data files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_release: Option<u64>,
    /// Base64 Ed25519 signature of [`data_signing_payload`], made with the
    /// data-signing key corresponding to `data_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_signature: Option<String>,
    /// True when this addon is gated behind Discord auth or specific roles on
    /// the server. Display-only metadata; not covered by [`signing_payload`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub restricted: bool,
    /// Base64 Ed25519 signature of [`signing_payload`], made with the
    /// publisher's key; `None` for unsigned addons.
    #[serde(default)]
    pub signature: Option<String>,
}

/// A file the client keeps in sync with the server.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFile {
    /// Path on the server, relative to the addon's files folder (`/`-separated).
    pub path: String,
    /// Where it goes, relative to the user's addon folder; always inside the
    /// addon's own folder (`path`), e.g. `HelloWorld/motd.txt`.
    pub target: String,
    pub size: u64,
    /// Lower-case hex SHA-256 of the server's copy.
    pub sha256: String,
    /// True when this file is signed separately under [`AddonInfo::data_signature`]
    /// using [`AddonInfo::data_key`] instead of the main addon signature.
    #[serde(default, skip_serializing_if = "is_false")]
    pub live: bool,
}

/// Path of the publisher's public key (text: `ed25519:<base64>`).
pub const PUBLISHER_KEY_PATH: &str = "/api/publisher-key";

/// Path of the server's live-data public key (`data.pub`, text: `ed25519:<base64>`).
pub const DATA_KEY_PATH: &str = "/api/data-key";

/// Path of the server's auth discovery endpoint.
pub const AUTH_INFO_PATH: &str = "/api/auth/info";

/// Path to initiate a PKCE Discord OAuth2 sign-in flow.
pub const AUTH_DISCORD_START_PATH: &str = "/api/auth/discord/start";

/// Discord OAuth2 redirect callback route on the server.
pub const AUTH_DISCORD_CALLBACK_PATH: &str = "/api/auth/discord/callback";

/// Path polled by the desktop client (with PKCE `code_verifier`) to claim a session token.
pub const AUTH_DISCORD_POLL_PATH: &str = "/api/auth/discord/poll";

/// Authenticated Discord user identity reported by `/api/auth/info` and `/api/auth/discord/poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUser {
    pub id: String,
    pub username: String,
}

/// Response from `GET /api/auth/info`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthInfo {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// True when the server requires authentication even to list addons.
    #[serde(default)]
    pub required: bool,
    /// Populated when the request carried a valid bearer token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<AuthUser>,
    /// Verification state when a bearer token was sent:
    /// `"ok"`, `"unauthorized"`, `"forbidden"`, or `"unavailable"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Optional detail message for `"unauthorized"`, `"forbidden"`, or `"unavailable"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// True when this server supports per-server addon publishing (requires Discord auth).
    #[serde(default, skip_serializing_if = "is_false")]
    pub publish_enabled: bool,
}

/// Request body for `POST /api/auth/discord/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordStartRequest {
    pub code_challenge: String,
}

/// Response body for `POST /api/auth/discord/start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordStartResponse {
    pub login_id: String,
    pub auth_url: String,
}

/// Request body for `POST /api/auth/discord/poll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscordPollRequest {
    pub login_id: String,
    pub code_verifier: String,
}

/// Response body for `POST /api/auth/discord/poll`.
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

/// Path of the latest Addon Manager client release JSON.
pub const CLIENT_RELEASE_PATH: &str = "/api/client/release";

/// Path of the optional dedicated client self-update public key (`client/client.pub`),
/// falling back to `publisher.pub` if no separate client key is configured.
pub const CLIENT_PUBLISHER_KEY_PATH: &str = "/api/client/publisher-key";

/// Path of one platform binary for the latest client release.
pub fn client_download_path(target: &str) -> String {
    format!("/api/client/download/{target}")
}

/// Asset filename of the signed [`ClientRelease`] JSON attached to a GitHub Release.
pub const GITHUB_CLIENT_RELEASE_ASSET: &str = "client-release.json";

/// Asset filename of the Ed25519 public key attached to a GitHub Release.
pub const GITHUB_CLIENT_KEY_ASSET: &str = "client.pub";

/// Asset filename of one platform binary attached to a GitHub Release
/// (matches `.github/workflows/release.yml`).
pub fn github_client_asset_name(target: &str) -> String {
    if target.starts_with("windows-") {
        format!("add-on-me-{target}.exe")
    } else {
        format!("add-on-me-{target}")
    }
}

/// Platform identifier for this build, e.g. `linux-x86_64` or `windows-x86_64`.
pub fn current_target() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// One downloadable binary inside a [`ClientRelease`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientTarget {
    /// Platform identifier, e.g. `linux-x86_64`, `windows-x86_64`.
    pub target: String,
    /// Size of the executable in bytes.
    pub size: u64,
    /// Lower-case hex SHA-256 of the executable.
    pub sha256: String,
}

/// An Addon Manager app release advertised by an `addon-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRelease {
    /// SemVer version string, e.g. `0.2.0`.
    pub version: String,
    /// Whole number raised with every app release (must be >= 1; prevents rollbacks).
    pub release: u64,
    /// Optional release notes shown in the update banner and Settings.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Optional UTC expiration timestamp (`YYYY-MM-DDTHH:MM:SSZ`) for anti-freeze protection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Platform binaries included in this release.
    pub targets: Vec<ClientTarget>,
    /// Base64 Ed25519 signature of [`client_signing_payload`].
    #[serde(default)]
    pub signature: Option<String>,
}

/// Platform target names (e.g. `linux-x86_64`, `windows-x86_64`) appear in URLs.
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

/// The exact bytes signed for a [`ClientRelease`]: a distinct domain prefix,
/// then the release fields as JSON in a fixed order (targets sorted by target).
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

/// Parses an RFC 3339 / ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, with
/// optional `.fraction` before `Z`) into Unix epoch seconds.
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

/// Formats Unix epoch seconds as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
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
    let yoe = y - era * 400; // [0, 399]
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

/// Signs a client release; returns the base64 signature for [`ClientRelease::signature`].
pub fn sign_client_release(info: &ClientRelease, key: &SigningKey) -> String {
    B64.encode(key.sign(&client_signing_payload(info)).to_bytes())
}

/// Checks a client release's Ed25519 signature against `key`.
pub fn verify_client_release(info: &ClientRelease, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    let encoded = info.signature.as_deref().ok_or(SignatureProblem::Missing)?;
    let bytes = B64.decode(encoded.trim()).map_err(|_| SignatureProblem::Malformed)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    key.verify(&client_signing_payload(info), &signature)
        .map_err(|_| SignatureProblem::Invalid)?;
    if info.release == 0 {
        return Err(SignatureProblem::NoRelease);
    }
    Ok(())
}

/// Compares two SemVer version strings (`MAJOR.MINOR.PATCH[-PRE][+BUILD]`,
/// with an optional leading `v`). Returns `None` if either is not valid SemVer.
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

/// The exact bytes a publisher signs for a release: a fixed prefix, then the
/// release's fields as JSON in a fixed order (tags and keywords sorted,
/// signature left out). Optional metadata fields added after v1 are omitted
/// when empty/default so previously signed releases continue to verify.
pub fn signing_payload(info: &AddonInfo) -> Vec<u8> {
    #[derive(Serialize)]
    struct Payload<'a> {
        id: &'a str,
        name: &'a str,
        alias: &'a str,
        version: &'a str,
        release: Option<u64>,
        description: &'a str,
        // Left out when empty, so releases signed before this field existed
        // still verify.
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
    };
    let mut out = b"addon-manager release v1\n".to_vec();
    out.extend(serde_json::to_vec(&payload).expect("serialising plain data cannot fail"));
    out
}

/// Returns true when `info` declares at least one `live=#true` synced data file.
pub fn has_live_sync(info: &AddonInfo) -> bool {
    info.sync.iter().any(|f| f.live)
}

/// Returns true when `path` is safe to update under a separate live-data signing
/// key (rejects Lua scripts and native/script executable extensions).
pub fn is_safe_live_data_path(path: &str) -> bool {
    let Some(clean) = clean_rel_path(path) else {
        return false;
    };
    let leaf = clean.rsplit('/').next().unwrap_or("");
    let lower = leaf.to_ascii_lowercase();
    const FORBIDDEN_EXTS: &[&str] = &[
        ".lua", ".luac", ".dll", ".exe", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js",
        ".jse", ".mjs", ".cjs", ".wsf", ".wsh", ".sh", ".so", ".dylib", ".com", ".msi", ".msp",
        ".scr", ".pif", ".jar", ".py", ".rb", ".pl",
    ];
    !FORBIDDEN_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Checks whether `s` is a valid Discord snowflake ID (15 to 22 ASCII digits).
pub fn is_valid_discord_snowflake(s: &str) -> bool {
    (15..=22).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Exact bytes signed by the separate data-signing key (`data.key`) for an
/// addon's `live=#true` synced files.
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

/// Signs an addon's `live=#true` synced data files with `data_key`.
pub fn sign_data(info: &AddonInfo, data_key: &SigningKey) -> String {
    B64.encode(data_key.sign(&data_signing_payload(info)).to_bytes())
}

/// Checks an addon's `live=#true` synced data signature against `data_key`.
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
        .verify(&data_signing_payload(info), &signature)
        .map_err(|_| SignatureProblem::Invalid)?;
    if !info.data_release.is_some_and(|r| r > 0) {
        return Err(SignatureProblem::NoRelease);
    }
    Ok(())
}

/// Signs a release; returns the base64 signature for [`AddonInfo::signature`].
pub fn sign(info: &AddonInfo, key: &SigningKey) -> String {
    B64.encode(key.sign(&signing_payload(info)).to_bytes())
}

/// Why a release's signature was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureProblem {
    Missing,
    Malformed,
    /// Doesn't match the key: changed after signing, or signed by someone else.
    Invalid,
    /// Signed addons must carry a release number.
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

/// Checks a release's signature against the publisher's key.
pub fn verify(info: &AddonInfo, key: &VerifyingKey) -> Result<(), SignatureProblem> {
    let encoded = info.signature.as_deref().ok_or(SignatureProblem::Missing)?;
    let bytes = B64.decode(encoded.trim()).map_err(|_| SignatureProblem::Malformed)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| SignatureProblem::Malformed)?;
    key.verify(&signing_payload(info), &signature)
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

/// True when `host` is a local loopback address (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.trim_end_matches('.').eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Quotes `s` as a KDL double-quoted string literal.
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
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Fills any blank `author`, `version`, or `description` from parsed `main.lua` metadata.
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

/// Reads a public key written as `ed25519:<base64>`.
pub fn parse_public_key(text: &str) -> Option<VerifyingKey> {
    let b64 = text.trim().strip_prefix("ed25519:")?;
    let bytes: [u8; 32] = B64.decode(b64).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

/// Writes a public key as `ed25519:<base64>`.
pub fn format_public_key(key: &VerifyingKey) -> String {
    format!("ed25519:{}", B64.encode(key.as_bytes()))
}

/// Reads a secret key file as written by [`format_secret_key`].
pub fn parse_secret_key(text: &str) -> Option<SigningKey> {
    let b64 = text.trim().strip_prefix("ed25519-secret:")?;
    let bytes: [u8; 32] = B64.decode(b64).ok()?.try_into().ok()?;
    Some(SigningKey::from_bytes(&bytes))
}

pub fn format_secret_key(key: &SigningKey) -> String {
    format!("ed25519-secret:{}", B64.encode(key.to_bytes()))
}

/// Path of the addon list, relative to a server's base URL.
pub const LIST_PATH: &str = "/api/addons";

/// Path of one addon's zip, relative to a server's base URL.
pub fn download_path(id: &str) -> String {
    format!("{LIST_PATH}/{id}/download")
}

/// Path of one addon's server-hosted icon, relative to a server's base URL.
pub fn icon_path(id: &str) -> String {
    format!("{LIST_PATH}/{id}/icon")
}

/// Path of one synced file, relative to a server's base URL, before
/// percent-encoding (callers encode each segment).
pub fn file_path_segments<'a>(id: &'a str, path: &'a str) -> Vec<&'a str> {
    let mut segs = vec!["api", "addons", id, "files"];
    segs.extend(path.split('/'));
    segs
}

/// Tidies a relative path written in a config (`a/./b`, `a//b` become `a/b`)
/// and returns `None` for anything that could point outside the folder it is
/// relative to: absolute paths, `..`, backslashes, drive letters, control chars.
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

/// Checks whether `repo` has the form `owner/name` with safe ASCII characters.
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

/// Checks whether `branch` is a safe git branch name (no `..`, backslashes,
/// leading/trailing slashes, or control characters/spaces).
pub fn is_valid_git_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 128
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && !branch.contains('\\')
        && branch.bytes().all(|b| b > 0x20 && b < 0x7f)
}

/// Addon ids are used in URLs and file names, so they are restricted to
/// ASCII letters, digits, `-`, `_` and `.`, may not start with `.`,
/// and are at most 100 characters long.
pub fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 100
        && !id.starts_with('.')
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

        // Payload without any new metadata fields stays byte-identical to v1.
        let payload_str = std::str::from_utf8(&signing_payload(&info)).unwrap().to_string();
        assert!(!payload_str.contains("\"author\""));
        assert!(!payload_str.contains("\"library\""));
        assert!(!payload_str.contains("\"dependencies\""));

        // Tag order and checksum case don't matter; everything else does.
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

        // Rich metadata round-trips and keyword order doesn't matter.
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

        // Target order and checksum case don't matter; everything else does.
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

        // UTC timestamp parsing & formatting (including leap day).
        assert_eq!(parse_utc_timestamp_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_utc_timestamp_secs("2024-02-29T12:34:56Z"), Some(1_709_210_096));
        assert_eq!(format_utc_timestamp_secs(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(parse_utc_timestamp_secs("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_utc_timestamp_secs("2026-12-02T00:00:00+02:00"), None);

        // Release 0 is rejected even if signed.
        let mut zero = rel.clone();
        zero.release = 0;
        zero.signature = Some(sign_client_release(&zero, &key));
        assert_eq!(verify_client_release(&zero, &public), Err(SignatureProblem::NoRelease));

        // Target validation
        assert!(is_valid_target("linux-x86_64"));
        assert!(is_valid_target("windows-x86_64"));
        assert!(!is_valid_target("linux"));
        assert!(!is_valid_target("../linux-x86_64"));
        assert!(!is_valid_target("Linux-x86_64"));

        // SemVer comparison
        use std::cmp::Ordering;
        assert_eq!(compare_versions("0.2.0", "0.1.0"), Some(Ordering::Greater));
        assert_eq!(compare_versions("v0.2.0", "0.2.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("0.2.0-beta.2", "0.2.0-beta.10"), Some(Ordering::Less));
        assert_eq!(compare_versions("0.2.0", "0.2.0-rc.1"), Some(Ordering::Greater));
        assert_eq!(compare_versions("0.10.0", "0.2.9"), Some(Ordering::Greater));
        assert_eq!(compare_versions("not-a-version", "0.1.0"), None);

        // clean_rel_path rejects ASCII control characters (prevents log/header injection).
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

        // Updating live data content does NOT break the main publisher signature!
        info.sync[1].size = 42;
        info.sync[1].sha256 = "22".repeat(32);
        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Err(SignatureProblem::Invalid));

        // Re-signing live data with data_key + bumped data_release makes both valid again.
        info.data_release = Some(2);
        info.data_signature = Some(sign_data(&info, &data_key));
        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Ok(()));

        // Swapping data_key breaks the main publisher signature.
        let mut swapped = info.clone();
        swapped.data_key = Some(format_public_key(&main_key.verifying_key()));
        assert_eq!(verify(&swapped, &main_key.verifying_key()), Err(SignatureProblem::Invalid));

        // Code/executable extensions are forbidden on live=#true synced files.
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
