//! Talking to an addon server (`addon-server` or a `classic-addon-manager` catalog).

mod auth;
mod catalog;
mod classic;
mod github;
mod publish;
#[cfg(test)]
mod tests;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::MutexExt;
use addon_shared::{
    clean_rel_path, client_download_path, download_path, file_path_segments, github_client_asset_name,
    is_loopback_host, is_valid_git_branch, is_valid_github_repo, is_valid_id, is_valid_target, parse_public_key,
    AddonInfo, AuthInfo, ClientRelease, ClientTarget, DiscordPollRequest, DiscordPollResponse, DiscordStartRequest,
    DiscordStartResponse, SyncFile, AUTH_DISCORD_POLL_PATH, AUTH_DISCORD_START_PATH, AUTH_INFO_PATH,
    CLIENT_PUBLISHER_KEY_PATH, CLIENT_RELEASE_PATH, GITHUB_CLIENT_KEY_ASSET, GITHUB_CLIENT_RELEASE_ASSET, LIST_PATH,
    PUBLISHER_KEY_PATH,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

pub const CLASSIC_CATALOG_URL: &str = "https://aac.gaijin.dev";
pub const GITHUB_RAW_URL: &str = "https://raw.githubusercontent.com";
pub const GITHUB_WEB_URL: &str = "https://github.com";
pub const GITHUB_API_URL: &str = "https://api.github.com";
pub const DEFAULT_CHANGELOG_REPO: &str = "plushie-aa/add-on-me";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogRelease {
    pub tag: String,
    pub title: String,
    pub date: String,
    pub body: String,
    pub url: String,
    pub prerelease: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubRef {
    Head,
    Branch(String),
    Tag(String),
}

/// Validated GitHub repository target for direct archive installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubTarget {
    pub repo: String,
    pub repo_name: String,
    pub git_ref: GitHubRef,
}

impl GitHubTarget {
    /// Canonical human-facing GitHub URL stored as the addon's source URL.
    pub fn canonical_url(&self) -> String {
        match &self.git_ref {
            GitHubRef::Head => format!("{GITHUB_WEB_URL}/{}", self.repo),
            GitHubRef::Branch(b) => format!("{GITHUB_WEB_URL}/{}/tree/{b}", self.repo),
            GitHubRef::Tag(t) => format!("{GITHUB_WEB_URL}/{}/releases/tag/{t}", self.repo),
        }
    }

    /// Branch name if explicitly specified (for README lookup); empty for `Head` or `Tag`.
    pub fn branch_hint(&self) -> &str {
        match &self.git_ref {
            GitHubRef::Branch(b) => b.as_str(),
            GitHubRef::Head | GitHubRef::Tag(_) => "",
        }
    }

    /// Version label hint when `main.lua` doesn't specify one.
    pub fn version_hint(&self) -> Option<&str> {
        match &self.git_ref {
            GitHubRef::Tag(t) => Some(t.as_str()),
            GitHubRef::Branch(b) => Some(b.as_str()),
            GitHubRef::Head => None,
        }
    }
}

/// Parses a GitHub URL or `owner/repo[@branch]` shorthand; rejects non-GitHub hosts, HTTP, credentials, and unsafe names.
pub fn parse_github_url(input: &str, branch_override: &str) -> Result<GitHubTarget> {
    let raw = input.trim();
    if raw.is_empty() {
        bail!("Enter a GitHub repository URL like https://github.com/owner/repo");
    }

    let (owner, repo_raw, mut git_ref) = if !raw.contains("://") {
        // Support concise `owner/repo` or `owner/repo@branch` shorthand.
        let cleaned = raw
            .trim_start_matches("github.com/")
            .trim_start_matches("www.github.com/");
        let (repo_part, ref_part) = match cleaned.split_once('@') {
            Some((r, b)) => (r, Some(b.trim())),
            None => (cleaned, None),
        };
        let mut parts = repo_part.trim_matches('/').split('/');
        let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
            bail!("Enter a GitHub URL (https://github.com/owner/repo) or owner/repo shorthand");
        };
        let git_ref = match ref_part.filter(|b| !b.is_empty()) {
            Some(b) => GitHubRef::Branch(b.to_string()),
            None => GitHubRef::Head,
        };
        (owner.to_string(), repo.to_string(), git_ref)
    } else {
        let url = reqwest::Url::parse(raw).with_context(|| format!("{raw:?} is not a valid GitHub URL"))?;
        if url.scheme() != "https" {
            bail!("GitHub installs require an https:// URL (got {}://)", url.scheme());
        }
        if !url.username().is_empty() || url.password().is_some() {
            bail!("GitHub URLs must not contain credentials");
        }
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        if host != "github.com" && host != "www.github.com" {
            bail!("Only github.com repository URLs are supported (got {host:?})");
        }
        let segs: Vec<&str> = url
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() < 2 {
            bail!("GitHub URL must include owner and repository (https://github.com/owner/repo)");
        }
        let owner = segs[0].to_string();
        let repo = segs[1].to_string();
        let git_ref = match segs.get(2).copied() {
            None => GitHubRef::Head,
            Some("tree") if segs.len() >= 4 => GitHubRef::Branch(segs[3..].join("/")),
            Some("releases") if segs.get(3).copied() == Some("tag") && segs.len() >= 5 => {
                GitHubRef::Tag(segs[4..].join("/"))
            }
            Some("archive") => {
                let tail = segs[3..].join("/");
                if tail.eq_ignore_ascii_case("HEAD.zip") {
                    GitHubRef::Head
                } else if let Some(b) = tail.strip_prefix("refs/heads/").and_then(|s| s.strip_suffix(".zip")) {
                    GitHubRef::Branch(b.to_string())
                } else if let Some(t) = tail.strip_prefix("refs/tags/").and_then(|s| s.strip_suffix(".zip")) {
                    GitHubRef::Tag(t.to_string())
                } else {
                    bail!("Unsupported GitHub archive URL; use https://github.com/owner/repo or .../tree/<branch>");
                }
            }
            Some(other) => {
                bail!("Unsupported GitHub URL path /{other}/…; use https://github.com/owner/repo, .../tree/<branch>, or .../releases/tag/<tag>");
            }
        };
        (owner, repo, git_ref)
    };

    let repo_name = repo_raw.strip_suffix(".git").unwrap_or(&repo_raw).to_string();
    let repo = format!("{owner}/{repo_name}");
    if !is_valid_github_repo(&repo) {
        bail!("{repo:?} is not a valid GitHub owner/repository name");
    }
    let override_trimmed = branch_override.trim();
    if !override_trimmed.is_empty() {
        git_ref = GitHubRef::Branch(override_trimmed.to_string());
    }
    match &git_ref {
        GitHubRef::Head => {}
        GitHubRef::Branch(b) | GitHubRef::Tag(b) => {
            if !is_valid_git_branch(b) {
                bail!("{b:?} is not a valid git branch or tag name");
            }
        }
    }
    Ok(GitHubTarget {
        repo,
        repo_name,
        git_ref,
    })
}

fn is_allowed_github_download_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "github.com"
            | "www.github.com"
            | "codeload.github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    )
}

/// Extracts canonical `"owner/repo"` from a GitHub releases URL for app self-updates.
pub fn parse_github_release_repo(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw.trim()).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    if url.query().is_some() || url.fragment().is_some() {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    if host != "github.com" && host != "www.github.com" {
        return None;
    }
    let segs: Vec<&str> = url.path_segments()?.filter(|s| !s.is_empty()).collect();
    let ok_tail = matches!(
        segs.as_slice(),
        [_, _] | [_, _, "releases"] | [_, _, "releases", "latest"]
    );
    if !ok_tail {
        return None;
    }
    let owner = segs[0];
    let repo_name = segs[1].strip_suffix(".git").unwrap_or(segs[1]);
    let repo = format!("{owner}/{repo_name}");
    is_valid_github_repo(&repo).then_some(repo)
}

pub const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ZIP_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_SYNC_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_LIVE_SYNC_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_CA_CERT_BYTES: u64 = 256 * 1024;
const MAX_CLASSIC_REDIRECTS: usize = 10;

/// One addon offered by a remote source (`Signed` or `Classic`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAddon {
    pub info: AddonInfo,
    /// False when a Classic catalog entry currently has no downloadable release.
    pub has_release: bool,
}

impl RemoteAddon {
    pub fn from_signed(info: AddonInfo) -> Self {
        RemoteAddon {
            info,
            has_release: true,
        }
    }
}

/// One resolved release from a Classic catalog server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassicReleaseInfo {
    pub tag_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub published_at: Option<String>,
    pub commit: Option<String>,
}

/// Streaming download progress callback: `(label, bytes_downloaded, total_bytes)`.
pub type ProgressFn = dyn Fn(&str, u64, Option<u64>) + Send + Sync;

pub type ProgressCallback = Arc<ProgressFn>;

const MAX_HTTP_CACHE_ENTRIES: usize = 64;
const MAX_HTTP_CACHE_BYTES: usize = 4 * 1024 * 1024;
const MIN_RETRY_AFTER: Duration = Duration::from_secs(15);
const DEFAULT_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(15 * 60);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

struct CachedHttpResponse {
    etag: Option<String>,
    last_modified: Option<String>,
    body: Arc<[u8]>,
    seq: u64,
}

#[derive(Default)]
struct HttpCache {
    entries: HashMap<String, CachedHttpResponse>,
    backoff_until: HashMap<String, Instant>,
    body_bytes: usize,
    seq: u64,
}

#[derive(Clone)]
pub struct Api {
    http: reqwest::Client,
    progress: Option<ProgressCallback>,
    cache: Arc<Mutex<HttpCache>>,
}

impl Api {
    pub fn new() -> Result<Self> {
        Self::with_certificate(None)
    }

    /// Returns a shallow clone that reports streaming download progress to `cb`.
    pub fn with_progress(&self, cb: ProgressCallback) -> Self {
        Api {
            http: self.http.clone(),
            progress: Some(cb),
            cache: self.cache.clone(),
        }
    }

    /// Returns remaining `Retry-After` backoff for `base_url`'s origin, if active.
    pub fn backoff_remaining(&self, base_url: &str) -> Option<Duration> {
        let origin = origin_key_from_str(base_url)?;
        let now = Instant::now();
        let mut cache = self.cache.lock_or_recover();
        match cache.backoff_until.get(&origin).copied() {
            Some(until) if until > now => Some(until - now),
            Some(_) => {
                cache.backoff_until.remove(&origin);
                None
            }
            None => None,
        }
    }

    /// Drops cached HTTP response bodies when idling in the tray (preserving rate-limit backoffs).
    pub fn trim_cache_for_idle(&self) {
        let mut cache = self.cache.lock_or_recover();
        cache.entries.clear();
        cache.entries.shrink_to_fit();
        cache.body_bytes = 0;
    }

    fn apply_conditional_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        cache_key: &str,
    ) -> (reqwest::RequestBuilder, Option<Arc<[u8]>>) {
        let mut cache = self.cache.lock_or_recover();
        let next_seq = cache.seq.wrapping_add(1);
        cache.seq = next_seq;
        let cached = if let Some(entry) = cache.entries.get_mut(cache_key) {
            entry.seq = next_seq;
            if let Some(ref etag) = entry.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(ref lm) = entry.last_modified {
                req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
            }
            Some(Arc::clone(&entry.body))
        } else {
            None
        };
        (req, cached)
    }

    fn evict_cached_response(&self, cache_key: &str) {
        let mut cache = self.cache.lock_or_recover();
        if let Some(prev) = cache.entries.remove(cache_key) {
            cache.body_bytes = cache.body_bytes.saturating_sub(prev.body.len());
        }
    }

    fn store_cached_response(&self, cache_key: String, headers: &reqwest::header::HeaderMap, body: &[u8]) {
        if body.len() > MAX_HTTP_CACHE_BYTES || body.len() as u64 > MAX_LIST_BYTES {
            self.evict_cached_response(&cache_key);
            return;
        }
        let etag = headers
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(str::to_string);
        let last_modified = headers
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(str::to_string);
        if etag.is_none() && last_modified.is_none() {
            self.evict_cached_response(&cache_key);
            return;
        }
        let mut cache = self.cache.lock_or_recover();
        if let Some(prev) = cache.entries.remove(&cache_key) {
            cache.body_bytes = cache.body_bytes.saturating_sub(prev.body.len());
        }
        let next_seq = cache.seq.wrapping_add(1);
        cache.seq = next_seq;
        let body_arc: Arc<[u8]> = Arc::from(body);
        let new_len = body_arc.len();
        cache.body_bytes = cache.body_bytes.saturating_add(new_len);
        cache.entries.insert(
            cache_key.clone(),
            CachedHttpResponse {
                etag,
                last_modified,
                body: body_arc,
                seq: next_seq,
            },
        );
        while cache.entries.len() > MAX_HTTP_CACHE_ENTRIES || cache.body_bytes > MAX_HTTP_CACHE_BYTES {
            let victim = cache
                .entries
                .iter()
                .filter(|(k, _)| *k != &cache_key)
                .min_by_key(|(_, e)| e.seq)
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else {
                break;
            };
            if let Some(removed) = cache.entries.remove(&victim) {
                cache.body_bytes = cache.body_bytes.saturating_sub(removed.body.len());
            }
        }
    }

    /// Records per-origin backoff on HTTP 429/503 with `Retry-After`.
    fn record_backoff_if_rate_limited(&self, url: &reqwest::Url, response: &reqwest::Response) -> Option<Duration> {
        let status = response.status();
        let retry_after = parse_retry_after(response.headers());
        let delay = if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            retry_after.unwrap_or(DEFAULT_RATE_LIMIT_BACKOFF)
        } else if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            retry_after?
        } else {
            return None;
        };
        let origin = origin_key(url);
        let mut cache = self.cache.lock_or_recover();
        if cache.backoff_until.len() >= MAX_HTTP_CACHE_ENTRIES && !cache.backoff_until.contains_key(&origin) {
            let now = Instant::now();
            cache.backoff_until.retain(|_, until| *until > now);
        }
        cache.backoff_until.insert(origin, Instant::now() + delay);
        Some(delay)
    }

    /// Like [`Api::new`], additionally trusting an optional PEM CA file.
    pub fn with_certificate(ca: Option<&std::path::Path>) -> Result<Self> {
        let mut builder = reqwest::Client::builder();
        if let Some(ca) = ca {
            let pem = addon_shared::read_bounded_no_symlink(ca, MAX_CA_CERT_BYTES, "trusted certificate")?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .with_context(|| format!("{} is not a PEM certificate", ca.display()))?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(30))
            // Disable automatic redirects so Classic/GitHub hops can be validated manually.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("add-on-me/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("setting up the HTTP client")?;
        Ok(Api {
            http,
            progress: None,
            cache: Arc::new(Mutex::new(HttpCache::default())),
        })
    }

    async fn send_authed_get(
        &self,
        url: &reqwest::Url,
        opts: &FetchOpts<'_>,
        cache_key: Option<&str>,
    ) -> Result<AuthedGetOutcome> {
        let mut req = self.http.get(url.clone()).timeout(opts.deadline);
        if let Some(tok) = opts.token {
            req = apply_bearer(req, url, tok, opts.allow_http)?;
        }
        let cached_body = if let Some(key) = cache_key {
            let (r, body) = self.apply_conditional_headers(req, key);
            req = r;
            body
        } else {
            None
        };
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {}", opts.base_url))?;
        if cache_key.is_some() && response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(body) = cached_body {
                return Ok(AuthedGetOutcome::Cached(body));
            }
            bail!(
                "{} returned 304 Not Modified without a cached {}",
                opts.base_url,
                opts.what
            );
        }
        if response.status().is_redirection() {
            let to = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("another address");
            bail!("{} redirected to {to}; addon servers must not redirect (if the server moved, use its new address as the source)", opts.base_url);
        }
        if let Some(delay) = self.record_backoff_if_rate_limited(url, &response) {
            bail!(
                "{} asked us to slow down (HTTP {}); waiting {} before polling again",
                opts.base_url,
                response.status().as_u16(),
                format_backoff(delay)
            );
        }
        match response.status() {
            reqwest::StatusCode::UNAUTHORIZED => bail!("Sign in with Discord to access {}.", opts.base_url),
            reqwest::StatusCode::FORBIDDEN => bail!(
                "Your Discord account does not have permission to access {} on {}.",
                opts.what,
                opts.base_url
            ),
            reqwest::StatusCode::SERVICE_UNAVAILABLE => bail!(
                "{} is temporarily unable to verify Discord membership; try again shortly.",
                opts.base_url
            ),
            _ => Ok(AuthedGetOutcome::Response(response)),
        }
    }

    /// GETs `url` (no redirects, capped at `opts.limit`/`opts.deadline`); sends Bearer token only over HTTPS or loopback HTTP.
    async fn fetch_authed(&self, url: reqwest::Url, opts: &FetchOpts<'_>) -> Result<Vec<u8>> {
        let cache_key =
            (!opts.report_progress && opts.expected_sha256.is_none()).then(|| conditional_cache_key(&url, opts.token));
        let response = match self.send_authed_get(&url, opts, cache_key.as_deref()).await? {
            AuthedGetOutcome::Cached(body) => return Ok(body.to_vec()),
            AuthedGetOutcome::Response(resp) => resp,
        };
        let resp_headers = cache_key.is_some().then(|| response.headers().clone());
        let cb = self.progress.as_deref().filter(|_| opts.report_progress);
        let body = read_bounded_with_progress(response, opts.base_url, opts.what, opts.limit, cb, opts.expected_sha256)
            .await?;
        if let (Some(key), Some(headers)) = (cache_key, resp_headers) {
            self.store_cached_response(key, &headers, &body);
        }
        Ok(body)
    }

    /// Streaming variant of [`Self::fetch_authed`] for large payloads (spills to disk past 60 MiB).
    async fn fetch_authed_spool(&self, url: reqwest::Url, opts: &FetchOpts<'_>) -> Result<crate::spool::Spool> {
        let AuthedGetOutcome::Response(response) = self.send_authed_get(&url, opts, None).await? else {
            unreachable!("uncached GET cannot return Cached")
        };
        let cb = self.progress.as_deref().filter(|_| opts.report_progress);
        read_bounded_spool_with_progress(response, opts.base_url, opts.what, opts.limit, cb, opts.expected_sha256).await
    }

    async fn fetch(
        &self,
        url: reqwest::Url,
        base_url: &str,
        what: &str,
        limit: u64,
        deadline: Duration,
    ) -> Result<Vec<u8>> {
        self.fetch_authed(
            url,
            &FetchOpts {
                base_url,
                what,
                limit,
                deadline,
                token: None,
                allow_http: false,
                report_progress: false,
                expected_sha256: None,
            },
        )
        .await
    }
}

enum AuthedGetOutcome {
    Cached(Arc<[u8]>),
    Response(reqwest::Response),
}

enum RedirectPolicy<'a> {
    GitHubDownload {
        base: &'a reqwest::Url,
        is_test_loopback: bool,
    },
    GitHubReadme {
        base: &'a reqwest::Url,
    },
    Image {
        base_scheme: &'a str,
        allowed_origins: &'a [crate::markdown::AllowedOrigin],
        allow_http: bool,
    },
    ClassicDownload {
        base: &'a reqwest::Url,
        allow_http: bool,
    },
}

fn resolve_redirect(
    current: &reqwest::Url,
    headers: &reqwest::header::HeaderMap,
    what: &str,
    policy: &RedirectPolicy<'_>,
) -> Result<reqwest::Url> {
    let Some(loc) = headers.get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
        bail!("redirect without a Location header for {what}");
    };
    let next = current
        .join(loc)
        .with_context(|| format!("invalid redirect {loc:?} while fetching {what}"))?;
    if !next.username().is_empty() || next.password().is_some() {
        bail!("redirect for {what} contained embedded credentials");
    }
    match policy {
        RedirectPolicy::GitHubDownload { base, is_test_loopback } => {
            if *is_test_loopback {
                if !same_origin(&next, base) {
                    bail!("test GitHub download redirected off-origin to {next}");
                }
            } else {
                if next.scheme() != "https" {
                    bail!("GitHub download for {what} redirected to non-https URL ({next})");
                }
                let next_host = next.host_str().unwrap_or_default();
                if !is_allowed_github_download_host(next_host) {
                    bail!("GitHub download for {what} redirected to disallowed host {next_host:?}");
                }
            }
        }
        RedirectPolicy::GitHubReadme { base } => {
            if base.scheme() == "https" && next.scheme() != "https" {
                bail!("refusing insecure redirect while fetching {what}");
            }
            let host = next.host_str().unwrap_or("").to_ascii_lowercase();
            let allowed = same_origin(&next, base)
                || matches!(
                    host.as_str(),
                    "raw.githubusercontent.com" | "github.com" | "www.github.com"
                );
            if !allowed {
                bail!("refusing README redirect for {what} to disallowed host {host:?}");
            }
        }
        RedirectPolicy::Image {
            base_scheme,
            allowed_origins,
            allow_http,
        } => {
            if *base_scheme == "https" && next.scheme() != "https" {
                bail!("refusing insecure redirect while fetching {what}");
            }
            if !crate::markdown::is_safe_image_url(&next, allowed_origins, *allow_http) {
                bail!("refusing image redirect to untrusted origin: {next}");
            }
        }
        RedirectPolicy::ClassicDownload { base, allow_http } => {
            match next.scheme() {
                "https" => {}
                "http" if *allow_http && current.scheme() != "https" => {}
                "http" => bail!("download for {what} redirected to plain http:// ({next}), which is not allowed"),
                other => bail!("download for {what} redirected to unsupported scheme {other:?}"),
            }
            let next_host = next.host_str().unwrap_or("");
            let base_host = base.host_str().unwrap_or("");
            let is_test_loopback = cfg!(test) && is_loopback_host(base_host) && is_loopback_host(next_host);
            if !same_origin(&next, base)
                && !is_allowed_github_download_host(next_host)
                && !classic::is_allowed_classic_asset_host(base_host, next_host)
                && !is_test_loopback
            {
                bail!("download for {what} redirected to disallowed host {next_host:?}");
            }
        }
    }
    Ok(next)
}

struct FetchOpts<'a> {
    base_url: &'a str,
    what: &'a str,
    limit: u64,
    deadline: Duration,
    token: Option<&'a str>,
    allow_http: bool,
    report_progress: bool,
    expected_sha256: Option<&'a str>,
}

fn ensure_auth_transport_safe(url: &reqwest::Url, allow_http: bool) -> Result<()> {
    if url.scheme() == "https" {
        return Ok(());
    }
    if url.scheme() == "http" && allow_http && url.host_str().is_some_and(is_loopback_host) {
        return Ok(());
    }
    bail!("refusing to send auth credentials over insecure URL {url}");
}

fn apply_bearer(
    req: reqwest::RequestBuilder,
    url: &reqwest::Url,
    token: &str,
    allow_http: bool,
) -> Result<reqwest::RequestBuilder> {
    ensure_auth_transport_safe(url, allow_http)?;
    Ok(req.bearer_auth(token))
}

fn validate_discord_auth_url(raw: &str) -> Result<()> {
    let url = reqwest::Url::parse(raw).context("server returned an invalid Discord auth URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("refusing Discord auth URL with embedded credentials");
    }
    if url.scheme() == "https"
        && url.host_str().is_some_and(|h| h.eq_ignore_ascii_case("discord.com"))
        && url.path() == "/oauth2/authorize"
    {
        return Ok(());
    }
    #[cfg(test)]
    if url.scheme() == "http" && url.host_str().is_some_and(|h| h == "127.0.0.1" || h == "localhost") {
        return Ok(());
    }
    bail!("refusing untrusted auth URL {raw:?} (expected https://discord.com/oauth2/authorize)");
}

async fn read_publish_response(
    mut response: reqwest::Response,
    base_url: &str,
    what: &str,
    limit: u64,
) -> Result<Vec<u8>> {
    let status = response.status();
    if !status.is_success() {
        let mut err_body = Vec::new();
        while let Some(chunk) = response.chunk().await.unwrap_or(None) {
            if err_body.len() + chunk.len() > 4096 {
                break;
            }
            err_body.extend_from_slice(&chunk);
        }
        let detail = String::from_utf8_lossy(&err_body).trim().to_string();
        if !detail.is_empty() {
            bail!("{detail}");
        }
        bail!("{base_url} rejected {what} (HTTP {})", status.as_u16());
    }
    read_bounded_with_progress(response, base_url, what, limit, None, None).await
}

async fn read_bounded(response: reqwest::Response, base_url: &str, what: &str, limit: u64) -> Result<Vec<u8>> {
    read_bounded_with_progress(response, base_url, what, limit, None, None).await
}

trait BoundedSink {
    type Output;
    fn with_capacity(initial_cap: usize) -> Self;
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<()>;
    fn finish(self) -> Result<Self::Output>;
}

impl BoundedSink for Vec<u8> {
    type Output = Vec<u8>;
    fn with_capacity(initial_cap: usize) -> Self {
        Vec::with_capacity(initial_cap)
    }
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        self.extend_from_slice(chunk);
        Ok(())
    }
    fn finish(self) -> Result<Self::Output> {
        Ok(self)
    }
}

impl BoundedSink for crate::spool::SpoolWriter {
    type Output = crate::spool::Spool;
    fn with_capacity(initial_cap: usize) -> Self {
        Self::with_default_threshold(initial_cap)
    }
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        crate::spool::SpoolWriter::write_chunk(self, chunk)
    }
    fn finish(self) -> Result<Self::Output> {
        crate::spool::SpoolWriter::finish(self)
    }
}

async fn read_bounded_into<S: BoundedSink>(
    response: reqwest::Response,
    base_url: &str,
    what: &str,
    limit: u64,
    progress: Option<&ProgressFn>,
    expected_sha256: Option<&str>,
) -> Result<S::Output> {
    let mut response = response
        .error_for_status()
        .with_context(|| format!("{base_url} refused to send {what}"))?;
    let total = response.content_length();
    if total.is_some_and(|len| len > limit) {
        bail!(
            "{what} from {base_url} is larger than the {} allowed",
            human_limit(limit)
        );
    }
    let initial_cap = total.unwrap_or(0).min(16 * 1024 * 1024) as usize;
    let mut sink = S::with_capacity(initial_cap);
    let mut written: u64 = 0;
    let mut hasher = expected_sha256.map(|_| Sha256::new());
    let started = Instant::now();
    let mut last_report: Option<Instant> = None;
    if let Some(cb) = progress {
        if total.is_some_and(|t| t >= 64 * 1024) {
            cb(what, 0, total);
            last_report = Some(started);
        }
    }
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("downloading {what} from {base_url}"))?
    {
        written = written.saturating_add(chunk.len() as u64);
        if written > limit {
            bail!(
                "{what} from {base_url} is larger than the {} allowed",
                human_limit(limit)
            );
        }
        if let Some(h) = hasher.as_mut() {
            h.update(&chunk);
        }
        sink.write_chunk(&chunk)?;
        if let Some(cb) = progress {
            let now = Instant::now();
            let should_report = match last_report {
                Some(prev) => now.duration_since(prev) >= Duration::from_millis(90),
                None => written >= 64 * 1024 || now.duration_since(started) >= Duration::from_millis(150),
            };
            if should_report {
                cb(what, written, total);
                last_report = Some(now);
            }
        }
    }
    if let Some(cb) = progress {
        if last_report.is_some() {
            cb(what, written, total.or(Some(written)));
        }
    }
    if let (Some(expected), Some(h)) = (expected_sha256, hasher) {
        let actual = hex::encode(h.finalize());
        if !actual.eq_ignore_ascii_case(expected) {
            bail!(
                "the download of {what} does not match the checksum the server listed \
                 (it may have changed on the server; try again)"
            );
        }
    }
    sink.finish()
}

async fn read_bounded_with_progress(
    response: reqwest::Response,
    base_url: &str,
    what: &str,
    limit: u64,
    progress: Option<&ProgressFn>,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>> {
    read_bounded_into::<Vec<u8>>(response, base_url, what, limit, progress, expected_sha256).await
}

/// Streams an HTTP response into a [`crate::spool::Spool`] (stays in RAM up to 60 MiB, spills to disk above).
pub(super) async fn read_bounded_spool_with_progress(
    response: reqwest::Response,
    base_url: &str,
    what: &str,
    limit: u64,
    progress: Option<&ProgressFn>,
    expected_sha256: Option<&str>,
) -> Result<crate::spool::Spool> {
    read_bounded_into::<crate::spool::SpoolWriter>(response, base_url, what, limit, progress, expected_sha256).await
}

fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.scheme() == b.scheme() && a.host_str() == b.host_str() && a.port_or_known_default() == b.port_or_known_default()
}

fn origin_key(url: &reqwest::Url) -> String {
    format!(
        "{}://{}:{}",
        url.scheme().to_ascii_lowercase(),
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.port_or_known_default().unwrap_or(0)
    )
}

fn origin_key_from_str(base_url: &str) -> Option<String> {
    parse_base(base_url).ok().map(|u| origin_key(&u))
}

fn conditional_cache_key(url: &reqwest::Url, token: Option<&str>) -> String {
    match token {
        Some(tok) => {
            let digest = Sha256::digest(tok.as_bytes());
            format!("{}|auth:{}", url.as_str(), hex::encode(&digest[..8]))
        }
        None => url.as_str().to_string(),
    }
}

fn parse_retry_after(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let raw = headers.get(reqwest::header::RETRY_AFTER)?.to_str().ok()?.trim();
    let secs: u64 = raw.parse().ok()?;
    Some(Duration::from_secs(secs).clamp(MIN_RETRY_AFTER, MAX_RETRY_AFTER))
}

fn format_backoff(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 3600 {
        format!("{}h", secs / 3600)
    } else if secs >= 60 {
        format!("{}m", secs.div_ceil(60))
    } else {
        format!("{secs}s")
    }
}

fn classic_client_header() -> String {
    format!("add-on-me {}", env!("CARGO_PKG_VERSION"))
}

fn is_valid_classic_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && clean_rel_path(name).as_deref() == Some(name)
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

use crate::{normalize_go_time, null_default};

/// Deserializes `null`, a JSON string array, or a comma-separated string (`aac.gaijin.dev` `keywords`).
fn string_or_vec<'de, D>(d: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<String>),
        One(String),
    }
    match Option::<OneOrMany>::deserialize(d)? {
        None => Ok(Vec::new()),
        Some(OneOrMany::Many(v)) => Ok(v),
        Some(OneOrMany::One(s)) => Ok(s
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()),
    }
}

/// Deserializes an optional percentage (0..=100) from `null`, an integer, or a float.
fn opt_percentage<'de, D>(d: D) -> std::result::Result<Option<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Num {
        Int(i64),
        Float(f64),
    }
    Ok(match Option::<Num>::deserialize(d)? {
        None => None,
        Some(Num::Int(n)) => u8::try_from(n).ok().filter(|&p| p <= 100),
        Some(Num::Float(f)) if f.is_finite() && (0.0..=100.0).contains(&f) => Some(f.round() as u8),
        Some(Num::Float(_)) => None,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClassicManifest {
    #[serde(deserialize_with = "null_default")]
    name: String,
    #[serde(deserialize_with = "null_default")]
    alias: String,
    #[serde(deserialize_with = "null_default")]
    dependencies: Vec<String>,
    #[serde(deserialize_with = "null_default")]
    description: String,
    #[serde(deserialize_with = "null_default")]
    author: String,
    #[serde(deserialize_with = "null_default")]
    repo: String,
    #[serde(deserialize_with = "null_default")]
    branch: String,
    #[serde(default)]
    icon: Option<String>,
    #[serde(deserialize_with = "string_or_vec")]
    tags: Vec<String>,
    #[serde(deserialize_with = "string_or_vec")]
    keywords: Vec<String>,
    #[serde(default)]
    downloads: Option<i64>,
    #[serde(default, deserialize_with = "opt_percentage")]
    like_percentage: Option<u8>,
    #[serde(default)]
    votes: Option<i64>,
    #[serde(default)]
    kofi: Option<String>,
    #[serde(default)]
    added_at: Option<String>,
    #[serde(default)]
    warning: Option<String>,
    #[serde(default)]
    library: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClassicTag {
    #[serde(deserialize_with = "null_default")]
    sha: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClassicRelease {
    #[serde(deserialize_with = "null_default")]
    tag_name: String,
    #[serde(deserialize_with = "null_default")]
    body: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(deserialize_with = "null_default")]
    tag: ClassicTag,
    #[serde(deserialize_with = "null_default")]
    sha256: String,
    #[serde(deserialize_with = "null_default")]
    size_bytes: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClassicReleaseWithTag {
    #[serde(deserialize_with = "null_default")]
    release: ClassicRelease,
}

fn decode_classic_envelope<T: serde::de::DeserializeOwned + Default>(body: &[u8], base_url: &str) -> Result<T> {
    #[derive(Deserialize)]
    struct Envelope {
        status: bool,
        #[serde(default, deserialize_with = "null_default")]
        message: String,
        #[serde(default)]
        data: Option<serde_json::Value>,
    }
    let env: Envelope =
        serde_json::from_slice(body).with_context(|| format!("{base_url} sent an unexpected response"))?;
    if !env.status {
        let msg = if env.message.is_empty() {
            "request rejected"
        } else {
            &env.message
        };
        bail!("{base_url}: {msg}");
    }
    match env.data {
        None | Some(serde_json::Value::Null) => Ok(T::default()),
        Some(data) => {
            serde_json::from_value(data).with_context(|| format!("{base_url} sent an unexpected data payload"))
        }
    }
}

fn classic_to_remote(m: ClassicManifest, release: Option<&ClassicRelease>) -> RemoteAddon {
    let display_name = if !m.alias.trim().is_empty() {
        m.alias.trim().to_string()
    } else {
        m.name.replace('_', " ")
    };
    let alias = if display_name != m.name {
        m.name.clone()
    } else {
        String::new()
    };

    let mut tags: Vec<String> = m
        .tags
        .into_iter()
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if m.library && !tags.iter().any(|t| t == "library") {
        tags.push("library".into());
    }
    tags.sort();
    tags.dedup();

    let mut keywords: Vec<String> = m
        .keywords
        .into_iter()
        .map(|k| k.trim().to_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    keywords.sort();
    keywords.dedup();

    let mut dependencies = Vec::new();
    for d in m.dependencies {
        if is_valid_classic_name(&d) && !dependencies.contains(&d) {
            dependencies.push(d);
        }
    }

    let release_notes = release.map(|r| r.body.trim().to_string()).filter(|s| !s.is_empty());

    let (version, size, sha256, published_at, commit, has_release) = match release {
        Some(r) if !r.tag_name.is_empty() && !r.sha256.trim().is_empty() && r.size_bytes > 0 => (
            r.tag_name.clone(),
            r.size_bytes,
            r.sha256.trim().to_ascii_lowercase(),
            normalize_go_time(r.published_at.as_deref()),
            non_empty_trimmed(Some(&r.tag.sha)).map(|s| s.to_ascii_lowercase()),
            true,
        ),
        _ => (String::new(), 0, String::new(), None, None, false),
    };

    RemoteAddon {
        info: AddonInfo {
            id: m.name.clone(),
            name: display_name,
            alias,
            version,
            description: m.description,
            release_notes,
            path: m.name,
            tags,
            author: m.author.trim().to_string(),
            repo: m.repo.trim().trim_matches('/').to_string(),
            branch: m.branch.trim().to_string(),
            icon: non_empty_trimmed(m.icon.as_deref()),
            dependencies,
            keywords,
            warning: non_empty_trimmed(m.warning.as_deref()),
            library: m.library,
            kofi: non_empty_trimmed(m.kofi.as_deref()),
            added_at: normalize_go_time(m.added_at.as_deref()),
            published_at,
            commit,
            downloads: m.downloads.and_then(|d| u64::try_from(d).ok()),
            like_percentage: m.like_percentage,
            votes: m.votes.and_then(|v| u64::try_from(v).ok()),
            size,
            sha256,
            ..AddonInfo::default()
        },
        has_release,
    }
}

/// The base URL with a trailing slash, so relative joins keep its path.
fn parse_base(base_url: &str) -> Result<reqwest::Url> {
    let with_slash = format!("{}/", base_url.trim_end_matches('/'));
    reqwest::Url::parse(&with_slash).with_context(|| format!("{base_url:?} is not a valid address"))
}

fn human_limit(bytes: u64) -> String {
    crate::app::human_size(bytes)
}

/// Checks and tidies a source URL typed by the user.
pub fn normalize_url(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        // No scheme typed: https, the only kind allowed outside development.
        format!("https://{trimmed}")
    };
    let url = reqwest::Url::parse(&with_scheme).with_context(|| format!("{trimmed:?} is not a valid address"))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        bail!("{trimmed:?} is not an http:// or https:// address");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("leave the user name and password out of the address (they would be saved in plain text)");
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}
