//! Talking to an addon server (`addon-server` or a `classic-addon-manager` catalog).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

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
        let cleaned = raw.trim_start_matches("github.com/").trim_start_matches("www.github.com/");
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
        let url = reqwest::Url::parse(raw)
            .with_context(|| format!("{raw:?} is not a valid GitHub URL"))?;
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
const MIN_RETRY_AFTER: Duration = Duration::from_secs(15);
const DEFAULT_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(15 * 60);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

struct CachedHttpResponse {
    etag: Option<String>,
    last_modified: Option<String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct HttpCache {
    entries: HashMap<String, CachedHttpResponse>,
    backoff_until: HashMap<String, Instant>,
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
        let mut cache = self.cache.lock().unwrap();
        match cache.backoff_until.get(&origin).copied() {
            Some(until) if until > now => Some(until - now),
            Some(_) => {
                cache.backoff_until.remove(&origin);
                None
            }
            None => None,
        }
    }

    fn apply_conditional_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        cache_key: &str,
    ) -> reqwest::RequestBuilder {
        let cache = self.cache.lock().unwrap();
        if let Some(entry) = cache.entries.get(cache_key) {
            if let Some(ref etag) = entry.etag {
                req = req.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(ref lm) = entry.last_modified {
                req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
            }
        }
        req
    }

    fn cached_body(&self, cache_key: &str) -> Option<Vec<u8>> {
        self.cache
            .lock()
            .unwrap()
            .entries
            .get(cache_key)
            .map(|e| e.body.clone())
    }

    fn store_cached_response(
        &self,
        cache_key: String,
        headers: &reqwest::header::HeaderMap,
        body: &[u8],
    ) {
        if body.len() as u64 > MAX_LIST_BYTES {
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
            return;
        }
        let mut cache = self.cache.lock().unwrap();
        if cache.entries.len() >= MAX_HTTP_CACHE_ENTRIES && !cache.entries.contains_key(&cache_key) {
            cache.entries.clear();
        }
        cache.entries.insert(
            cache_key,
            CachedHttpResponse {
                etag,
                last_modified,
                body: body.to_vec(),
            },
        );
    }

    /// Records per-origin backoff on HTTP 429/503 with `Retry-After`.
    fn record_backoff_if_rate_limited(
        &self,
        url: &reqwest::Url,
        response: &reqwest::Response,
    ) -> Option<Duration> {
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
        let mut cache = self.cache.lock().unwrap();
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
            let meta = std::fs::symlink_metadata(ca)
                .with_context(|| format!("inspecting the trusted certificate {}", ca.display()))?;
            if meta.file_type().is_symlink() {
                bail!("refusing to follow symlink for trusted certificate {}", ca.display());
            }
            if !meta.is_file() {
                bail!("trusted certificate {} is not a regular file", ca.display());
            }
            if meta.len() > MAX_CA_CERT_BYTES {
                bail!(
                    "trusted certificate {} is larger than the {} allowed",
                    ca.display(),
                    human_limit(MAX_CA_CERT_BYTES)
                );
            }
            let pem = std::fs::read(ca).with_context(|| format!("reading the trusted certificate {}", ca.display()))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .with_context(|| format!("{} is not a PEM certificate", ca.display()))?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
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

    /// GETs `url` (no redirects, capped at `limit`/`deadline`); sends Bearer token only over HTTPS or loopback HTTP.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_authed(
        &self,
        url: reqwest::Url,
        base_url: &str,
        what: &str,
        limit: u64,
        deadline: Duration,
        token: Option<&str>,
        allow_http: bool,
        report_progress: bool,
        expected_sha256: Option<&str>,
    ) -> Result<Vec<u8>> {
        let cache_key = (!report_progress && expected_sha256.is_none())
            .then(|| conditional_cache_key(&url, token));
        let mut req = self.http.get(url.clone()).timeout(deadline);
        if let Some(tok) = token {
            req = apply_bearer(req, &url, tok, allow_http)?;
        }
        if let Some(ref key) = cache_key {
            req = self.apply_conditional_headers(req, key);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(body) = cache_key.as_deref().and_then(|k| self.cached_body(k)) {
                return Ok(body);
            }
            bail!("{base_url} returned 304 Not Modified without a cached {what}");
        }
        if response.status().is_redirection() {
            let to = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("another address");
            bail!("{base_url} redirected to {to}; addon servers must not redirect (if the server moved, use its new address as the source)");
        }
        if let Some(delay) = self.record_backoff_if_rate_limited(&url, &response) {
            bail!(
                "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                response.status().as_u16(),
                format_backoff(delay)
            );
        }
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Sign in with Discord to access {base_url}.");
        }
        if response.status() == reqwest::StatusCode::FORBIDDEN {
            bail!("Your Discord account does not have permission to access {what} on {base_url}.");
        }
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            bail!("{base_url} is temporarily unable to verify Discord membership; try again shortly.");
        }
        let resp_headers = cache_key.is_some().then(|| response.headers().clone());
        let cb = if report_progress { self.progress.as_deref() } else { None };
        let body = read_bounded_with_progress(response, base_url, what, limit, cb, expected_sha256).await?;
        if let (Some(key), Some(headers)) = (cache_key, resp_headers) {
            self.store_cached_response(key, &headers, &body);
        }
        Ok(body)
    }

    async fn fetch(&self, url: reqwest::Url, base_url: &str, what: &str, limit: u64, deadline: Duration) -> Result<Vec<u8>> {
        self.fetch_authed(url, base_url, what, limit, deadline, None, false, false, None).await
    }

    /// `GET /api/auth/info` (returns `enabled: false` on 404 for legacy servers).
    pub async fn auth_info(&self, base_url: &str, token: Option<&str>, allow_http: bool) -> Result<AuthInfo> {
        let url = parse_base(base_url)?
            .join(AUTH_INFO_PATH.trim_start_matches('/'))
            .context("building the auth info address")?;
        let mut req = self.http.get(url.clone()).timeout(Duration::from_secs(15));
        if let Some(tok) = token {
            req = apply_bearer(req, &url, tok, allow_http)?;
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(AuthInfo::default());
        }
        if response.status().is_redirection() {
            bail!("{base_url} redirected on auth info; addon servers must not redirect");
        }
        let body = read_bounded(response, base_url, "auth info", 8192).await?;
        let info: AuthInfo = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} sent invalid auth info"))?;
        Ok(info)
    }

    /// Starts PKCE Discord login (`POST /api/auth/discord/start`) and validates the returned Discord OAuth2 URL.
    pub async fn start_discord_login(
        &self,
        base_url: &str,
        code_challenge: &str,
        allow_http: bool,
    ) -> Result<DiscordStartResponse> {
        let url = parse_base(base_url)?
            .join(AUTH_DISCORD_START_PATH.trim_start_matches('/'))
            .context("building the Discord login address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let response = self
            .http
            .post(url)
            .json(&DiscordStartRequest {
                code_challenge: code_challenge.to_string(),
            })
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected during sign-in; refusing");
        }
        let body = read_bounded(response, base_url, "Discord login start", 16 * 1024).await?;
        let start: DiscordStartResponse = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} sent invalid Discord login data"))?;
        validate_discord_auth_url(&start.auth_url)?;
        Ok(start)
    }

    /// Polls a pending PKCE Discord login (`POST /api/auth/discord/poll`).
    pub async fn poll_discord_login(
        &self,
        base_url: &str,
        login_id: &str,
        code_verifier: &str,
        allow_http: bool,
    ) -> Result<DiscordPollResponse> {
        let url = parse_base(base_url)?
            .join(AUTH_DISCORD_POLL_PATH.trim_start_matches('/'))
            .context("building the Discord poll address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let response = self
            .http
            .post(url)
            .json(&DiscordPollRequest {
                login_id: login_id.to_string(),
                code_verifier: code_verifier.to_string(),
            })
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected during sign-in poll; refusing");
        }
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Ok(DiscordPollResponse {
                status: "pending".into(),
                token: None,
                user: None,
                message: None,
            });
        }
        let body = read_bounded(response, base_url, "Discord login poll", 16 * 1024).await?;
        let poll: DiscordPollResponse = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} sent invalid Discord poll data"))?;
        Ok(poll)
    }

    pub async fn publish_status(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
    ) -> Result<addon_shared::publish::PublishStatus> {
        let url = parse_base(base_url)?
            .join(addon_shared::publish::PUBLISH_STATUS_PATH.trim_start_matches('/'))
            .context("building the publish status address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let mut req = self.http.get(url).timeout(Duration::from_secs(20));
        if !auth_token.is_empty() {
            req = req.bearer_auth(auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on publish status; refusing");
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(addon_shared::publish::PublishStatus::default());
        }
        let body = read_publish_response(response, base_url, "publish status", 2 * 1024 * 1024).await?;
        serde_json::from_slice(&body).with_context(|| format!("{base_url} sent invalid publish status"))
    }

    pub async fn publish_key_challenge(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
    ) -> Result<addon_shared::publish::KeyChallengeResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_KEY_CHALLENGE_PATH,
            auth_token,
            allow_http,
            &serde_json::json!({}),
            "key challenge",
            Duration::from_secs(20),
        )
        .await
    }

    /// Registers a signed Ed25519 author public key (`POST /api/publish/key/register`).
    pub async fn publish_key_register(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::RegisterKeyRequest,
    ) -> Result<addon_shared::publish::RegisterKeyResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_KEY_REGISTER_PATH,
            auth_token,
            allow_http,
            req,
            "key registration",
            Duration::from_secs(20),
        )
        .await
    }

    /// Uploads a signed addon zip for review or direct update (`POST /api/publish/submit`).
    pub async fn publish_submit(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::PublishSubmitRequest,
    ) -> Result<addon_shared::publish::PublishSubmitResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_SUBMIT_PATH,
            auth_token,
            allow_http,
            req,
            "addon submission",
            Duration::from_secs(120),
        )
        .await
    }

    /// Requests adding a collaborator to an owned addon (`POST /api/publish/collaborators/request`).
    pub async fn publish_request_collaborator(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::CollaboratorActionRequest,
    ) -> Result<addon_shared::publish::CollaboratorActionResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_COLLAB_REQUEST_PATH,
            auth_token,
            allow_http,
            req,
            "collaborator request",
            Duration::from_secs(20),
        )
        .await
    }

    /// Removes a collaborator or cancels a pending request (`POST /api/publish/collaborators/remove`).
    pub async fn publish_remove_collaborator(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::CollaboratorActionRequest,
    ) -> Result<addon_shared::publish::CollaboratorActionResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_COLLAB_REMOVE_PATH,
            auth_token,
            allow_http,
            req,
            "collaborator removal",
            Duration::from_secs(20),
        )
        .await
    }

    /// Approves or rejects a pending addon submission (`POST /api/publish/review/submission`).
    pub async fn publish_review_submission(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::ReviewDecisionRequest,
    ) -> Result<addon_shared::publish::ReviewDecisionResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_REVIEW_SUBMISSION_PATH,
            auth_token,
            allow_http,
            req,
            "submission review",
            Duration::from_secs(60),
        )
        .await
    }

    /// Approves or rejects a pending collaborator request (`POST /api/publish/review/collaborator`).
    pub async fn publish_review_collaborator(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::ReviewDecisionRequest,
    ) -> Result<addon_shared::publish::ReviewDecisionResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_REVIEW_COLLAB_PATH,
            auth_token,
            allow_http,
            req,
            "collaborator review",
            Duration::from_secs(20),
        )
        .await
    }

    /// Lists files and text previews of a pending submission (`GET /api/publish/review/submission/{id}/files`).
    #[allow(dead_code)]
    pub async fn publish_inspect_submission_files(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        submission_id: &str,
    ) -> Result<addon_shared::publish::SubmissionFilesResponse> {
        let path = addon_shared::publish::publish_review_files_path(submission_id);
        let url = parse_base(base_url)?
            .join(path.trim_start_matches('/'))
            .context("building submission inspection address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let mut req = self.http.get(url).timeout(Duration::from_secs(30));
        if !auth_token.is_empty() {
            req = req.bearer_auth(auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on submission inspection; refusing");
        }
        let bytes = read_publish_response(response, base_url, "submission inspection", 4 * 1024 * 1024).await?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("{base_url} sent invalid submission inspection response"))
    }

    /// Downloads the staged zip of a pending submission (`GET /api/publish/review/submission/{id}/download`).
    #[allow(dead_code)]
    pub async fn publish_download_submission_zip(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        submission_id: &str,
    ) -> Result<Vec<u8>> {
        let path = addon_shared::publish::publish_review_download_path(submission_id);
        let url = parse_base(base_url)?
            .join(path.trim_start_matches('/'))
            .context("building submission download address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let mut req = self.http.get(url).timeout(Duration::from_secs(60));
        if !auth_token.is_empty() {
            req = req.bearer_auth(auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on submission download; refusing");
        }
        read_publish_response(
            response,
            base_url,
            "submission download",
            addon_shared::publish::MAX_PUBLISH_ZIP_BYTES as u64,
        )
        .await
    }

    /// Unpublishes (yanks) a live addon (`POST /api/publish/addon/unpublish`).
    #[allow(dead_code)]
    pub async fn publish_unpublish_addon(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::UnpublishAddonRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_UNPUBLISH_PATH,
            auth_token,
            allow_http,
            req,
            "addon unpublish",
            Duration::from_secs(30),
        )
        .await
    }

    /// Transfers addon ownership (`POST /api/publish/addon/transfer`).
    #[allow(dead_code)]
    pub async fn publish_transfer_owner(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::TransferOwnerRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_TRANSFER_PATH,
            auth_token,
            allow_http,
            req,
            "ownership transfer",
            Duration::from_secs(20),
        )
        .await
    }

    /// Lists archived releases available for rollback (`GET /api/publish/addon/{id}/history`).
    #[allow(dead_code)]
    pub async fn publish_addon_history(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        addon_id: &str,
    ) -> Result<addon_shared::publish::AddonHistoryResponse> {
        let path = addon_shared::publish::publish_addon_history_path(addon_id);
        let url = parse_base(base_url)?
            .join(path.trim_start_matches('/'))
            .context("building addon history address")?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let mut req = self.http.get(url).timeout(Duration::from_secs(20));
        if !auth_token.is_empty() {
            req = req.bearer_auth(auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on addon history; refusing");
        }
        let bytes = read_publish_response(response, base_url, "addon history", 1024 * 1024).await?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("{base_url} sent invalid addon history response"))
    }

    /// Rolls back an addon to a prior archived release (`POST /api/publish/addon/rollback`).
    #[allow(dead_code)]
    pub async fn publish_rollback_addon(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::RollbackAddonRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_ROLLBACK_PATH,
            auth_token,
            allow_http,
            req,
            "addon rollback",
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn publish_sync_file_upsert(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::PublishSyncFileUpsertRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_SYNC_UPSERT_PATH,
            auth_token,
            allow_http,
            req,
            "synced file upload",
            Duration::from_secs(60),
        )
        .await
    }

    pub async fn publish_sync_file_remove(
        &self,
        base_url: &str,
        auth_token: &str,
        allow_http: bool,
        req: &addon_shared::publish::PublishSyncFileRemoveRequest,
    ) -> Result<addon_shared::publish::AddonManageResponse> {
        self.publish_post_json(
            base_url,
            addon_shared::publish::PUBLISH_SYNC_REMOVE_PATH,
            auth_token,
            allow_http,
            req,
            "synced file removal",
            Duration::from_secs(30),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_post_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        base_url: &str,
        path: &str,
        auth_token: &str,
        allow_http: bool,
        body_req: &Req,
        what: &str,
        timeout: Duration,
    ) -> Result<Resp> {
        let url = parse_base(base_url)?
            .join(path.trim_start_matches('/'))
            .with_context(|| format!("building {what} address"))?;
        ensure_auth_transport_safe(&url, allow_http)?;
        let mut req = self.http.post(url).json(body_req).timeout(timeout);
        if !auth_token.is_empty() {
            req = req.bearer_auth(auth_token);
        }
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on {what}; refusing");
        }
        let bytes = read_publish_response(response, base_url, what, 1024 * 1024).await?;
        serde_json::from_slice(&bytes).with_context(|| format!("{base_url} sent invalid {what} response"))
    }

    /// The publisher key a server offers (`ed25519:…`), checked for shape.
    pub async fn publisher_key(&self, base_url: &str) -> Result<String> {
        let url = parse_base(base_url)?
            .join(PUBLISHER_KEY_PATH.trim_start_matches('/'))
            .context("building the key address")?;
        let body = self
            .fetch(url, base_url, "the publisher key", 4096, Duration::from_secs(30))
            .await?;
        let text = String::from_utf8_lossy(&body).trim().to_string();
        if parse_public_key(&text).is_none() {
            bail!("{base_url} did not send a valid publisher key");
        }
        Ok(text)
    }

    /// Dedicated `/api/client/publisher-key`, falling back to `/api/publisher-key`.
    pub async fn client_publisher_key(&self, base_url: &str) -> Result<String> {
        let url = parse_base(base_url)?
            .join(CLIENT_PUBLISHER_KEY_PATH.trim_start_matches('/'))
            .context("building the client key address")?;
        let response = self
            .http
            .get(url)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected when fetching the client update key; update servers must not redirect");
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return self.publisher_key(base_url).await;
        }
        let body = read_bounded(response, base_url, "the client publisher key", 4096).await?;
        let text = String::from_utf8_lossy(&body).trim().to_string();
        if parse_public_key(&text).is_none() {
            bail!("{base_url} did not send a valid client publisher key");
        }
        Ok(text)
    }

    /// The addons a signed `addon-server` offers.
    #[allow(dead_code)]
    pub async fn list(&self, base_url: &str) -> Result<Vec<AddonInfo>> {
        self.list_authed(base_url, None, false).await
    }

    pub async fn list_authed(&self, base_url: &str, token: Option<&str>, allow_http: bool) -> Result<Vec<AddonInfo>> {
        let url = parse_base(base_url)?.join(LIST_PATH.trim_start_matches('/')).context("building the list address")?;
        let body = self
            .fetch_authed(
                url,
                base_url,
                "the addon list",
                MAX_LIST_BYTES,
                Duration::from_secs(30),
                token,
                allow_http,
                false,
                None,
            )
            .await?;
        let addons: Vec<AddonInfo> = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} did not answer like an addon server"))?;
        // Ids end up in addresses and file names; skip any that aren't plain.
        Ok(addons.into_iter().filter(|a| is_valid_id(&a.id)).collect())
    }

    /// Downloads an addon's zip from a signed `addon-server` and checks its size and SHA-256.
    #[allow(dead_code)]
    pub async fn download(&self, base_url: &str, addon: &AddonInfo) -> Result<Vec<u8>> {
        self.download_authed(base_url, addon, None, false).await
    }

    pub async fn download_authed(
        &self,
        base_url: &str,
        addon: &AddonInfo,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        if addon.size > MAX_ZIP_BYTES {
            bail!("{} is larger than the {} allowed for an addon", addon.name, human_limit(MAX_ZIP_BYTES));
        }
        let url = parse_base(base_url)?
            .join(download_path(&addon.id).trim_start_matches('/'))
            .context("building the download address")?;
        let bytes = self
            .fetch_authed(
                url,
                base_url,
                &addon.name,
                addon.size,
                Duration::from_secs(30 * 60),
                token,
                allow_http,
                true,
                Some(&addon.sha256),
            )
            .await?;
        Ok(bytes)
    }

    /// Downloads one of an addon's synced files and checks its size and SHA-256.
    #[allow(dead_code)]
    pub async fn download_synced(&self, base_url: &str, id: &str, file: &SyncFile) -> Result<Vec<u8>> {
        self.download_synced_authed(base_url, id, file, None, false).await
    }

    pub async fn download_synced_authed(
        &self,
        base_url: &str,
        id: &str,
        file: &SyncFile,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        let max_bytes = if file.live { MAX_LIVE_SYNC_BYTES } else { MAX_SYNC_BYTES };
        if file.size > max_bytes {
            bail!(
                "{} is larger than the {} allowed for a {}synced file",
                file.path,
                human_limit(max_bytes),
                if file.live { "live " } else { "" }
            );
        }
        let mut url = parse_base(base_url)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("{base_url:?} cannot be used as a base address"))?
            .pop_if_empty()
            .extend(file_path_segments(id, &file.path));
        let bytes = self
            .fetch_authed(
                url,
                base_url,
                &file.path,
                file.size,
                Duration::from_secs(10 * 60),
                token,
                allow_http,
                true,
                Some(&file.sha256),
            )
            .await?;
        Ok(bytes)
    }

    /// `GET /api/client/release` (`Ok(None)` on 404).
    #[allow(dead_code)]
    pub async fn client_release(&self, base_url: &str) -> Result<Option<ClientRelease>> {
        self.client_release_authed(base_url, None, false).await
    }

    pub async fn client_release_authed(
        &self,
        base_url: &str,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Option<ClientRelease>> {
        let url = parse_base(base_url)?
            .join(CLIENT_RELEASE_PATH.trim_start_matches('/'))
            .context("building the app-update address")?;
        let cache_key = conditional_cache_key(&url, token);
        let mut req = self.http.get(url.clone()).timeout(Duration::from_secs(30));
        if let Some(tok) = token {
            req = apply_bearer(req, &url, tok, allow_http)?;
        }
        req = self.apply_conditional_headers(req, &cache_key);
        let response = req
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some(body) = self.cached_body(&cache_key) {
                let release: ClientRelease = serde_json::from_slice(&body)
                    .with_context(|| format!("{base_url} did not send a valid app release manifest"))?;
                return Ok(Some(release));
            }
            bail!("{base_url} returned 304 Not Modified without a cached app release manifest");
        }
        if response.status().is_redirection() {
            let to = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("another address");
            bail!("{base_url} redirected to {to}; update servers must not redirect");
        }
        if let Some(delay) = self.record_backoff_if_rate_limited(&url, &response) {
            bail!(
                "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                response.status().as_u16(),
                format_backoff(delay)
            );
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Sign in with Discord to check app updates from {base_url}.");
        }
        let resp_headers = response.headers().clone();
        let body = read_bounded(
            response,
            base_url,
            "the app release manifest",
            crate::self_update::MAX_CLIENT_RELEASE_BYTES,
        )
        .await?;
        self.store_cached_response(cache_key, &resp_headers, &body);
        let release: ClientRelease = serde_json::from_slice(&body)
            .with_context(|| format!("{base_url} did not send a valid app release manifest"))?;
        Ok(Some(release))
    }

    /// Downloads a client self-update binary and checks its exact size and SHA-256.
    #[allow(dead_code)]
    pub async fn download_client_binary(&self, base_url: &str, target: &ClientTarget) -> Result<Vec<u8>> {
        self.download_client_binary_authed(base_url, target, None, false).await
    }

    pub async fn download_client_binary_authed(
        &self,
        base_url: &str,
        target: &ClientTarget,
        token: Option<&str>,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        if !is_valid_target(&target.target) {
            bail!("invalid client update target {:?}", target.target);
        }
        if target.size == 0 || target.size > crate::self_update::MAX_CLIENT_BINARY_BYTES {
            bail!(
                "the app update binary is larger than the {} allowed",
                human_limit(crate::self_update::MAX_CLIENT_BINARY_BYTES)
            );
        }
        let url = parse_base(base_url)?
            .join(client_download_path(&target.target).trim_start_matches('/'))
            .context("building the app-update download address")?;
        let what = format!("add on me ({})", target.target);
        let bytes = self
            .fetch_authed(
                url,
                base_url,
                &what,
                target.size,
                Duration::from_secs(30 * 60),
                token,
                allow_http,
                true,
                Some(&target.sha256),
            )
            .await?;
        if bytes.len() as u64 != target.size {
            bail!(
                "{what} had {} bytes instead of the {} listed in the signed release",
                bytes.len(),
                target.size
            );
        }
        Ok(bytes)
    }

    /// Fetches a GitHub Releases asset, restricting redirects to GitHub's HTTPS hosts (or loopback in tests).
    #[allow(clippy::too_many_arguments)]
    async fn fetch_github_release_asset(
        &self,
        github_base: &str,
        repo: &str,
        tail_segments: &[&str],
        what: &str,
        limit: u64,
        deadline: Duration,
        report_progress: bool,
        expected_sha256: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        if !is_valid_github_repo(repo) {
            bail!("{repo:?} is not a valid GitHub owner/repository");
        }
        let base = parse_base(github_base)?;
        let is_test_loopback = cfg!(test) && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !(base.scheme() == "http" && is_test_loopback) {
            bail!("GitHub release downloads require https://");
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{github_base:?} cannot be used as a GitHub base URL"))?;
            segs.pop_if_empty();
            for part in repo.split('/') {
                segs.push(part);
            }
            for part in tail_segments {
                segs.push(part);
            }
        }

        let cache_key = (!report_progress && expected_sha256.is_none())
            .then(|| conditional_cache_key(&url, None));
        let end = Instant::now() + deadline;
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("downloading {what} from GitHub timed out");
            }
            let mut req = self
                .http
                .get(url.clone())
                .header("Accept", "application/octet-stream, application/json, */*")
                .timeout(remaining);
            if let Some(ref key) = cache_key {
                req = self.apply_conditional_headers(req, key);
            }
            let response = req
                .send()
                .await
                .with_context(|| format!("could not reach {github_base}/{repo}"))?;
            if response.status() == reqwest::StatusCode::NOT_MODIFIED {
                if let Some(body) = cache_key.as_deref().and_then(|k| self.cached_body(k)) {
                    return Ok(Some(body));
                }
                bail!("GitHub returned 304 Not Modified without a cached {what}");
            }
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("GitHub returned a redirect without a Location header for {what}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {what}"))?;
                let next_host = next.host_str().unwrap_or_default();
                if is_test_loopback {
                    if !same_origin(&next, &base) {
                        bail!("test GitHub release download redirected off-origin to {next}");
                    }
                } else {
                    if next.scheme() != "https" {
                        bail!("GitHub release download for {what} redirected to non-https URL ({next})");
                    }
                    if !is_allowed_github_download_host(next_host) {
                        bail!("GitHub release download for {what} redirected to disallowed host {next_host:?}");
                    }
                }
                url = next;
                continue;
            }
            if let Some(delay) = self.record_backoff_if_rate_limited(&base, &response) {
                bail!(
                    "GitHub asked us to slow down (HTTP {}); waiting {} before checking again",
                    response.status().as_u16(),
                    format_backoff(delay)
                );
            }
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let resp_headers = cache_key.is_some().then(|| response.headers().clone());
            let bytes = read_bounded_with_progress(
                response,
                github_base,
                what,
                limit,
                if report_progress { self.progress.as_deref() } else { None },
                expected_sha256,
            )
            .await?;
            if let (Some(key), Some(headers)) = (cache_key, resp_headers) {
                self.store_cached_response(key, &headers, &bytes);
            }
            return Ok(Some(bytes));
        }
        bail!("too many redirects while downloading {what} from GitHub")
    }

    pub async fn github_client_publisher_key(&self, github_base: &str, repo: &str) -> Result<String> {
        let Some(body) = self
            .fetch_github_release_asset(
                github_base,
                repo,
                &["releases", "latest", "download", GITHUB_CLIENT_KEY_ASSET],
                "the app update publisher key",
                1024,
                Duration::from_secs(30),
                false,
                None,
            )
            .await?
        else {
            bail!(
                "no {GITHUB_CLIENT_KEY_ASSET} asset was found on the latest GitHub release of {repo}; \
                 paste the ed25519:… publisher key instead"
            );
        };
        let text = String::from_utf8(body).context("the GitHub release publisher key is not valid text")?;
        let trimmed = text.trim().to_string();
        if parse_public_key(&trimmed).is_none() {
            bail!("GitHub release {repo} did not send a valid publisher key");
        }
        Ok(trimmed)
    }

    pub async fn github_client_release(&self, github_base: &str, repo: &str) -> Result<Option<ClientRelease>> {
        let Some(body) = self
            .fetch_github_release_asset(
                github_base,
                repo,
                &["releases", "latest", "download", GITHUB_CLIENT_RELEASE_ASSET],
                "the app release manifest",
                crate::self_update::MAX_CLIENT_RELEASE_BYTES,
                Duration::from_secs(30),
                false,
                None,
            )
            .await?
        else {
            return Ok(None);
        };
        let release: ClientRelease = serde_json::from_slice(&body)
            .with_context(|| format!("GitHub release {repo} did not send a valid app release manifest"))?;
        Ok(Some(release))
    }

    pub async fn github_releases(&self, api_base: &str, repo: &str) -> Result<Vec<ChangelogRelease>> {
        if !is_valid_github_repo(repo) {
            bail!("{repo:?} is not a valid GitHub owner/repository");
        }
        let base = parse_base(api_base)?;
        let is_test_loopback = cfg!(test) && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !(base.scheme() == "http" && is_test_loopback) {
            bail!("GitHub releases require https://");
        }
        if let Some(wait) = self.backoff_remaining(api_base) {
            bail!("GitHub rate limit active; wait {} before refreshing.", format_backoff(wait));
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{api_base:?} cannot be used as an API base URL"))?;
            segs.pop_if_empty();
            segs.push("repos");
            for part in repo.split('/') {
                segs.push(part);
            }
            segs.push("releases");
        }
        url.set_query(Some("per_page=15"));

        let cache_key = url.as_str().to_string();
        let req = self.apply_conditional_headers(
            self.http
                .get(url)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .timeout(Duration::from_secs(15)),
            &cache_key,
        );
        let response = req.send().await.with_context(|| format!("could not fetch releases for {repo}"))?;
        let body = if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            match self.cached_body(&cache_key) {
                Some(bytes) => bytes,
                None => bail!("GitHub returned 304 without cached release data"),
            }
        } else {
            if response.status().is_redirection() {
                bail!("GitHub API redirected unexpectedly; refusing");
            }
            if let Some(delay) = self.record_backoff_if_rate_limited(&base, &response) {
                bail!("GitHub rate limit hit; wait {} before checking again.", format_backoff(delay));
            }
            let headers = response.headers().clone();
            let bytes = read_bounded(response, api_base, "the changelog", 512 * 1024).await?;
            self.store_cached_response(cache_key, &headers, &bytes);
            bytes
        };

        #[derive(Deserialize)]
        struct GhRelease {
            #[serde(default)]
            tag_name: String,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            body: Option<String>,
            #[serde(default)]
            html_url: String,
            #[serde(default)]
            published_at: Option<String>,
            #[serde(default)]
            draft: bool,
            #[serde(default)]
            prerelease: bool,
        }
        let raw: Vec<GhRelease> =
            serde_json::from_slice(&body).with_context(|| format!("invalid GitHub releases JSON for {repo}"))?;
        let mut out = Vec::new();
        for r in raw {
            if r.draft || r.tag_name.trim().is_empty() {
                continue;
            }
            let tag = r.tag_name.trim().to_string();
            let title = r
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&tag)
                .to_string();
            let date = r
                .published_at
                .as_deref()
                .and_then(|s| s.get(..10))
                .unwrap_or("")
                .to_string();
            let url = if r.html_url.starts_with("https://github.com/") {
                r.html_url
            } else {
                format!("{GITHUB_WEB_URL}/{repo}/releases/tag/{tag}")
            };
            out.push(ChangelogRelease {
                tag,
                title,
                date,
                body: r.body.unwrap_or_default(),
                url,
                prerelease: r.prerelease,
            });
        }
        Ok(out)
    }

    /// Downloads a platform binary from tag `v{version}` (falling back to `{version}` on 404) and checks size/SHA-256.
    pub async fn github_download_client_binary(
        &self,
        github_base: &str,
        repo: &str,
        version: &str,
        target: &ClientTarget,
    ) -> Result<Vec<u8>> {
        if !is_valid_target(&target.target) {
            bail!("invalid client update target {:?}", target.target);
        }
        let ver = version.trim();
        if ver.is_empty()
            || ver.len() > 128
            || ver.contains("..")
            || !ver
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            bail!("invalid client update version {version:?}");
        }
        if target.size == 0 || target.size > crate::self_update::MAX_CLIENT_BINARY_BYTES {
            bail!(
                "the app update binary is larger than the {} allowed",
                human_limit(crate::self_update::MAX_CLIENT_BINARY_BYTES)
            );
        }
        let asset = github_client_asset_name(&target.target);
        let what = format!("add on me ({})", target.target);
        let primary_tag = if ver.starts_with('v') {
            ver.to_string()
        } else {
            format!("v{ver}")
        };
        let fallback_tag = ver.strip_prefix('v').unwrap_or(ver).to_string();

        let bytes = match self
            .fetch_github_release_asset(
                github_base,
                repo,
                &["releases", "download", &primary_tag, &asset],
                &what,
                target.size,
                Duration::from_secs(30 * 60),
                true,
                Some(&target.sha256),
            )
            .await?
        {
            Some(bytes) => bytes,
            None if fallback_tag != primary_tag => self
                .fetch_github_release_asset(
                    github_base,
                    repo,
                    &["releases", "download", &fallback_tag, &asset],
                    &what,
                    target.size,
                    Duration::from_secs(30 * 60),
                    true,
                    Some(&target.sha256),
                )
                .await?
                .with_context(|| format!("GitHub release {repo} {primary_tag} is missing asset {asset}"))?,
            None => bail!("GitHub release {repo} {primary_tag} is missing asset {asset}"),
        };
        if bytes.len() as u64 != target.size {
            bail!(
                "{what} had {} bytes instead of the {} listed in the signed release",
                bytes.len(),
                target.size
            );
        }
        Ok(bytes)
    }

    // ---- Classic Addon Manager catalog protocol (`https://aac.gaijin.dev`)

    /// True when `base_url` answers `GET /addons` like a `classic-addon-manager` catalog.
    pub async fn probe_classic(&self, base_url: &str) -> Result<bool> {
        let url = parse_base(base_url)?.join("addons").context("building the catalog address")?;
        let response = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if !response.status().is_success() {
            return Ok(false);
        }
        let body = read_bounded(response, base_url, "the addon catalog", MAX_LIST_BYTES).await?;
        let parsed: Option<Vec<ClassicManifest>> = match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        Ok(parsed.is_some_and(|list| list.is_empty() || list.iter().any(|m| is_valid_classic_name(&m.name))))
    }

    pub async fn list_classic(&self, base_url: &str) -> Result<Vec<RemoteAddon>> {
        let catalog_url = parse_base(base_url)?.join("addons").context("building the catalog address")?;
        let cache_key = conditional_cache_key(&catalog_url, None);
        let req = self
            .http
            .get(catalog_url.clone())
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .timeout(Duration::from_secs(30));
        let response = self
            .apply_conditional_headers(req, &cache_key)
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        let body = if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            self.cached_body(&cache_key)
                .ok_or_else(|| anyhow::anyhow!("{base_url} returned 304 Not Modified without a cached catalog"))?
        } else {
            if response.status().is_redirection() {
                bail!("{base_url} redirected on /addons; use the final address as the source");
            }
            if let Some(delay) = self.record_backoff_if_rate_limited(&catalog_url, &response) {
                bail!(
                    "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                    response.status().as_u16(),
                    format_backoff(delay)
                );
            }
            let resp_headers = response.headers().clone();
            let body = read_bounded(response, base_url, "the addon catalog", MAX_LIST_BYTES).await?;
            self.store_cached_response(cache_key, &resp_headers, &body);
            body
        };
        let manifests: Vec<ClassicManifest> = serde_json::from_slice::<Option<Vec<ClassicManifest>>>(&body)
            .with_context(|| format!("{base_url} did not answer like a Classic catalog server"))?
            .unwrap_or_default()
            .into_iter()
            .filter(|m| is_valid_classic_name(&m.name))
            .collect();

        let releases = if manifests.is_empty() {
            HashMap::new()
        } else {
            let names: Vec<&str> = manifests.iter().map(|m| m.name.as_str()).collect();
            self.classic_latest_releases(base_url, &names).await?
        };

        Ok(manifests
            .into_iter()
            .map(|m| {
                let rel = releases.get(&m.name);
                classic_to_remote(m, rel)
            })
            .collect())
    }

    async fn classic_latest_releases(&self, base_url: &str, names: &[&str]) -> Result<HashMap<String, ClassicRelease>> {
        let url = parse_base(base_url)?
            .join("latest_releases")
            .context("building the latest_releases address")?;
        let payload = serde_json::json!({ "addons": names });
        let response = self
            .http
            .post(url.clone())
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .json(&payload)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on /latest_releases; use the final address as the source");
        }
        if let Some(delay) = self.record_backoff_if_rate_limited(&url, &response) {
            bail!(
                "{base_url} asked us to slow down (HTTP {}); waiting {} before polling again",
                response.status().as_u16(),
                format_backoff(delay)
            );
        }
        let body = read_bounded(response, base_url, "the release list", MAX_LIST_BYTES).await?;
        let map: HashMap<String, ClassicReleaseWithTag> = decode_classic_envelope(&body, base_url)?;
        Ok(map.into_iter().map(|(k, v)| (k, v.release)).collect())
    }

    /// Looks up one release (`GET /addon/{name}/release/{version}`) on a Classic catalog server.
    pub async fn classic_release(&self, base_url: &str, name: &str, version: &str) -> Result<ClassicReleaseInfo> {
        let mut url = parse_base(base_url)?;
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("{base_url:?} cannot be used as a base address"))?
            .pop_if_empty()
            .extend(["addon", name, "release", if version.is_empty() { "latest" } else { version }]);
        let response = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .header("X-Client", classic_client_header())
            .header("X-Client-OS", std::env::consts::OS)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(|| format!("could not reach {base_url}"))?;
        if response.status().is_redirection() {
            bail!("{base_url} redirected on release lookup for {name}");
        }
        let body = read_bounded(response, base_url, &format!("release info for {name}"), MAX_LIST_BYTES).await?;
        let wrapped: ClassicReleaseWithTag = decode_classic_envelope(&body, base_url)?;
        let r = wrapped.release;
        if r.tag_name.is_empty() || r.sha256.trim().is_empty() || r.size_bytes == 0 {
            bail!("{name} has no downloadable release with a published checksum on {base_url}");
        }
        Ok(ClassicReleaseInfo {
            tag_name: r.tag_name,
            sha256: r.sha256.trim().to_ascii_lowercase(),
            size_bytes: r.size_bytes,
            published_at: normalize_go_time(r.published_at.as_deref()),
            commit: non_empty_trimmed(Some(&r.tag.sha)).map(|s| s.to_ascii_lowercase()),
        })
    }

    /// Downloads a Classic release tag, checking redirect schemes/headers and exact size + SHA-256.
    pub async fn download_classic(
        &self,
        base_url: &str,
        name: &str,
        release: &ClassicReleaseInfo,
        allow_http: bool,
    ) -> Result<Vec<u8>> {
        if release.size_bytes == 0 || release.sha256.is_empty() {
            bail!("{name} {} has no published checksum", release.tag_name);
        }
        if release.size_bytes > MAX_ZIP_BYTES {
            bail!("{name} is larger than the {} allowed for an addon", human_limit(MAX_ZIP_BYTES));
        }
        let base = parse_base(base_url)?;
        let mut url = base.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow::anyhow!("{base_url:?} cannot be used as a base address"))?
            .pop_if_empty()
            .extend(["addon", name, "download"]);
        url.query_pairs_mut().append_pair("version", &release.tag_name);

        let deadline = std::time::Instant::now() + Duration::from_secs(30 * 60);
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                bail!("downloading {name} timed out");
            }
            let mut req = self
                .http
                .get(url.clone())
                .header("Accept", "application/octet-stream, */*")
                .timeout(remaining);
            if same_origin(&url, &base) {
                req = req
                    .header("X-Client", classic_client_header())
                    .header("X-Client-OS", std::env::consts::OS);
            }
            let response = req
                .send()
                .await
                .with_context(|| format!("downloading {name} from {base_url}"))?;
            if response.status().is_redirection() {
                let Some(loc) = response.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                    bail!("{base_url} returned a redirect without a Location header for {name}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {name}"))?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("download for {name} redirected to a URL with embedded credentials");
                }
                match next.scheme() {
                    "https" => {}
                    "http" if allow_http => {}
                    "http" => bail!("download for {name} redirected to plain http:// ({next}), which is not allowed"),
                    other => bail!("download for {name} redirected to unsupported scheme {other:?}"),
                }
                let next_host = next.host_str().unwrap_or("");
                let is_test_loopback =
                    cfg!(test) && base.host_str().is_some_and(is_loopback_host) && is_loopback_host(next_host);
                if !same_origin(&next, &base) && !is_allowed_github_download_host(next_host) && !is_test_loopback {
                    bail!("download for {name} redirected to disallowed host {next_host:?}");
                }
                url = next;
                continue;
            }
            let bytes = read_bounded_with_progress(
                response,
                base_url,
                name,
                release.size_bytes,
                self.progress.as_deref(),
                Some(&release.sha256),
            )
            .await?;
            if bytes.len() as u64 != release.size_bytes {
                bail!(
                    "the download of {name} was {} bytes, expected {}",
                    bytes.len(),
                    release.size_bytes
                );
            }
            return Ok(bytes);
        }
        bail!("too many redirects while downloading {name}")
    }

    /// Downloads a GitHub archive zip, restricting redirects to GitHub's HTTPS hosts (or loopback in tests).
    pub async fn download_github_archive(&self, github_base: &str, target: &GitHubTarget) -> Result<Vec<u8>> {
        let base = parse_base(github_base)?;
        let is_test_loopback =
            cfg!(test) && base.scheme() == "http" && base.host_str().is_some_and(is_loopback_host);
        if base.scheme() != "https" && !is_test_loopback {
            bail!("GitHub archive downloads require https://");
        }
        let mut url = base.clone();
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{github_base:?} cannot be used as a base address"))?;
            segs.pop_if_empty();
            for part in target.repo.split('/') {
                segs.push(part);
            }
            segs.push("archive");
            match &target.git_ref {
                GitHubRef::Head => {
                    segs.push("HEAD.zip");
                }
                GitHubRef::Branch(branch) => {
                    segs.push("refs");
                    segs.push("heads");
                    let mut parts = branch.split('/').peekable();
                    while let Some(part) = parts.next() {
                        if parts.peek().is_none() {
                            segs.push(&format!("{part}.zip"));
                        } else {
                            segs.push(part);
                        }
                    }
                }
                GitHubRef::Tag(tag) => {
                    segs.push("refs");
                    segs.push("tags");
                    let mut parts = tag.split('/').peekable();
                    while let Some(part) = parts.next() {
                        if parts.peek().is_none() {
                            segs.push(&format!("{part}.zip"));
                        } else {
                            segs.push(part);
                        }
                    }
                }
            }
        }

        let what = &target.repo;
        let deadline = Instant::now() + Duration::from_secs(30 * 60);
        for _ in 0..=MAX_CLASSIC_REDIRECTS {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("downloading {what} from GitHub timed out");
            }
            let response = self
                .http
                .get(url.clone())
                .header("Accept", "application/zip, application/octet-stream, */*")
                .timeout(remaining)
                .send()
                .await
                .with_context(|| format!("downloading {what} from GitHub"))?;
            if response.status().is_redirection() {
                let Some(loc) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                else {
                    bail!("GitHub returned a redirect without a Location header for {what}");
                };
                let next = url
                    .join(loc)
                    .with_context(|| format!("invalid redirect {loc:?} while downloading {what}"))?;
                let next_host = next.host_str().unwrap_or_default();
                if is_test_loopback {
                    if !same_origin(&next, &base) {
                        bail!("test GitHub download redirected off-origin to {next}");
                    }
                } else {
                    if next.scheme() != "https" {
                        bail!("GitHub download for {what} redirected to non-https URL ({next})");
                    }
                    if !is_allowed_github_download_host(next_host) {
                        bail!("GitHub download for {what} redirected to disallowed host {next_host:?}");
                    }
                }
                url = next;
                continue;
            }
            return read_bounded_with_progress(
                response,
                github_base,
                what,
                MAX_ZIP_BYTES,
                self.progress.as_deref(),
                None,
            )
            .await;
        }
        bail!("too many redirects while downloading {what} from GitHub")
    }

    /// Fetches `{raw_base}/{repo}/refs/heads/{branch}/README.md` (`Ok(None)` on 404).
    pub async fn github_readme_from(&self, raw_base: &str, repo: &str, branch: &str) -> Result<Option<String>> {
        let repo = repo.trim().trim_matches('/');
        if !is_valid_github_repo(repo) {
            return Ok(None);
        }
        let branch = match branch.trim() {
            "" => "main",
            b => b,
        };
        if !is_valid_git_branch(branch) {
            return Ok(None);
        }

        let mut url = parse_base(raw_base)?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("{raw_base:?} cannot be used as a README base URL"))?;
            segs.pop_if_empty();
            for part in repo.split('/') {
                segs.push(part);
            }
            segs.push("refs");
            segs.push("heads");
            for part in branch.split('/') {
                segs.push(part);
            }
            segs.push("README.md");
        }

        let base_origin = url.clone();
        let base_scheme = url.scheme().to_string();
        for _ in 0..=3 {
            let response = self
                .http
                .get(url.clone())
                .timeout(Duration::from_secs(15))
                .send()
                .await
                .with_context(|| format!("could not fetch README.md for {repo}"))?;
            if response.status().is_redirection() {
                let Some(loc) = response.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                    bail!("README redirect for {repo} had no Location header");
                };
                let next = url.join(loc).context("invalid redirect while fetching README.md")?;
                if !next.username().is_empty() || next.password().is_some() {
                    bail!("README redirect for {repo} contained embedded credentials");
                }
                if base_scheme == "https" && next.scheme() != "https" {
                    bail!("refusing insecure redirect while fetching README.md for {repo}");
                }
                let host = next.host_str().unwrap_or("").to_ascii_lowercase();
                let allowed = same_origin(&next, &base_origin)
                    || matches!(host.as_str(), "raw.githubusercontent.com" | "github.com" | "www.github.com");
                if !allowed {
                    bail!("refusing README redirect for {repo} to disallowed host {host:?}");
                }
                url = next;
                continue;
            }
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let body = read_bounded(
                response,
                raw_base,
                "README.md",
                crate::markdown::MAX_README_BYTES as u64,
            )
            .await?;
            let text = String::from_utf8_lossy(&body).into_owned();
            return Ok(if text.trim().is_empty() { None } else { Some(text) });
        }
        bail!("too many redirects while fetching README.md for {repo}")
    }

    /// Fetches an image from an allowed host (validating every redirect hop); attaches `auth_token` only on the initial origin.
    pub async fn fetch_image(
        &self,
        url: &str,
        allowed_hosts: &[String],
        allow_http: bool,
        auth_token: Option<&str>,
    ) -> Result<Vec<u8>> {
        let initial = reqwest::Url::parse(url).context("invalid image URL")?;
        if !crate::markdown::is_safe_image_url(&initial, allowed_hosts, allow_http) {
            bail!("refusing to fetch image from untrusted host or scheme: {initial}");
        }
        let mut current = initial.clone();
        let base_scheme = current.scheme().to_string();
        for _ in 0..=5 {
            let mut req = self.http.get(current.clone()).timeout(Duration::from_secs(15));
            if let Some(tok) = auth_token {
                if same_origin(&current, &initial) && ensure_auth_transport_safe(&current, allow_http).is_ok() {
                    req = req.bearer_auth(tok);
                }
            }
            let response = req
                .send()
                .await
                .with_context(|| format!("could not fetch image {current}"))?;
            if response.status().is_redirection() {
                let Some(loc) = response.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                    bail!("image redirect had no Location header");
                };
                let next = current.join(loc).context("invalid image redirect")?;
                if base_scheme == "https" && next.scheme() != "https" {
                    bail!("refusing insecure redirect while fetching image");
                }
                if !crate::markdown::is_safe_image_url(&next, allowed_hosts, allow_http) {
                    bail!("refusing image redirect to untrusted host: {next}");
                }
                current = next;
                continue;
            }
            return read_bounded(
                response,
                current.host_str().unwrap_or("image host"),
                "README image",
                crate::markdown::MAX_IMAGE_BYTES,
            )
            .await;
        }
        bail!("too many redirects while fetching image")
    }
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
    if url.scheme() == "http"
        && url.host_str().is_some_and(|h| h == "127.0.0.1" || h == "localhost")
    {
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

async fn read_bounded_with_progress(
    response: reqwest::Response,
    base_url: &str,
    what: &str,
    limit: u64,
    progress: Option<&ProgressFn>,
    expected_sha256: Option<&str>,
) -> Result<Vec<u8>> {
    let mut response = response
        .error_for_status()
        .with_context(|| format!("{base_url} refused to send {what}"))?;
    let total = response.content_length();
    if total.is_some_and(|len| len > limit) {
        bail!("{what} from {base_url} is larger than the {} allowed", human_limit(limit));
    }
    let initial_cap = total.unwrap_or(0).min(16 * 1024 * 1024) as usize;
    let mut body = Vec::with_capacity(initial_cap);
    let mut hasher = expected_sha256.map(|_| Sha256::new());
    let started = Instant::now();
    let mut last_report: Option<Instant> = None;
    let report_threshold = total.is_some_and(|t| t >= 64 * 1024);
    if let Some(cb) = progress {
        if report_threshold {
            cb(what, 0, total);
            last_report = Some(started);
        }
    }
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("downloading {what} from {base_url}"))?
    {
        if body.len() as u64 + chunk.len() as u64 > limit {
            bail!("{what} from {base_url} is larger than the {} allowed", human_limit(limit));
        }
        if let Some(h) = hasher.as_mut() {
            h.update(&chunk);
        }
        body.extend_from_slice(&chunk);
        if let Some(cb) = progress {
            let now = Instant::now();
            let should_report = match last_report {
                Some(prev) => now.duration_since(prev) >= Duration::from_millis(90),
                None => body.len() >= 64 * 1024 || now.duration_since(started) >= Duration::from_millis(150),
            };
            if should_report {
                cb(what, body.len() as u64, total);
                last_report = Some(now);
            }
        }
    }
    if let Some(cb) = progress {
        if last_report.is_some() {
            cb(what, body.len() as u64, total.or(Some(body.len() as u64)));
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
    Ok(body)
}

fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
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
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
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
    if s.is_empty() { None } else { Some(s.to_string()) }
}

fn null_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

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
    let env: Envelope = serde_json::from_slice(body)
        .with_context(|| format!("{base_url} sent an unexpected response"))?;
    if !env.status {
        let msg = if env.message.is_empty() { "request rejected" } else { &env.message };
        bail!("{base_url}: {msg}");
    }
    match env.data {
        None | Some(serde_json::Value::Null) => Ok(T::default()),
        Some(data) => serde_json::from_value(data)
            .with_context(|| format!("{base_url} sent an unexpected data payload")),
    }
}

fn normalize_go_time(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.starts_with("0001-01-01") {
        None
    } else {
        Some(s.to_string())
    }
}

fn classic_to_remote(m: ClassicManifest, release: Option<&ClassicRelease>) -> RemoteAddon {
    let display_name = if !m.alias.trim().is_empty() {
        m.alias.trim().to_string()
    } else {
        m.name.replace('_', " ")
    };
    let alias = if display_name != m.name { m.name.clone() } else { String::new() };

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

    let long_description = release
        .map(|r| r.body.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();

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
            release: None,
            description: m.description,
            long_description: long_description.clone(),
            release_notes: (!long_description.is_empty()).then_some(long_description),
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
            sync: Vec::new(),
            data_key: None,
            min_data_release: None,
            data_release: None,
            data_expires_at: None,
            data_signature: None,
            restricted: false,
            signature: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(normalize_url(" localhost:3000/ ").unwrap(), "https://localhost:3000");
        assert_eq!(normalize_url("HTTP://Example.org").unwrap(), "http://example.org");
        assert_eq!(normalize_url("https://a.example/addons/").unwrap(), "https://a.example/addons");
        assert!(normalize_url("ftp://x").is_err());
        assert!(normalize_url("http://me:secret@host").is_err());
        assert!(normalize_url("").is_err());
    }

    async fn start(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{addr}")
    }

    fn addon(size: u64) -> AddonInfo {
        AddonInfo {
            id: "x".into(),
            name: "X".into(),
            version: "1".into(),
            size,
            sha256: hex::encode(Sha256::digest(b"hello")),
            ..AddonInfo::default()
        }
    }

    #[tokio::test]
    async fn refuses_redirects_oversized_bodies_and_odd_ids() {
        use axum::{http::header, response::IntoResponse, routing::get};
        let base = start(
            axum::Router::new()
                .route("/api/addons", get(|| async {
                    axum::Json(serde_json::json!([
                        {"id": "ok", "name": "Ok", "version": "1", "size": 1, "sha256": "00"},
                        {"id": "../evil", "name": "Evil", "version": "1", "size": 1, "sha256": "00"}
                    ]))
                }))
                .route("/api/addons/x/download", get(|| async { vec![b'a'; 100_000] }))
                .route("/moved/api/addons", get(|| async {
                    (axum::http::StatusCode::FOUND, [(header::LOCATION, "http://example.org/")]).into_response()
                })),
        )
        .await;
        let api = Api::new().unwrap();

        let list = api.list(&base).await.unwrap();
        assert_eq!(list.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), vec!["ok"]);

        let err = format!("{:#}", api.list(&format!("{base}/moved")).await.unwrap_err());
        assert!(err.contains("redirect"), "{err}");

        let err = format!("{:#}", api.download(&base, &addon(5)).await.unwrap_err());
        assert!(err.contains("larger than"), "{err}");
        let err = format!("{:#}", api.download(&base, &addon(MAX_ZIP_BYTES + 1)).await.unwrap_err());
        assert!(err.contains("larger than"), "{err}");
    }

    #[tokio::test]
    async fn classic_catalog_list_release_and_redirected_download() {
        use axum::{
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
        };
        let payload = b"classic-zip-bytes".to_vec();
        let sha = hex::encode(Sha256::digest(&payload));
        let size = payload.len() as u64;

        let asset_body = payload.clone();
        let asset_base = start(axum::Router::new().route(
            "/assets/OpenAddon.zip",
            get(move |headers: HeaderMap| {
                let body = asset_body.clone();
                async move {
                    assert!(headers.get("x-client").is_none(), "x-client leaked to asset host");
                    body
                }
            }),
        ))
        .await;

        let redirect_target = format!("{asset_base}/assets/OpenAddon.zip");
        let sha_for_latest = sha.clone();
        let sha_for_rel = sha.clone();
        let base = start(
            axum::Router::new()
                .route(
                    "/addons",
                    get(|| async {
                        axum::Json(serde_json::json!([
                            {
                                "name": "OpenAddon",
                                "alias": "Open Addon",
                                "dependencies": ["CoreLib"],
                                "author": "dev",
                                "description": "Example addon.",
                                "repo": "example/OpenAddon",
                                "branch": "main",
                                "icon": "https://cdn.example.org/openaddon.png",
                                "tags": ["UI"],
                                "keywords": "HUD, overlay, ,HUD",
                                "downloads": 4200,
                                "like_percentage": 96,
                                "votes": 50,
                                "kofi": "devuser",
                                "added_at": "2026-09-21T10:00:00Z",
                                "warning": "Requires CoreLib",
                                "library": false
                            },
                            {
                                "name": "CoreLib",
                                "alias": null,
                                "dependencies": null,
                                "author": null,
                                "description": null,
                                "repo": null,
                                "tags": null,
                                "keywords": ["core", "utils"],
                                "like_percentage": 89.6,
                                "library": true
                            }
                        ]))
                    }),
                )
                .route(
                    "/latest_releases",
                    post(move || {
                        let sha = sha_for_latest.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "status": true,
                                "data": {
                                    "OpenAddon": {
                                        "release": {
                                            "tag_name": "v1.2.0",
                                            "body": "Initial release",
                                            "published_at": "2026-10-01T12:00:00Z",
                                            "tag": { "sha": "A1B2C3D4" },
                                            "sha256": sha,
                                            "size_bytes": size
                                        }
                                    }
                                }
                            }))
                        }
                    }),
                )
                .route(
                    "/addon/OpenAddon/release/latest",
                    get(move || {
                        let sha = sha_for_rel.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "status": true,
                                "data": {
                                    "release": {
                                        "tag_name": "v1.2.0",
                                        "published_at": "2026-10-01T12:00:00Z",
                                        "sha256": sha,
                                        "size_bytes": size
                                    }
                                }
                            }))
                        }
                    }),
                )
                .route(
                    "/addon/OpenAddon/download",
                    get(move || {
                        let loc = redirect_target.clone();
                        async move { (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response() }
                    }),
                ),
        )
        .await;

        let api = Api::new().unwrap();
        assert!(api.probe_classic(&base).await.unwrap());

        let list = api.list_classic(&base).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].info.id, "OpenAddon");
        assert_eq!(list[0].info.name, "Open Addon");
        assert_eq!(list[0].info.version, "v1.2.0");
        assert_eq!(list[0].info.author, "dev");
        assert_eq!(list[0].info.repo, "example/OpenAddon");
        assert_eq!(list[0].info.branch, "main");
        assert_eq!(list[0].info.icon.as_deref(), Some("https://cdn.example.org/openaddon.png"));
        assert_eq!(list[0].info.dependencies, vec!["CoreLib"]);
        assert_eq!(list[0].info.keywords, vec!["hud", "overlay"]);
        assert_eq!(list[0].info.downloads, Some(4200));
        assert_eq!(list[0].info.like_percentage, Some(96));
        assert_eq!(list[0].info.votes, Some(50));
        assert_eq!(list[0].info.kofi.as_deref(), Some("devuser"));
        assert_eq!(list[0].info.added_at.as_deref(), Some("2026-09-21T10:00:00Z"));
        assert_eq!(list[0].info.published_at.as_deref(), Some("2026-10-01T12:00:00Z"));
        assert_eq!(list[0].info.commit.as_deref(), Some("a1b2c3d4"));
        assert_eq!(list[0].info.warning.as_deref(), Some("Requires CoreLib"));
        assert!(!list[0].info.library);
        assert!(list[0].has_release);
        assert_eq!(list[1].info.id, "CoreLib");
        assert_eq!(list[1].info.tags, vec!["library"]);
        assert_eq!(list[1].info.keywords, vec!["core", "utils"]);
        assert_eq!(list[1].info.like_percentage, Some(90));
        assert!(list[1].info.library);
        assert!(!list[1].has_release);

        let rel = api.classic_release(&base, "OpenAddon", "latest").await.unwrap();
        assert_eq!(rel.tag_name, "v1.2.0");
        assert!(api.download_classic(&base, "OpenAddon", &rel, false).await.is_err());
        let got = api.download_classic(&base, "OpenAddon", &rel, true).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn certificate_size_symlink_and_image_host_restrictions() {
        let tmp = tempfile::tempdir().unwrap();
        let huge = tmp.path().join("huge.pem");
        std::fs::write(&huge, vec![b'a'; (MAX_CA_CERT_BYTES + 1) as usize]).unwrap();
        assert!(Api::with_certificate(Some(&huge)).is_err());

        #[cfg(unix)]
        {
            let real = tmp.path().join("real.pem");
            std::fs::write(&real, b"not-a-cert").unwrap();
            let link = tmp.path().join("link.pem");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = Api::with_certificate(Some(&link)).err().unwrap().to_string();
            assert!(err.contains("symlink"), "{err}");
        }

        let api = Api::new().unwrap();
        let err = api
            .fetch_image("https://evil.example/tracker.png", &[], false, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("untrusted host"), "{err}");

        use axum::{
            http::{header, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        let redir_srv = start(
            Router::new().route(
                "/img.png",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://evil.example/track.png")],
                    )
                        .into_response()
                }),
            ),
        )
        .await;
        let err = api
            .fetch_image(&format!("{redir_srv}/img.png"), &["127.0.0.1".into()], true, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("untrusted host"), "{err}");
    }

    #[tokio::test]
    async fn streaming_sha256_progress_and_github_url_parsing() {
        let t = parse_github_url("https://github.com/Plushie/MyAddon.git/", "").unwrap();
        assert_eq!(t.repo, "Plushie/MyAddon");
        assert_eq!(t.repo_name, "MyAddon");
        assert_eq!(t.git_ref, GitHubRef::Head);
        assert_eq!(t.canonical_url(), "https://github.com/Plushie/MyAddon");

        let t = parse_github_url("https://github.com/Plushie/MyAddon/tree/feat/ui", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("feat/ui".into()));
        assert_eq!(t.branch_hint(), "feat/ui");

        let t = parse_github_url("https://github.com/Plushie/MyAddon/releases/tag/v2.1.0", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Tag("v2.1.0".into()));
        assert_eq!(t.version_hint(), Some("v2.1.0"));

        let t = parse_github_url("https://github.com/Plushie/MyAddon/archive/refs/heads/dev.zip", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("dev".into()));

        let t = parse_github_url("Plushie/MyAddon@beta", "").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("beta".into()));

        let t = parse_github_url("Plushie/MyAddon", "release-2").unwrap();
        assert_eq!(t.git_ref, GitHubRef::Branch("release-2".into()));

        for bad in [
            "",
            "http://github.com/Plushie/MyAddon",
            "https://evil.example/Plushie/MyAddon",
            "https://user:pass@github.com/Plushie/MyAddon",
            "https://github.com/Plushie",
            "https://github.com/Plushie/MyAddon/issues/1",
            "https://github.com/Plushie/MyAddon/tree/../etc",
        ] {
            assert!(parse_github_url(bad, "").is_err(), "should reject {bad:?}");
        }

        use axum::{
            http::{header, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        let payload = vec![b'Z'; 96 * 1024];
        let good_sha = hex::encode(Sha256::digest(&payload));
        let mut tampered = payload.clone();
        tampered[2048] ^= 0xff;
        let payload_ok = payload.clone();
        let payload_gh = payload.clone();
        let srv = start(
            Router::new()
                .route("/api/addons/ok/download", get(move || async move { payload_ok.clone() }))
                .route("/api/addons/bad/download", get(move || async move { tampered.clone() }))
                .route(
                    "/Plushie/MyAddon/archive/HEAD.zip",
                    get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/codeload/head.zip")]).into_response() }),
                )
                .route("/codeload/head.zip", get(move || async move { payload_gh.clone() }))
                .route(
                    "/Plushie/BadRedir/archive/HEAD.zip",
                    get(|| async {
                        (
                            StatusCode::FOUND,
                            [(header::LOCATION, "https://evil.example/payload.zip")],
                        )
                            .into_response()
                    }),
                ),
        )
        .await;

        let events = Arc::new(std::sync::Mutex::new(Vec::<(u64, Option<u64>)>::new()));
        let events_cb = events.clone();
        let api = Api::new().unwrap().with_progress(Arc::new(move |_what, done, total| {
            events_cb.lock().unwrap().push((done, total));
        }));

        let ok_info = AddonInfo {
            id: "ok".into(),
            size: payload.len() as u64,
            sha256: good_sha.clone(),
            ..AddonInfo::default()
        };
        let got = api.download_authed(&srv, &ok_info, None, true).await.unwrap();
        assert_eq!(got, payload);
        let recorded = events.lock().unwrap().clone();
        assert!(!recorded.is_empty(), "expected progress callback to fire");
        assert_eq!(recorded.last().unwrap().0, payload.len() as u64);

        let bad_info = AddonInfo {
            id: "bad".into(),
            size: payload.len() as u64,
            sha256: good_sha,
            ..AddonInfo::default()
        };
        let err = api.download_authed(&srv, &bad_info, None, true).await.unwrap_err().to_string();
        assert!(err.contains("checksum"), "{err}");

        let target = parse_github_url("https://github.com/Plushie/MyAddon", "").unwrap();
        let gh_bytes = api.download_github_archive(&srv, &target).await.unwrap();
        assert_eq!(gh_bytes, payload);

        let evil_target = parse_github_url("https://github.com/Plushie/BadRedir", "").unwrap();
        let err = api
            .download_github_archive(&srv, &evil_target)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("off-origin"), "{err}");

        assert_eq!(
            parse_github_release_repo("https://github.com/plushie-aa/add-on-me").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert_eq!(
            parse_github_release_repo("https://www.github.com/plushie-aa/add-on-me.git/").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert_eq!(
            parse_github_release_repo("https://github.com/plushie-aa/add-on-me/releases").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert_eq!(
            parse_github_release_repo("https://github.com/plushie-aa/add-on-me/releases/latest").as_deref(),
            Some("plushie-aa/add-on-me")
        );
        assert!(parse_github_release_repo("http://github.com/plushie-aa/add-on-me").is_none());
        assert!(parse_github_release_repo("https://user:pass@github.com/plushie-aa/add-on-me").is_none());
        assert!(parse_github_release_repo("https://github.com/plushie-aa/add-on-me/issues").is_none());
        assert!(parse_github_release_repo("https://addons.example.org/owner/repo").is_none());
        assert_eq!(
            github_client_asset_name("windows-x86_64"),
            "add-on-me-windows-x86_64.exe"
        );
        assert_eq!(github_client_asset_name("linux-x86_64"), "add-on-me-linux-x86_64");
    }

    #[tokio::test]
    async fn conditional_etag_304_caching_and_retry_after_backoff() {
        use axum::{
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::{get, post},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let addons_200 = Arc::new(AtomicUsize::new(0));
        let addons_304 = Arc::new(AtomicUsize::new(0));
        let a200 = addons_200.clone();
        let a304 = addons_304.clone();

        let gh_304 = Arc::new(AtomicUsize::new(0));
        let g304 = gh_304.clone();

        let rate_srv = start(axum::Router::new().route(
            "/addons",
            get(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, "90")],
                    "slow down",
                )
                    .into_response()
            }),
        ))
        .await;

        let srv = start(
            axum::Router::new()
                .route(
                    "/addons",
                    get(move |headers: HeaderMap| {
                        let a200 = a200.clone();
                        let a304 = a304.clone();
                        async move {
                            if headers
                                .get(header::IF_NONE_MATCH)
                                .and_then(|v| v.to_str().ok())
                                == Some("\"cat-v1\"")
                            {
                                a304.fetch_add(1, Ordering::SeqCst);
                                return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"cat-v1\"")]).into_response();
                            }
                            a200.fetch_add(1, Ordering::SeqCst);
                            (
                                [(header::ETAG, "\"cat-v1\"")],
                                axum::Json(serde_json::json!([
                                    { "name": "CachedAddon", "author": "dev" }
                                ])),
                            )
                                .into_response()
                        }
                    }),
                )
                .route(
                    "/latest_releases",
                    post(|| async { axum::Json(serde_json::json!({ "status": true, "data": {} })) }),
                )
                .route(
                    "/owner/repo/releases/latest/download/client-release.json",
                    get(move |headers: HeaderMap| {
                        let g304 = g304.clone();
                        async move {
                            if headers
                                .get(header::IF_NONE_MATCH)
                                .and_then(|v| v.to_str().ok())
                                == Some("\"rel-v1\"")
                            {
                                g304.fetch_add(1, Ordering::SeqCst);
                                return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"rel-v1\"")]).into_response();
                            }
                            let rel = ClientRelease {
                                version: "0.2.0".into(),
                                release: 2,
                                notes: String::new(),
                                expires_at: None,
                                targets: vec![],
                                signature: None,
                            };
                            ([(header::ETAG, "\"rel-v1\"")], axum::Json(rel)).into_response()
                        }
                    }),
                ),
        )
        .await;

        let api = Api::new().unwrap();
        let first = api.list_classic(&srv).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].info.id, "CachedAddon");
        let second = api.list_classic(&srv).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(addons_200.load(Ordering::SeqCst), 1);
        assert_eq!(addons_304.load(Ordering::SeqCst), 1);

        let r1 = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
        let r2 = api.github_client_release(&srv, "owner/repo").await.unwrap().unwrap();
        assert_eq!(r1.version, "0.2.0");
        assert_eq!(r2.version, "0.2.0");
        assert_eq!(gh_304.load(Ordering::SeqCst), 1);

        assert!(api.backoff_remaining(&rate_srv).is_none());
        let err = api.list_classic(&rate_srv).await.unwrap_err().to_string();
        assert!(err.contains("429"), "{err}");
        let rem = api.backoff_remaining(&rate_srv).expect("expected origin backoff");
        assert!(rem.as_secs() >= 80 && rem.as_secs() <= 90, "{rem:?}");
    }

    #[tokio::test]
    async fn github_releases_fetches_filters_drafts_and_caches_etag() {
        use axum::{
            http::{header, HeaderMap, StatusCode},
            response::IntoResponse,
            routing::get,
            Router,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits_304 = Arc::new(AtomicUsize::new(0));
        let h304 = hits_304.clone();
        let srv = start(Router::new().route(
            "/repos/owner/repo/releases",
            get(move |headers: HeaderMap| {
                let h304 = h304.clone();
                async move {
                    if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some("\"chg-v1\"") {
                        h304.fetch_add(1, Ordering::SeqCst);
                        return (StatusCode::NOT_MODIFIED, [(header::ETAG, "\"chg-v1\"")]).into_response();
                    }
                    (
                        [(header::ETAG, "\"chg-v1\"")],
                        axum::Json(serde_json::json!([
                            {
                                "tag_name": "v0.2.0",
                                "name": "v0.2.0",
                                "body": "## Added\n- Changelog tab",
                                "html_url": "https://github.com/owner/repo/releases/tag/v0.2.0",
                                "published_at": "2026-12-05T02:00:00Z",
                                "draft": false,
                                "prerelease": false
                            },
                            {
                                "tag_name": "v0.3.0-draft",
                                "name": "Draft",
                                "body": "secret",
                                "html_url": "https://github.com/owner/repo/releases/tag/v0.3.0-draft",
                                "published_at": "2026-12-05T03:00:00Z",
                                "draft": true,
                                "prerelease": false
                            }
                        ])),
                    )
                        .into_response()
                }
            }),
        ))
        .await;

        let api = Api::new().unwrap();
        let first = api.github_releases(&srv, "owner/repo").await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].tag, "v0.2.0");
        assert_eq!(first[0].date, "2026-12-05");
        assert!(first[0].body.contains("Changelog tab"));

        let second = api.github_releases(&srv, "owner/repo").await.unwrap();
        assert_eq!(second, first);
        assert_eq!(hits_304.load(Ordering::SeqCst), 1);
    }
}
