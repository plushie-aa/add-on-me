//! Optional Discord OAuth2 (PKCE) authentication and Bot-backed role gating with stateless HMAC sessions.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use addon_shared::{
    is_loopback_host, is_valid_discord_snowflake, AuthInfo, AuthUser, DiscordPollRequest, DiscordPollResponse,
    DiscordStartRequest, DiscordStartResponse, AUTH_DISCORD_CALLBACK_PATH,
};
use anyhow::{bail, Context};
use axum::http::{HeaderMap, StatusCode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use zeroize::Zeroize;

use crate::zeroize_bytes;

const MAX_PENDING_LOGINS: usize = 512;
const MAX_PENDING_LOGINS_PER_IP: usize = 8;
const PENDING_LOGIN_TTL: Duration = Duration::from_secs(300);
const MAX_MEMBER_CACHE: usize = 10_000;
const MAX_RATE_LIMIT_KEYS: usize = 10_000;
const AUTH_RATE_WINDOW: Duration = Duration::from_secs(60);
const AUTH_RATE_MAX_HITS: usize = 60;
const AUTH_PER_IP_RATE_MAX_HITS: usize = 15;
const AUTH_GLOBAL_BACKSTOP_MAX_HITS: usize = 300;
const POLL_RATE_MAX_HITS_PER_LOGIN: usize = 45;
const POLL_PER_IP_RATE_MAX_HITS: usize = 60;
const SESSION_TOKEN_PREFIX: &str = "aom1.";

/// Configuration for Discord OAuth2 and Bot role checks.
#[derive(Clone)]
pub struct DiscordAuthConfig {
    pub guild_id: String,
    /// Server-wide role IDs (user must hold at least one when non-empty).
    pub required_roles: Vec<String>,
    pub require_auth_all: bool,
    /// Also gate `/api/client/*` (default false so signed-out clients get updates).
    pub auth_client_updates: bool,
    pub client_id: String,
    pub client_secret: String,
    pub bot_token: String,
    /// HMAC key (>= 32 bytes) for stateless bearer tokens.
    pub session_secret: Vec<u8>,
    /// Canonical external HTTPS base URL for OAuth2 `redirect_uri` (never trust `Host`).
    pub public_url: String,
    pub role_cache_ttl: Duration,
    /// Stale-cache grace window when Discord's API is unreachable.
    pub outage_grace_ttl: Duration,
    pub session_ttl: Duration,
    pub discord_api_base: String,
    pub discord_authorize_base: String,
}

impl std::fmt::Debug for DiscordAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiscordAuthConfig")
            .field("guild_id", &self.guild_id)
            .field("required_roles", &self.required_roles)
            .field("require_auth_all", &self.require_auth_all)
            .field("auth_client_updates", &self.auth_client_updates)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("bot_token", &"[REDACTED]")
            .field("session_secret_len", &self.session_secret.len())
            .field("public_url", &self.public_url)
            .finish()
    }
}

impl Drop for DiscordAuthConfig {
    fn drop(&mut self) {
        self.session_secret.zeroize();
        self.client_secret.zeroize();
        self.bot_token.zeroize();
    }
}

impl DiscordAuthConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if !is_valid_discord_snowflake(&self.guild_id) {
            bail!(
                "discord guild_id {:?} must be a 15-22 digit Discord snowflake",
                self.guild_id
            );
        }
        for r in &self.required_roles {
            if !is_valid_discord_snowflake(r) {
                bail!("discord role ID {r:?} must be a 15-22 digit Discord snowflake");
            }
        }
        if self.client_id.trim().is_empty() {
            bail!("DISCORD_CLIENT_ID must not be empty");
        }
        if self.client_secret.trim().is_empty() {
            bail!("DISCORD_CLIENT_SECRET must not be empty");
        }
        if self.bot_token.trim().is_empty() {
            bail!("DISCORD_BOT_TOKEN must not be empty");
        }
        if self.session_secret.len() < 32 {
            bail!("AUTH_SESSION_SECRET must be at least 32 bytes long");
        }
        let pub_url = self.public_url.trim().trim_end_matches('/');
        let parsed = reqwest::Url::parse(pub_url)
            .with_context(|| format!("ADDON_PUBLIC_URL ({pub_url:?}) is not a valid URL"))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            bail!("ADDON_PUBLIC_URL must not contain embedded credentials");
        }
        let is_https = parsed.scheme() == "https" && parsed.host_str().is_some();
        let is_loopback_http = parsed.scheme() == "http" && parsed.host_str().is_some_and(is_loopback_host);
        if !is_https && !is_loopback_http {
            bail!(
                "ADDON_PUBLIC_URL ({pub_url:?}) must use https:// (plain http:// is only allowed on loopback hosts for local testing)"
            );
        }
        Ok(())
    }

    pub fn redirect_uri(&self) -> String {
        format!(
            "{}{}",
            self.public_url.trim().trim_end_matches('/'),
            AUTH_DISCORD_CALLBACK_PATH
        )
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AccessPolicy {
    pub require_auth: bool,
    pub require_roles: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedMember {
    pub user: AuthUser,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthFailure {
    Unauthorized(&'static str),
    Forbidden(&'static str),
    Unavailable(&'static str),
}

impl AuthFailure {
    pub fn status(&self) -> StatusCode {
        match self {
            AuthFailure::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            AuthFailure::Forbidden(_) => StatusCode::FORBIDDEN,
            AuthFailure::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            AuthFailure::Unauthorized(m) | AuthFailure::Forbidden(m) | AuthFailure::Unavailable(m) => m,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct SessionClaims {
    sub: String,
    usr: String,
    #[serde(default)]
    gid: String,
    iat: u64,
    exp: u64,
}

#[derive(Clone)]
struct CachedMember {
    in_guild: bool,
    roles: Vec<String>,
    fetched_at: Instant,
}

enum LoginOutcome {
    Pending,
    Completed { token: String, user: AuthUser },
    Failed(String),
}

struct PendingLogin {
    state: String,
    state_consumed: bool,
    code_challenge: String,
    client_ip: Option<IpAddr>,
    created_at: Instant,
    outcome: LoginOutcome,
}

/// Single IP address or CIDR subnet trusted to supply `X-Forwarded-For` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustedProxyNet {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl TrustedProxyNet {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::V4 {
                net: u32::from(v4),
                prefix: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                net: u128::from(v6),
                prefix: 128,
            },
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
                (u32::from(v4) & mask) == net
            }
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                (u128::from(v6) & mask) == net
            }
            _ => false,
        }
    }
}

impl From<IpAddr> for TrustedProxyNet {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl fmt::Display for TrustedProxyNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { net, prefix } => {
                let ip = Ipv4Addr::from(net);
                if prefix == 32 {
                    write!(f, "{ip}")
                } else {
                    write!(f, "{ip}/{prefix}")
                }
            }
            Self::V6 { net, prefix } => {
                let ip = Ipv6Addr::from(net);
                if prefix == 128 {
                    write!(f, "{ip}")
                } else {
                    write!(f, "{ip}/{prefix}")
                }
            }
        }
    }
}

impl FromStr for TrustedProxyNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid IP address {ip_part:?} in CIDR {trimmed:?}"))?;
            let prefix: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid prefix length {prefix_part:?} in CIDR {trimmed:?}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 CIDR prefix /{prefix} must be 0..=32"));
                    }
                    let mask = if prefix == 0 { 0u32 } else { u32::MAX << (32 - prefix) };
                    Ok(Self::V4 {
                        net: u32::from(v4) & mask,
                        prefix,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 CIDR prefix /{prefix} must be 0..=128"));
                    }
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        if prefix >= 96 {
                            let v4_prefix = prefix - 96;
                            let mask = if v4_prefix == 0 {
                                0u32
                            } else {
                                u32::MAX << (32 - v4_prefix)
                            };
                            return Ok(Self::V4 {
                                net: u32::from(v4) & mask,
                                prefix: v4_prefix,
                            });
                        }
                    }
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    Ok(Self::V6 {
                        net: u128::from(v6) & mask,
                        prefix,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("invalid IP address or CIDR {trimmed:?}"))?;
            Ok(Self::from_ip(ip))
        }
    }
}

pub struct DiscordAuth {
    config: DiscordAuthConfig,
    /// Precomputed HMAC-SHA256 inner/outer hash states for fast per-request session verification.
    hmac_inner_init: Sha256,
    hmac_outer_init: Sha256,
    /// When `Some`, local development auth bypasses Discord OAuth/Bot APIs (strictly loopback + `--dev-http`).
    dev_member: Option<VerifiedMember>,
    trusted_proxies: Vec<TrustedProxyNet>,
    http: reqwest::Client,
    members: std::sync::RwLock<HashMap<String, CachedMember>>,
    /// Coalesces concurrent Bot API lookups per user after TTL expiry.
    member_locks: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Honors Discord 429 Retry-After backoff before falling back to grace cache.
    discord_backoff_until: Mutex<Option<Instant>>,
    pending: Mutex<HashMap<String, PendingLogin>>,
    rate_limits: Mutex<HashMap<String, (Instant, usize)>>,
    guild_roles: Mutex<Option<(Instant, Vec<addon_shared::publish::GuildRoleInfo>)>>,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    discord_429_total: AtomicU64,
}

impl DiscordAuth {
    pub fn new(config: DiscordAuthConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(30))
            .user_agent(concat!("addon-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("initializing Discord HTTP client")?;
        let (hmac_inner_init, hmac_outer_init) = precompute_hmac_sha256_states(&config.session_secret);
        Ok(DiscordAuth {
            config,
            hmac_inner_init,
            hmac_outer_init,
            dev_member: None,
            trusted_proxies: Vec::new(),
            http,
            members: std::sync::RwLock::default(),
            member_locks: tokio::sync::Mutex::default(),
            discord_backoff_until: Mutex::default(),
            pending: Mutex::default(),
            rate_limits: Mutex::default(),
            guild_roles: Mutex::default(),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            discord_429_total: AtomicU64::new(0),
        })
    }

    /// Creates a development-only local auth provider that authenticates every request as `user` with `roles`
    /// without contacting Discord. Callers MUST restrict this to loopback `--dev-http` listeners.
    pub fn new_dev(user: AuthUser, roles: Vec<String>) -> anyhow::Result<Self> {
        if !is_valid_discord_snowflake(&user.id) {
            bail!("dev user ID {:?} must be a 15-22 digit numeric ID", user.id);
        }
        let username = sanitize_username(&user.username);
        if username.is_empty() {
            bail!("dev username must not be empty");
        }
        for r in &roles {
            if !is_valid_discord_snowflake(r) {
                bail!("dev role ID {r:?} must be a 15-22 digit numeric ID");
            }
        }
        let mut session_secret = vec![0u8; 32];
        getrandom::fill(&mut session_secret).map_err(|e| anyhow::anyhow!("CSPRNG error: {e}"))?;
        let cfg = DiscordAuthConfig {
            guild_id: "000000000000000001".into(),
            required_roles: Vec::new(),
            require_auth_all: false,
            auth_client_updates: false,
            client_id: "dev".into(),
            client_secret: "dev".into(),
            bot_token: "dev".into(),
            session_secret,
            public_url: "http://127.0.0.1:3000".into(),
            role_cache_ttl: Duration::from_secs(300),
            outage_grace_ttl: Duration::from_secs(3600),
            session_ttl: Duration::from_secs(30 * 86_400),
            discord_api_base: "http://127.0.0.1:1".into(),
            discord_authorize_base: "http://127.0.0.1:1".into(),
        };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .pool_max_idle_per_host(2)
            .pool_idle_timeout(Duration::from_secs(30))
            .build()
            .context("initializing HTTP client")?;
        let (hmac_inner_init, hmac_outer_init) = precompute_hmac_sha256_states(&cfg.session_secret);
        Ok(DiscordAuth {
            config: cfg,
            hmac_inner_init,
            hmac_outer_init,
            dev_member: Some(VerifiedMember {
                user: AuthUser { id: user.id, username },
                roles,
            }),
            trusted_proxies: Vec::new(),
            http,
            members: std::sync::RwLock::default(),
            member_locks: tokio::sync::Mutex::default(),
            discord_backoff_until: Mutex::default(),
            pending: Mutex::default(),
            rate_limits: Mutex::default(),
            guild_roles: Mutex::default(),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            discord_429_total: AtomicU64::new(0),
        })
    }

    /// Periodically prunes expired member/login/rate-limit caches and shrinks oversized hash maps.
    pub async fn sweep_idle_memory(&self) {
        let now = Instant::now();
        let member_max_age = self.config.role_cache_ttl.saturating_add(self.config.outage_grace_ttl);
        {
            let mut members = self.members.write().unwrap();
            members.retain(|_, m| now.duration_since(m.fetched_at) < member_max_age);
            if members.capacity() > 64 && members.len() * 4 < members.capacity() {
                members.shrink_to(64);
            }
        }
        {
            let mut locks = self.member_locks.lock().await;
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            if locks.capacity() > 64 && locks.len() * 4 < locks.capacity() {
                locks.shrink_to(64);
            }
        }
        {
            let mut pending = self.pending.lock().unwrap();
            pending.retain(|_, p| now.duration_since(p.created_at) < PENDING_LOGIN_TTL);
            if pending.capacity() > 64 && pending.len() * 4 < pending.capacity() {
                pending.shrink_to(64);
            }
        }
        {
            let mut rl = self.rate_limits.lock().unwrap();
            rl.retain(|_, (started, _)| now.duration_since(*started) < AUTH_RATE_WINDOW);
            if rl.capacity() > 64 && rl.len() * 4 < rl.capacity() {
                rl.shrink_to(64);
            }
        }
    }

    pub fn dev_member(&self) -> Option<&VerifiedMember> {
        self.dev_member.as_ref()
    }

    /// Best-effort cached fetch of Discord guild roles (`GET /guilds/{id}/roles`) for reviewer UI pickers.
    /// Returns an empty list in `--dev-auth` mode or if the Discord API is temporarily unavailable.
    pub async fn list_guild_roles(&self) -> Vec<addon_shared::publish::GuildRoleInfo> {
        if self.dev_member.is_some() {
            return Vec::new();
        }
        let ttl = self.config.role_cache_ttl.max(Duration::from_secs(60));
        if let Some((fetched_at, roles)) = self.guild_roles.lock().unwrap().as_ref() {
            if fetched_at.elapsed() < ttl {
                return roles.clone();
            }
        }
        if let Some(until) = *self.discord_backoff_until.lock().unwrap() {
            if Instant::now() < until {
                return self
                    .guild_roles
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|(_, r)| r.clone())
                    .unwrap_or_default();
            }
        }
        let url = format!(
            "{}/guilds/{}/roles",
            self.config.discord_api_base.trim_end_matches('/'),
            self.config.guild_id
        );
        #[derive(Deserialize)]
        struct DiscordGuildRole {
            id: String,
            name: String,
            #[serde(default)]
            position: i32,
        }
        if let Some(until) = *self.discord_backoff_until.lock().unwrap() {
            if Instant::now() < until {
                return self
                    .guild_roles
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|(_, r)| r.clone())
                    .unwrap_or_default();
            }
        }
        let Ok(res) = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, format!("Bot {}", self.config.bot_token))
            .send()
            .await
        else {
            return self
                .guild_roles
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, r)| r.clone())
                .unwrap_or_default();
        };
        if res.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            self.discord_429_total.fetch_add(1, Ordering::Relaxed);
            let secs = res
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|s| s.is_finite() && *s > 0.0)
                .map(|s| s.clamp(1.0, 60.0))
                .unwrap_or(5.0);
            *self.discord_backoff_until.lock().unwrap() = Some(Instant::now() + Duration::from_secs_f64(secs));
            return self
                .guild_roles
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, r)| r.clone())
                .unwrap_or_default();
        }
        if !res.status().is_success() {
            return self
                .guild_roles
                .lock()
                .unwrap()
                .as_ref()
                .map(|(_, r)| r.clone())
                .unwrap_or_default();
        }
        if res.content_length().is_some_and(|n| n > 2 * 1024 * 1024) {
            return Vec::new();
        }
        let Ok(mut parsed) = res.json::<Vec<DiscordGuildRole>>().await else {
            return Vec::new();
        };
        // Skip @everyone (whose role ID equals the guild ID) and managed/empty names; sort highest position first.
        parsed
            .retain(|r| r.id != self.config.guild_id && is_valid_discord_snowflake(&r.id) && !r.name.trim().is_empty());
        parsed.sort_by(|a, b| b.position.cmp(&a.position).then_with(|| a.name.cmp(&b.name)));
        let roles: Vec<addon_shared::publish::GuildRoleInfo> = parsed
            .into_iter()
            .take(250)
            .map(|r| addon_shared::publish::GuildRoleInfo {
                id: r.id,
                name: sanitize_username(&r.name),
            })
            .filter(|r| !r.name.is_empty())
            .collect();
        *self.guild_roles.lock().unwrap() = Some((Instant::now(), roles.clone()));
        roles
    }

    pub fn metrics_snapshot(&self) -> crate::metrics::AuthMetricsSnapshot {
        let cached_members = self.members.read().unwrap().len() as u64;
        let backoff_remaining_secs = self
            .discord_backoff_until
            .lock()
            .unwrap()
            .and_then(|until| until.checked_duration_since(Instant::now()))
            .map_or(0, |d| d.as_secs());
        crate::metrics::AuthMetricsSnapshot {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            cached_members,
            discord_429_total: self.discord_429_total.load(Ordering::Relaxed),
            backoff_remaining_secs,
        }
    }

    pub fn with_trusted_proxies<I, T>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<TrustedProxyNet>,
    {
        self.trusted_proxies = proxies.into_iter().map(Into::into).collect();
        self
    }

    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|net| net.contains(ip))
    }

    /// Resolves the client IP, honoring `X-Forwarded-For` ONLY when the direct TCP peer matches a configured trusted proxy IP or CIDR.
    pub fn resolve_client_ip(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        let peer_ip = peer?.to_canonical();
        if self.trusted_proxies.is_empty() || !self.is_trusted_proxy(peer_ip) {
            return Some(peer_ip);
        }
        let values: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        for xff in values.into_iter().rev() {
            for part in xff.rsplit(',') {
                let Ok(ip) = part.trim().parse::<IpAddr>() else {
                    // Fail closed on malformed/forged X-Forwarded-For tokens instead of skipping to attacker-controlled values.
                    return Some(peer_ip);
                };
                let canon = ip.to_canonical();
                if !self.is_trusted_proxy(canon) {
                    return Some(canon);
                }
            }
        }
        Some(peer_ip)
    }

    pub fn config(&self) -> &DiscordAuthConfig {
        &self.config
    }

    pub fn check_rate_limit(&self, bucket: &str) -> Result<(), StatusCode> {
        self.check_rate_limit_with(bucket, AUTH_RATE_MAX_HITS)
    }

    pub fn check_ip_rate_limit(&self, scope: &str, ip: Option<IpAddr>) -> Result<(), StatusCode> {
        if let Some(ip) = ip {
            self.check_rate_limit_with(&format!("{scope}:{ip}"), AUTH_PER_IP_RATE_MAX_HITS)?;
            self.check_rate_limit_with(&format!("{scope}:global"), AUTH_GLOBAL_BACKSTOP_MAX_HITS)
        } else {
            self.check_rate_limit(scope)
        }
    }

    pub fn check_poll_rate_limit(&self, login_id: &str) -> Result<(), StatusCode> {
        // Only allocate a per-login bucket for syntactically valid login IDs.
        let key = if login_id.len() == 64 && login_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            format!("poll:{login_id}")
        } else {
            "poll:invalid".into()
        };
        self.check_rate_limit_with(&key, POLL_RATE_MAX_HITS_PER_LOGIN)
    }

    pub fn check_poll_rate_limit_for_ip(&self, login_id: &str, ip: Option<IpAddr>) -> Result<(), StatusCode> {
        if let Some(ip) = ip {
            self.check_rate_limit_with(&format!("poll-ip:{ip}"), POLL_PER_IP_RATE_MAX_HITS)?;
            self.check_rate_limit_with("poll:global", AUTH_GLOBAL_BACKSTOP_MAX_HITS)?;
        }
        self.check_poll_rate_limit(login_id)
    }

    fn check_rate_limit_with(&self, bucket: &str, max_hits: usize) -> Result<(), StatusCode> {
        let mut map = self.rate_limits.lock().unwrap();
        let now = Instant::now();
        if map.len() >= MAX_RATE_LIMIT_KEYS && !map.contains_key(bucket) {
            map.retain(|_, (started, _)| now.duration_since(*started) < AUTH_RATE_WINDOW);
            if map.len() >= MAX_RATE_LIMIT_KEYS {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
        }
        let entry = map.entry(bucket.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= AUTH_RATE_WINDOW {
            *entry = (now, 1);
            return Ok(());
        }
        if entry.1 >= max_hits {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        entry.1 += 1;
        Ok(())
    }

    pub fn start_login(&self, req: DiscordStartRequest) -> Result<DiscordStartResponse, (StatusCode, &'static str)> {
        self.start_login_for_ip(req, None)
    }

    pub fn start_login_for_ip(
        &self,
        req: DiscordStartRequest,
        client_ip: Option<IpAddr>,
    ) -> Result<DiscordStartResponse, (StatusCode, &'static str)> {
        if !is_valid_pkce_token(&req.code_challenge) {
            return Err((StatusCode::BAD_REQUEST, "invalid PKCE code_challenge"));
        }
        let login_id = random_hex_32().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "rng error"))?;
        let state = random_hex_32().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "rng error"))?;

        let mut pending = self.pending.lock().unwrap();
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created_at) < PENDING_LOGIN_TTL);
        if let Some(ip) = client_ip {
            let ip_count = pending.values().filter(|p| p.client_ip == Some(ip)).count();
            if ip_count >= MAX_PENDING_LOGINS_PER_IP {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "too many pending logins from your address; try again shortly",
                ));
            }
        }
        if pending.len() >= MAX_PENDING_LOGINS {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "too many pending logins; try again shortly",
            ));
        }

        let auth_url = format!(
            "{}?client_id={}&response_type=code&redirect_uri={}&scope=identify&state={}",
            self.config.discord_authorize_base.trim_end_matches('?'),
            url_encode(&self.config.client_id),
            url_encode(&self.config.redirect_uri()),
            url_encode(&state),
        );
        pending.insert(
            login_id.clone(),
            PendingLogin {
                state,
                state_consumed: false,
                code_challenge: req.code_challenge,
                client_ip,
                created_at: now,
                outcome: LoginOutcome::Pending,
            },
        );
        Ok(DiscordStartResponse { login_id, auth_url })
    }

    pub async fn handle_callback(
        &self,
        code: Option<&str>,
        state: Option<&str>,
        error: Option<&str>,
    ) -> (StatusCode, String) {
        let Some(state) = state.filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {
            return (
                StatusCode::BAD_REQUEST,
                callback_html(false, "Invalid or missing OAuth state."),
            );
        };

        // Constant-time lookup and single-use consumption of `state`.
        let login_id = {
            let mut pending = self.pending.lock().unwrap();
            let now = Instant::now();
            pending.retain(|_, p| now.duration_since(p.created_at) < PENDING_LOGIN_TTL);
            let mut found = None;
            for (id, entry) in pending.iter_mut() {
                if !entry.state_consumed && ct_eq(entry.state.as_bytes(), state.as_bytes()) {
                    entry.state_consumed = true;
                    found = Some(id.clone());
                    break;
                }
            }
            found
        };
        let Some(login_id) = login_id else {
            return (
                StatusCode::BAD_REQUEST,
                callback_html(
                    false,
                    "Login session expired or was already used. Start again from add on me.",
                ),
            );
        };

        if let Some(err) = error {
            let msg = if err == "access_denied" {
                "Discord sign-in was cancelled."
            } else {
                "Discord returned an authentication error."
            };
            self.set_login_outcome(&login_id, LoginOutcome::Failed(msg.into()));
            return (StatusCode::OK, callback_html(false, msg));
        }

        let Some(code) = code.filter(|c| !c.is_empty() && c.len() <= 512) else {
            self.set_login_outcome(
                &login_id,
                LoginOutcome::Failed("Missing Discord authorization code.".into()),
            );
            return (
                StatusCode::BAD_REQUEST,
                callback_html(false, "Missing Discord authorization code."),
            );
        };

        match self.complete_oauth_exchange(code).await {
            Ok((token, user)) => {
                let msg = format!(
                    "Signed in as {}. You can close this tab and return to add on me.",
                    user.username
                );
                self.set_login_outcome(&login_id, LoginOutcome::Completed { token, user });
                (StatusCode::OK, callback_html(true, &msg))
            }
            Err(why) => {
                self.set_login_outcome(&login_id, LoginOutcome::Failed(why.clone()));
                (StatusCode::FORBIDDEN, callback_html(false, &why))
            }
        }
    }

    fn set_login_outcome(&self, login_id: &str, outcome: LoginOutcome) {
        if let Some(entry) = self.pending.lock().unwrap().get_mut(login_id) {
            entry.outcome = outcome;
        }
    }

    async fn complete_oauth_exchange(&self, code: &str) -> Result<(String, AuthUser), String> {
        #[derive(Deserialize)]
        struct TokenResp {
            access_token: String,
        }
        #[derive(Deserialize)]
        struct DiscordMe {
            id: String,
            username: String,
            global_name: Option<String>,
        }

        let token_url = format!("{}/oauth2/token", self.config.discord_api_base.trim_end_matches('/'));
        let redirect_uri = self.config.redirect_uri();
        let mut form_body = [
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri.as_str()),
        ]
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
        let token_req = self
            .http
            .post(&token_url)
            .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form_body.as_bytes().to_vec());
        form_body.zeroize();
        drop(form_body);
        let token_res = token_req
            .send()
            .await
            .map_err(|_| "Could not reach Discord to verify your sign-in.".to_string())?;
        if !token_res.status().is_success() {
            return Err("Discord rejected the authorization code. Please try signing in again.".into());
        }
        let mut token_body: TokenResp = token_res
            .json()
            .await
            .map_err(|_| "Unexpected response from Discord token endpoint.".to_string())?;

        let me_url = format!("{}/users/@me", self.config.discord_api_base.trim_end_matches('/'));
        let me_req = self.http.get(&me_url).bearer_auth(&token_body.access_token);
        // Zeroize Discord access token immediately; never persist it.
        token_body.access_token.zeroize();
        drop(token_body);
        let me_res = me_req
            .send()
            .await
            .map_err(|_| "Could not fetch your Discord profile.".to_string())?;

        if !me_res.status().is_success() {
            return Err("Discord rejected the profile lookup.".into());
        }
        let me: DiscordMe = me_res
            .json()
            .await
            .map_err(|_| "Unexpected Discord profile response.".to_string())?;
        if !is_valid_discord_snowflake(&me.id) {
            return Err("Discord returned an invalid user ID.".into());
        }
        let display = me.global_name.filter(|s| !s.trim().is_empty()).unwrap_or(me.username);
        let user = AuthUser {
            id: me.id.clone(),
            username: sanitize_username(&display),
        };

        let roles = match self.fetch_guild_member_live(&user.id).await {
            Ok(Some(roles)) => roles,
            Ok(None) => return Err("Your Discord account is not a member of the required server.".into()),
            Err(_) => return Err("Could not verify your Discord server membership right now.".into()),
        };
        if !self.config.required_roles.is_empty() && !roles.iter().any(|r| self.config.required_roles.contains(r)) {
            return Err("Your Discord account does not have a required role on this server.".into());
        }

        let token = self.sign_session_token(&user);
        Ok((token, user))
    }

    pub fn poll_login(&self, req: DiscordPollRequest) -> Result<DiscordPollResponse, (StatusCode, &'static str)> {
        if req.login_id.len() != 64 || !req.login_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((StatusCode::BAD_REQUEST, "invalid login_id"));
        }
        if !is_valid_pkce_token(&req.code_verifier) {
            return Err((StatusCode::BAD_REQUEST, "invalid code_verifier"));
        }
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(req.code_verifier.as_bytes()));

        let mut pending = self.pending.lock().unwrap();
        let now = Instant::now();
        pending.retain(|_, p| now.duration_since(p.created_at) < PENDING_LOGIN_TTL);

        let Some(entry) = pending.get(&req.login_id) else {
            return Err((StatusCode::NOT_FOUND, "login session expired or unknown"));
        };
        if !ct_eq(entry.code_challenge.as_bytes(), computed.as_bytes()) {
            return Err((StatusCode::UNAUTHORIZED, "PKCE verification failed"));
        }
        match &entry.outcome {
            LoginOutcome::Pending => Ok(DiscordPollResponse {
                status: "pending".into(),
                token: None,
                user: None,
                message: None,
            }),
            LoginOutcome::Completed { .. } | LoginOutcome::Failed(_) => {
                // Single-use claim: remove immediately on terminal state.
                let removed = pending.remove(&req.login_id).unwrap();
                match removed.outcome {
                    LoginOutcome::Completed { token, user } => Ok(DiscordPollResponse {
                        status: "ok".into(),
                        token: Some(token),
                        user: Some(user),
                        message: None,
                    }),
                    LoginOutcome::Failed(msg) => Ok(DiscordPollResponse {
                        status: "error".into(),
                        token: None,
                        user: None,
                        message: Some(msg),
                    }),
                    LoginOutcome::Pending => unreachable!(),
                }
            }
        }
    }

    /// Returns auth discovery status, distinguishing unauthorized, forbidden, and unavailable.
    #[cfg(test)]
    pub async fn auth_info(&self, headers: &HeaderMap) -> AuthInfo {
        self.auth_info_with_member(headers).await.0
    }

    /// Test helper: ages cached member role entries past `role_cache_ttl` (or clears them completely
    /// when `expire_grace` is true) so tests trigger revalidation deterministically without sleeping.
    #[doc(hidden)]
    pub fn expire_role_cache_for_test(&self, expire_grace: bool) {
        let mut map = self.members.write().unwrap();
        if expire_grace {
            map.clear();
            return;
        }
        let shift = self.config.role_cache_ttl + Duration::from_millis(50);
        for entry in map.values_mut() {
            if let Some(earlier) = entry.fetched_at.checked_sub(shift) {
                entry.fetched_at = earlier;
            }
        }
    }

    pub async fn auth_info_with_member(&self, headers: &HeaderMap) -> (AuthInfo, Option<VerifiedMember>) {
        if let Some(ref dev) = self.dev_member {
            return (
                AuthInfo {
                    enabled: true,
                    provider: Some("dev".into()),
                    required: false,
                    user: Some(dev.user.clone()),
                    status: Some("ok".into()),
                    ..AuthInfo::default()
                },
                Some(dev.clone()),
            );
        }
        let Some(raw) = headers.get(axum::http::header::AUTHORIZATION) else {
            return (
                AuthInfo {
                    enabled: true,
                    provider: Some("discord".into()),
                    required: self.config.require_auth_all,
                    ..AuthInfo::default()
                },
                None,
            );
        };
        let Some(claims) = raw
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer ").map(str::trim))
            .and_then(|t| self.verify_session_token(t))
        else {
            return (
                AuthInfo {
                    enabled: true,
                    provider: Some("discord".into()),
                    required: self.config.require_auth_all,
                    status: Some("unauthorized".into()),
                    message: Some("invalid or expired session token".into()),
                    ..AuthInfo::default()
                },
                None,
            );
        };
        let user = AuthUser {
            id: claims.sub.clone(),
            username: claims.usr.clone(),
        };
        match self.resolve_member_roles(&claims.sub).await {
            Ok(roles) => {
                if !self.config.required_roles.is_empty()
                    && !roles.iter().any(|r| self.config.required_roles.contains(r))
                {
                    (
                        AuthInfo {
                            enabled: true,
                            provider: Some("discord".into()),
                            required: self.config.require_auth_all,
                            user: Some(user),
                            status: Some("forbidden".into()),
                            message: Some("missing required Discord role".into()),
                            ..AuthInfo::default()
                        },
                        None,
                    )
                } else {
                    let member = VerifiedMember {
                        user: user.clone(),
                        roles,
                    };
                    (
                        AuthInfo {
                            enabled: true,
                            provider: Some("discord".into()),
                            required: self.config.require_auth_all,
                            user: Some(user),
                            status: Some("ok".into()),
                            ..AuthInfo::default()
                        },
                        Some(member),
                    )
                }
            }
            Err(AuthFailure::Forbidden(msg)) => (
                AuthInfo {
                    enabled: true,
                    provider: Some("discord".into()),
                    required: self.config.require_auth_all,
                    user: Some(user),
                    status: Some("forbidden".into()),
                    message: Some(msg.into()),
                    ..AuthInfo::default()
                },
                None,
            ),
            Err(AuthFailure::Unavailable(msg)) => (
                AuthInfo {
                    enabled: true,
                    provider: Some("discord".into()),
                    required: self.config.require_auth_all,
                    user: Some(user),
                    status: Some("unavailable".into()),
                    message: Some(msg.into()),
                    ..AuthInfo::default()
                },
                None,
            ),
            Err(AuthFailure::Unauthorized(msg)) => (
                AuthInfo {
                    enabled: true,
                    provider: Some("discord".into()),
                    required: self.config.require_auth_all,
                    status: Some("unauthorized".into()),
                    message: Some(msg.into()),
                    ..AuthInfo::default()
                },
                None,
            ),
        }
    }

    pub async fn authenticate_optional(&self, headers: &HeaderMap) -> Result<Option<VerifiedMember>, AuthFailure> {
        self.authenticate_inner(headers, true).await
    }

    /// Authenticates for privileged mutations (publishing/review) with a short 30s role TTL and NO outage grace cache.
    pub async fn authenticate_fresh(&self, headers: &HeaderMap) -> Result<VerifiedMember, AuthFailure> {
        self.authenticate_inner(headers, false)
            .await?
            .ok_or(AuthFailure::Unauthorized("Discord sign-in required"))
    }

    async fn authenticate_inner(
        &self,
        headers: &HeaderMap,
        allow_grace: bool,
    ) -> Result<Option<VerifiedMember>, AuthFailure> {
        if let Some(ref dev) = self.dev_member {
            return Ok(Some(dev.clone()));
        }
        let Some(raw) = headers.get(axum::http::header::AUTHORIZATION) else {
            return Ok(None);
        };
        let Ok(value) = raw.to_str() else {
            return Err(AuthFailure::Unauthorized("invalid Authorization header"));
        };
        let Some(token) = value.strip_prefix("Bearer ").map(str::trim) else {
            return Err(AuthFailure::Unauthorized("expected Bearer token"));
        };
        let claims = self
            .verify_session_token(token)
            .ok_or(AuthFailure::Unauthorized("invalid or expired session token"))?;

        let roles = self.resolve_member_roles_inner(&claims.sub, allow_grace).await?;
        if !self.config.required_roles.is_empty() && !roles.iter().any(|r| self.config.required_roles.contains(r)) {
            return Err(AuthFailure::Forbidden("missing required Discord role"));
        }
        Ok(Some(VerifiedMember {
            user: AuthUser {
                id: claims.sub,
                username: claims.usr,
            },
            roles,
        }))
    }

    /// Queries the Discord Bot API to verify guild membership and return the member's authoritative username.
    pub async fn lookup_guild_member_username(&self, user_id: &str) -> Result<Option<String>, AuthFailure> {
        if !addon_shared::is_valid_discord_snowflake(user_id) {
            return Ok(None);
        }
        if let Some(ref dev) = self.dev_member {
            if user_id == dev.user.id {
                return Ok(Some(dev.user.username.clone()));
            }
            let suffix = &user_id[user_id.len().saturating_sub(4)..];
            return Ok(Some(format!("dev-user-{suffix}")));
        }
        #[derive(Deserialize)]
        struct MemberUser {
            #[serde(default)]
            username: String,
            #[serde(default)]
            global_name: Option<String>,
        }
        #[derive(Deserialize)]
        struct GuildMemberFull {
            #[serde(default)]
            nick: Option<String>,
            #[serde(default)]
            user: Option<MemberUser>,
        }
        if self
            .discord_backoff_until
            .lock()
            .unwrap()
            .is_some_and(|until| Instant::now() < until)
        {
            return Err(AuthFailure::Unavailable(
                "temporarily backing off from Discord API rate limit",
            ));
        }
        let url = format!(
            "{}/guilds/{}/members/{}",
            self.config.discord_api_base.trim_end_matches('/'),
            self.config.guild_id,
            user_id
        );
        let res = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, format!("Bot {}", self.config.bot_token))
            .send()
            .await
            .map_err(|_| AuthFailure::Unavailable("could not reach Discord API"))?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let m: GuildMemberFull = res
                    .json()
                    .await
                    .map_err(|_| AuthFailure::Unavailable("invalid Discord member response"))?;
                let name = m
                    .user
                    .as_ref()
                    .and_then(|u| {
                        let g = u.global_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
                        let n = (!u.username.trim().is_empty()).then_some(u.username.trim());
                        n.or(g)
                    })
                    .or_else(|| m.nick.as_deref().map(str::trim).filter(|s| !s.is_empty()))
                    .map(sanitize_username)
                    .unwrap_or_default();
                Ok(Some(name))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                self.discord_429_total.fetch_add(1, Ordering::Relaxed);
                let secs = res
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<f64>().ok())
                    .filter(|s| s.is_finite() && *s > 0.0)
                    .map(|s| s.clamp(1.0, 60.0))
                    .unwrap_or(5.0);
                *self.discord_backoff_until.lock().unwrap() = Some(Instant::now() + Duration::from_secs_f64(secs));
                Err(AuthFailure::Unavailable("Discord API rate limited member lookup"))
            }
            _ => Err(AuthFailure::Unavailable("Discord API rejected member lookup")),
        }
    }

    pub fn check_addon_access(
        &self,
        member: Option<&VerifiedMember>,
        policy: &AccessPolicy,
    ) -> Result<(), AuthFailure> {
        let gated = self.config.require_auth_all || policy.require_auth || !policy.require_roles.is_empty();
        if !gated {
            return Ok(());
        }
        let Some(m) = member else {
            return Err(AuthFailure::Unauthorized("Discord sign-in required"));
        };
        if !policy.require_roles.is_empty() && !m.roles.iter().any(|r| policy.require_roles.contains(r)) {
            return Err(AuthFailure::Forbidden("missing required Discord role for this addon"));
        }
        Ok(())
    }

    async fn resolve_member_roles(&self, user_id: &str) -> Result<Vec<String>, AuthFailure> {
        self.resolve_member_roles_inner(user_id, true).await
    }

    async fn resolve_member_roles_inner(&self, user_id: &str, allow_grace: bool) -> Result<Vec<String>, AuthFailure> {
        let ttl = if allow_grace {
            self.config.role_cache_ttl
        } else {
            self.config.role_cache_ttl.min(Duration::from_secs(30))
        };
        if let Some(cached) = self.members.read().unwrap().get(user_id).cloned() {
            if cached.fetched_at.elapsed() < ttl {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return if cached.in_guild {
                    Ok(cached.roles)
                } else {
                    Err(AuthFailure::Forbidden("not a member of the required Discord server"))
                };
            }
        }

        let user_lock = {
            let mut locks = self.member_locks.lock().await;
            if locks.len() > MAX_MEMBER_CACHE {
                locks.retain(|_, lock| Arc::strong_count(lock) > 1);
            }
            locks
                .entry(user_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let _guard = user_lock.lock().await;

        let cached = self.members.read().unwrap().get(user_id).cloned();
        if let Some(ref c) = cached {
            if c.fetched_at.elapsed() < ttl {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                return if c.in_guild {
                    Ok(c.roles.clone())
                } else {
                    Err(AuthFailure::Forbidden("not a member of the required Discord server"))
                };
            }
        }
        self.cache_misses.fetch_add(1, Ordering::Relaxed);

        let in_backoff = self
            .discord_backoff_until
            .lock()
            .unwrap()
            .is_some_and(|until| Instant::now() < until);
        let live_result = if in_backoff {
            Err(())
        } else {
            self.fetch_guild_member_live(user_id).await
        };

        match live_result {
            Ok(Some(roles)) => Ok(roles),
            Ok(None) => Err(AuthFailure::Forbidden("not a member of the required Discord server")),
            Err(()) => {
                // On API outage, serve grace cache only for read paths (never for privileged mutations).
                if allow_grace {
                    if let Some(c) = cached {
                        if c.in_guild && c.fetched_at.elapsed() < self.config.outage_grace_ttl {
                            return Ok(c.roles);
                        }
                    }
                }
                Err(AuthFailure::Unavailable(
                    "temporarily unable to verify Discord membership",
                ))
            }
        }
    }

    async fn fetch_guild_member_live(&self, user_id: &str) -> Result<Option<Vec<String>>, ()> {
        #[derive(Deserialize)]
        struct GuildMember {
            #[serde(default)]
            roles: Vec<String>,
        }
        let url = format!(
            "{}/guilds/{}/members/{}",
            self.config.discord_api_base.trim_end_matches('/'),
            self.config.guild_id,
            user_id
        );
        let res = self
            .http
            .get(&url)
            .header(reqwest::header::AUTHORIZATION, format!("Bot {}", self.config.bot_token))
            .send()
            .await
            .map_err(|_| ())?;
        match res.status() {
            reqwest::StatusCode::OK => {
                let member: GuildMember = res.json().await.map_err(|_| ())?;
                self.cache_member(user_id, true, member.roles.clone());
                Ok(Some(member.roles))
            }
            reqwest::StatusCode::NOT_FOUND => {
                self.cache_member(user_id, false, Vec::new());
                Ok(None)
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                self.discord_429_total.fetch_add(1, Ordering::Relaxed);
                let secs = res
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<f64>().ok())
                    .filter(|s| s.is_finite() && *s > 0.0)
                    .map(|s| s.clamp(1.0, 60.0))
                    .unwrap_or(5.0);
                *self.discord_backoff_until.lock().unwrap() = Some(Instant::now() + Duration::from_secs_f64(secs));
                Err(())
            }
            _ => Err(()),
        }
    }

    fn cache_member(&self, user_id: &str, in_guild: bool, roles: Vec<String>) {
        let mut map = self.members.write().unwrap();
        if map.len() >= MAX_MEMBER_CACHE && !map.contains_key(user_id) {
            let grace = self.config.outage_grace_ttl;
            map.retain(|_, v| v.fetched_at.elapsed() < grace);
            if map.len() >= MAX_MEMBER_CACHE {
                // Evict oldest 10% instead of wiping the whole cache (prevents Bot API stampedes).
                let evict_count = (MAX_MEMBER_CACHE / 10).max(1);
                let mut entries: Vec<(String, Instant)> = map.iter().map(|(k, v)| (k.clone(), v.fetched_at)).collect();
                entries.sort_unstable_by_key(|(_, t)| *t);
                for (k, _) in entries.into_iter().take(evict_count) {
                    map.remove(&k);
                }
            }
        }
        map.insert(
            user_id.to_string(),
            CachedMember {
                in_guild,
                roles,
                fetched_at: Instant::now(),
            },
        );
    }

    pub fn sign_session_token(&self, user: &AuthUser) -> String {
        let now = unix_now_secs();
        let claims = SessionClaims {
            sub: user.id.clone(),
            usr: user.username.clone(),
            gid: self.config.guild_id.clone(),
            iat: now,
            exp: now.saturating_add(self.config.session_ttl.as_secs().max(60)),
        };
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serializing session claims"));
        let mac_input = format!("{SESSION_TOKEN_PREFIX}{payload}");
        let mac = hmac_sha256_precomputed(&self.hmac_inner_init, &self.hmac_outer_init, mac_input.as_bytes());
        format!("{mac_input}.{}", URL_SAFE_NO_PAD.encode(mac))
    }

    fn verify_session_token(&self, token: &str) -> Option<SessionClaims> {
        let rest = token.strip_prefix(SESSION_TOKEN_PREFIX)?;
        let (payload_b64, sig_b64) = rest.split_once('.')?;
        if sig_b64.contains('.') || payload_b64.len() > 4096 || sig_b64.len() != 43 {
            return None;
        }
        let mac_input_bytes = &token.as_bytes()[..SESSION_TOKEN_PREFIX.len() + payload_b64.len()];
        let expected_mac = hmac_sha256_precomputed(&self.hmac_inner_init, &self.hmac_outer_init, mac_input_bytes);
        let mut provided_buf = [0u8; 48];
        let provided_len = URL_SAFE_NO_PAD.decode_slice(sig_b64, &mut provided_buf).ok()?;
        if !ct_eq(&expected_mac, &provided_buf[..provided_len]) {
            return None;
        }
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
        let claims: SessionClaims = serde_json::from_slice(&payload_bytes).ok()?;
        if !is_valid_discord_snowflake(&claims.sub) || claims.gid != self.config.guild_id {
            return None;
        }
        let now = unix_now_secs();
        if now >= claims.exp || claims.iat > now.saturating_add(60) {
            return None;
        }
        Some(claims)
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_hex_32() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(hex::encode(bytes))
}

fn is_valid_pkce_token(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

fn sanitize_username(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).take(64).collect();
    if clean.trim().is_empty() {
        "Discord user".into()
    } else {
        clean.trim().to_string()
    }
}

fn precompute_hmac_sha256_states(key: &[u8]) -> (Sha256, Sha256) {
    const BLOCK: usize = 64;
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    let mut outer = Sha256::new();
    outer.update(opad);
    zeroize_bytes(&mut k_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    (inner, outer)
}

fn hmac_sha256_precomputed(inner_init: &Sha256, outer_init: &Sha256, data: &[u8]) -> [u8; 32] {
    let mut inner = inner_init.clone();
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = outer_init.clone();
    outer.update(inner_hash);
    outer.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn callback_html(ok: bool, message: &str) -> String {
    let title = if ok {
        "Signed in — add on me"
    } else {
        "Sign-in failed — add on me"
    };
    let color = if ok { "#4ade80" } else { "#f87171" };
    let msg = escape_html(message);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{title}</title>\
         <style>body{{font-family:system-ui,sans-serif;background:#111318;color:#e5e7eb;\
         display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}}\
         .card{{background:#1b1f2a;border:1px solid #2d3345;border-radius:12px;\
         padding:28px 32px;max-width:440px;text-align:center;}}\
         h1{{margin:0 0 12px;font-size:20px;color:{color};}}p{{margin:0;line-height:1.5;}}</style>\
         </head><body><div class=\"card\"><h1>{title}</h1><p>{msg}</p></div></body></html>"
    )
}

#[cfg(test)]
mod trusted_proxy_tests {
    use super::TrustedProxyNet;
    use std::net::IpAddr;

    #[test]
    fn parses_single_ips_and_cidrs_and_matches_ipv4_mapped() {
        let v4_net: TrustedProxyNet = "172.28.0.0/24".parse().unwrap();
        assert!(v4_net.contains("172.28.0.5".parse::<IpAddr>().unwrap()));
        assert!(v4_net.contains("::ffff:172.28.0.5".parse::<IpAddr>().unwrap()));
        assert!(!v4_net.contains("172.28.1.5".parse::<IpAddr>().unwrap()));

        let single: TrustedProxyNet = "127.0.0.1".parse().unwrap();
        assert!(single.contains("127.0.0.1".parse::<IpAddr>().unwrap()));
        assert!(!single.contains("127.0.0.2".parse::<IpAddr>().unwrap()));

        let v6_net: TrustedProxyNet = "fd00:abcd::/32".parse().unwrap();
        assert!(v6_net.contains("fd00:abcd::1".parse::<IpAddr>().unwrap()));
        assert!(!v6_net.contains("fd00:abce::1".parse::<IpAddr>().unwrap()));

        assert!("172.28.0.0/33".parse::<TrustedProxyNet>().is_err());
        assert!("fd00::/129".parse::<TrustedProxyNet>().is_err());
        assert!("not-an-ip".parse::<TrustedProxyNet>().is_err());
    }
}
