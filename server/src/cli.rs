//! CLI definitions, `addon-server.kdl` merging, and argument validation.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use addon_server::{Limits, PackOptions, SignOptions, TrustedProxyNet};
use anyhow::bail;
use clap::{builder::BoolishValueParser, error::ErrorKind, Args, Parser, Subcommand};
use zeroize::Zeroizing;

/// Wrapper allowing optional CLI/env values to treat blank env strings (`""`) as unset (`None`),
/// preventing Docker Compose `${VAR:-}` empty defaults from failing startup parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Opt<T>(Option<T>);

use crate::server_config::{load_server_config, ConfigSecrets, ServerFileConfig};

#[derive(Parser, Debug)]
#[command(
    name = "addon-server",
    version,
    about = "Serve, pack, sign, and verify signed addon repositories.",
    after_help = "If no subcommand is given, `serve` is used by default.\n\
                  An optional `addon-server.kdl` placed next to the binary (or passed via --config / ADDON_SERVER_CONFIG)\n\
                  provides default settings; CLI flags and environment variables override it."
)]
struct Cli {
    /// Path to KDL server config file (default: addon-server.kdl next to the binary if present)
    #[arg(long, global = true, env = "ADDON_SERVER_CONFIG", value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: SubCmd,
}

#[derive(Subcommand, Debug)]
enum SubCmd {
    /// Serve the addons in a folder over HTTPS (the default subcommand)
    Serve(Box<ServeCliArgs>),
    /// Probe a running addon-server (for Docker HEALTHCHECK / monitoring)
    Healthcheck {
        /// Address to probe
        #[arg(long, env = "ADDON_SERVER_HEALTHCHECK_ADDR", default_value = "127.0.0.1:3000")]
        addr: SocketAddr,
        /// Only verify TCP connectivity (for direct-TLS listeners)
        #[arg(long)]
        tcp: bool,
    },
    /// Generate a publisher Ed25519 keypair for signing addons
    Keygen {
        /// Where to write the secret key (existing files are never overwritten; writes FILE.pub alongside)
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
    },
    /// Sign addons (and optional client release) so clients can verify authenticity
    Sign {
        /// Secret key made by `addon-server keygen`
        #[arg(long, env = "ADDON_SIGNING_KEY", value_name = "FILE")]
        key: Option<PathBuf>,
        /// Folder holding the addon .zip files (default: ./addons)
        #[arg(long, env = "ADDON_SERVER_DIR", value_name = "FOLDER")]
        dir: Option<PathBuf>,
        /// Automatically raise `release` in changed/unsigned KDL files (or add `release 1`)
        #[arg(long)]
        bump: bool,
        /// Only sign addons whose signature is missing or out of date
        #[arg(long)]
        changed: bool,
        /// Update `version` in the KDL file before signing (requires one addon ID or --client)
        #[arg(long, value_name = "VER")]
        version: Option<String>,
        /// Allow replacing a different key in FOLDER/publisher.pub
        #[arg(long)]
        replace_key: bool,
        /// Sign FOLDER/client/release.kdl only (writes client/release.sig)
        #[arg(long)]
        client: bool,
        /// With --client: also write the signed ClientRelease JSON to FILE
        #[arg(long, value_name = "FILE")]
        json_out: Option<PathBuf>,
        /// With --client: write/check client/client.pub separately from publisher.pub
        #[arg(long)]
        dedicated_key: bool,
        /// With --client: set expires-at to N days from now (UTC)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=3650), conflicts_with = "expires_at")]
        expires_in_days: Option<u64>,
        /// With --client: set expires-at (UTC ISO-8601, e.g. 2027-01-01T00:00:00Z)
        #[arg(long, value_name = "UTC", value_parser = parse_utc_arg)]
        expires_at: Option<String>,
        /// Specific addon IDs to sign (default: all addons, plus client/release.kdl if present)
        ids: Vec<String>,
    },
    /// Sign live=#true synced data files with a dedicated data-signing key
    #[command(name = "sign-data")]
    SignData {
        /// Data secret key made by `addon-server keygen`
        #[arg(long, env = "ADDON_DATA_SIGNING_KEY", value_name = "FILE")]
        key: Option<PathBuf>,
        /// Folder holding the addon .zip files (default: ./addons)
        #[arg(long, env = "ADDON_SERVER_DIR", value_name = "FOLDER")]
        dir: Option<PathBuf>,
        /// Allow replacing a different key in FOLDER/data.pub
        #[arg(long)]
        replace_key: bool,
        /// Re-sign even when live data files have not changed
        #[arg(long)]
        force: bool,
        /// Set live-data expires-at to N days from now (UTC, anti-freeze)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=3650), conflicts_with = "expires_at")]
        expires_in_days: Option<u64>,
        /// Set live-data expires-at (UTC ISO-8601, e.g. 2027-01-01T00:00:00Z)
        #[arg(long, value_name = "UTC", value_parser = parse_utc_arg)]
        expires_at: Option<String>,
        /// Specific addon IDs (default: all addons with live=#true)
        ids: Vec<String>,
    },
    /// Automatically re-sign changed live=#true synced data files on an interval
    #[command(name = "watch-data")]
    WatchData {
        /// Data secret key made by `addon-server keygen`
        #[arg(long, env = "ADDON_DATA_SIGNING_KEY", value_name = "FILE")]
        key: Option<PathBuf>,
        /// Folder holding the addon .zip files (default: ./addons)
        #[arg(long, env = "ADDON_SERVER_DIR", value_name = "FOLDER")]
        dir: Option<PathBuf>,
        /// Poll interval in seconds
        #[arg(long, default_value_t = 5, value_name = "SECS", value_parser = clap::value_parser!(u64).range(1..=3600))]
        interval: u64,
        /// Stability window before signing changed files
        #[arg(long, default_value_t = 300, value_name = "MS", value_parser = clap::value_parser!(u64).range(0..=5000))]
        debounce_ms: u64,
        /// Re-sign live data with a rolling N-day UTC expiration (anti-freeze)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=3650))]
        expires_in_days: Option<u64>,
        /// Allow replacing a different key in FOLDER/data.pub
        #[arg(long)]
        replace_key: bool,
    },
    /// Check all addon (and client) signatures against FOLDER/publisher.pub
    Verify {
        /// Folder holding the addon .zip files (default: ./addons)
        #[arg(long, env = "ADDON_SERVER_DIR", value_name = "FOLDER")]
        dir: Option<PathBuf>,
        /// Optional publish state directory to check (default: FOLDER/.publish if present)
        #[arg(long, env = "PUBLISH_STATE_DIR", value_name = "DIR")]
        publish_dir: Option<PathBuf>,
    },
    /// Validate main.lua, zip an addon folder, update <id>.kdl, and optionally sign
    Pack {
        /// Source addon directory containing main.lua
        #[arg(value_name = "ADDON_DIR")]
        addon_dir: PathBuf,
        /// Server output folder (default: ./addons)
        #[arg(long, env = "ADDON_SERVER_DIR", value_name = "FOLDER")]
        dir: Option<PathBuf>,
        /// Override addon id (default: sanitized folder name)
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Override in-game folder name (default: folder name)
        #[arg(long, value_name = "NAME")]
        path: Option<String>,
        /// Override version in <id>.kdl (default: from main.lua)
        #[arg(long, value_name = "VER")]
        version: Option<String>,
        /// Secret key to sign immediately
        #[arg(long, env = "ADDON_SIGNING_KEY", value_name = "FILE")]
        key: Option<PathBuf>,
        /// Bump release number when signing (implied if release missing)
        #[arg(long)]
        bump: bool,
        /// Allow replacing a different key in FOLDER/publisher.pub
        #[arg(long)]
        replace_key: bool,
        /// Check Lua files against the bundled ArcheAge Classic api.lua (advisory notes only)
        #[arg(long)]
        check_api: bool,
        /// Custom/updated api.lua file for API validation (implies --check-api)
        #[arg(long, value_name = "FILE")]
        api_spec: Option<PathBuf>,
    },
}

#[derive(Args, Debug)]
struct ServeCliArgs {
    /// Folder holding the addon .zip files (default: ./addons)
    #[arg(long, env = "ADDON_SERVER_DIR", value_name = "FOLDER")]
    pub(crate) dir: Option<PathBuf>,
    /// Optional server emblem image (PNG/WebP/JPEG) served at /api/icon (else auto-detects FOLDER/icon.<ext>)
    #[arg(long, env = "ADDON_SERVER_ICON", value_name = "FILE")]
    pub(crate) icon: Option<PathBuf>,
    /// Address and port to listen on (default: 127.0.0.1:3000)
    #[arg(long, env = "ADDON_SERVER_BIND", value_name = "ADDRESS")]
    pub(crate) bind: Option<SocketAddr>,
    /// Maximum total concurrent connections (default: 512)
    #[arg(long, env = "ADDON_SERVER_MAX_CONNECTIONS", value_name = "N", value_parser = parse_opt_positive_usize)]
    pub(crate) max_connections: Option<Opt<usize>>,
    /// Maximum concurrent connections per peer IP (default: 32; 0 behind a reverse proxy)
    #[arg(long, env = "ADDON_SERVER_MAX_CONNECTIONS_PER_IP", value_name = "N", value_parser = parse_opt_usize)]
    pub(crate) max_connections_per_ip: Option<Opt<usize>>,
    /// Trusted reverse-proxy IP address or CIDR subnet (repeatable, or comma-separated env)
    #[arg(long, env = "ADDON_TRUSTED_PROXIES", value_delimiter = ',', value_name = "IP_OR_CIDR", value_parser = parse_opt_trusted_proxy)]
    trusted_proxy: Vec<Opt<TrustedProxyNet>>,
    /// Certificate chain for HTTPS, PEM
    #[arg(long, env = "ADDON_SERVER_TLS_CERT", value_name = "FILE")]
    tls_cert: Option<PathBuf>,
    /// Private key of that certificate, PEM
    #[arg(long, env = "ADDON_SERVER_TLS_KEY", value_name = "FILE")]
    tls_key: Option<PathBuf>,
    /// Serve plain HTTP instead of HTTPS (for development or loopback/internal reverse-proxy use only)
    #[arg(
        long,
        env = "ADDON_SERVER_DEV_HTTP",
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_opt_bool
    )]
    dev_http: Option<Opt<bool>>,
    /// Local development auth bypass (no Discord required); requires --dev-http and loopback --bind
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new()
    )]
    pub(crate) dev_auth: Option<bool>,
    /// Username used with --dev-auth (default: dev-local)
    #[arg(long, value_name = "NAME")]
    pub(crate) dev_user: Option<String>,
    /// 15-22 digit user ID used with --dev-auth (default: 100000000000000001)
    #[arg(long, value_name = "ID")]
    pub(crate) dev_user_id: Option<String>,
    /// With --dev-auth, omit moderator reviewer role (test as regular author)
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = BoolishValueParser::new()
    )]
    pub(crate) dev_no_reviewer: Option<bool>,
    /// Enable Discord Bot-synced auth for this Discord server ID
    #[arg(long, env = "DISCORD_GUILD_ID", value_name = "ID")]
    pub(crate) discord_guild: Option<String>,
    /// Require this Discord role ID server-wide (repeatable, or comma-separated env)
    #[arg(long, env = "DISCORD_REQUIRED_ROLES", value_delimiter = ',', value_name = "ID")]
    discord_role: Vec<String>,
    /// Require Discord sign-in for ALL addons
    #[arg(
        long,
        env = "ADDON_REQUIRE_AUTH",
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_opt_bool
    )]
    pub(crate) require_auth: Option<Opt<bool>>,
    /// Also require Discord sign-in for /api/client/* updates
    #[arg(
        long,
        env = "ADDON_AUTH_CLIENT_UPDATES",
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_opt_bool
    )]
    pub(crate) auth_client_updates: Option<Opt<bool>>,
    /// External https:// URL used for the Discord OAuth2 callback
    #[arg(long, env = "ADDON_PUBLIC_URL", value_name = "URL")]
    pub(crate) public_url: Option<String>,
    /// How long to cache Discord roles in seconds (default: 300)
    #[arg(long, env = "ADDON_SERVER_DISCORD_CACHE_SECS", value_name = "N", value_parser = parse_opt_discord_cache_secs)]
    pub(crate) discord_cache_secs: Option<Opt<u64>>,
    /// Outage grace window for cached members in seconds (default: 3600)
    #[arg(long, env = "ADDON_SERVER_DISCORD_GRACE_SECS", value_name = "N", value_parser = parse_opt_discord_grace_secs)]
    pub(crate) discord_grace_secs: Option<Opt<u64>>,
    /// Enable per-server addon publishing & review (secret key used to counter-sign approved addons)
    #[arg(long, env = "ADDON_PUBLISH_SIGNING_KEY", value_name = "FILE")]
    pub(crate) publish_key: Option<PathBuf>,
    /// Optional dedicated secret key for signing live=#true synced files in Publish Studio
    #[arg(long, env = "ADDON_PUBLISH_DATA_SIGNING_KEY", value_name = "FILE")]
    pub(crate) publish_data_key: Option<PathBuf>,
    /// Discord role ID allowed to approve/reject submissions and collaborators (repeatable)
    #[arg(long, env = "PUBLISH_REVIEWER_ROLES", value_delimiter = ',', value_name = "ID")]
    publish_reviewer_role: Vec<String>,
    /// Optional Discord role ID required to submit addons (repeatable)
    #[arg(long, env = "PUBLISH_ALLOWED_ROLES", value_delimiter = ',', value_name = "ID")]
    publish_allowed_role: Vec<String>,
    /// Require moderator review for updates too (default: new addons only)
    #[arg(
        long,
        env = "PUBLISH_REVIEW_UPDATES",
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = parse_opt_bool
    )]
    pub(crate) publish_review_updates: Option<Opt<bool>>,
    /// Directory for publishing state & pending zips (default: FOLDER/.publish)
    #[arg(long, env = "PUBLISH_STATE_DIR", value_name = "FOLDER")]
    pub(crate) publish_dir: Option<PathBuf>,
    /// Max published addons per author (default: 20, 0 = unlimited)
    #[arg(long, env = "PUBLISH_MAX_ADDONS_PER_USER", value_name = "N", value_parser = parse_opt_usize)]
    publish_max_addons_per_user: Option<Opt<usize>>,
    /// Max total published addons (default: 500, 0 = unlimited)
    #[arg(long, env = "PUBLISH_MAX_TOTAL_ADDONS", value_name = "N", value_parser = parse_opt_usize)]
    publish_max_total_addons: Option<Opt<usize>>,
    /// Max live+staged MiB per author (default: 256, 0 = unlimited)
    #[arg(long, env = "PUBLISH_MAX_USER_STORAGE_MIB", value_name = "N", value_parser = parse_opt_u64)]
    publish_max_user_storage_mib: Option<Opt<u64>>,
    /// Max total catalog+staged+history MiB (default: 4096, 0 = unlimited)
    #[arg(long, env = "PUBLISH_MAX_TOTAL_STORAGE_MIB", value_name = "N", value_parser = parse_opt_u64)]
    publish_max_total_storage_mib: Option<Opt<u64>>,
    /// Expire abandoned pending submissions after N hours (default: 336)
    #[arg(long, env = "PUBLISH_PENDING_TTL_HOURS", value_name = "N", value_parser = parse_opt_u64)]
    publish_pending_ttl_hours: Option<Opt<u64>>,
    /// Optional Discord webhook URL for moderator review & catalog alerts (prefer PUBLISH_WEBHOOK_URL_FILE, PUBLISH_WEBHOOK_URL, or mode-0600 addon-server.kdl)
    #[arg(long, env = "PUBLISH_WEBHOOK_URL", value_name = "URL")]
    pub(crate) publish_webhook_url: Option<String>,
    /// Bearer token for Prometheus /metrics (prefer ADDON_METRICS_TOKEN_FILE, ADDON_METRICS_TOKEN, or mode-0600 addon-server.kdl over CLI flags)
    #[arg(long, env = "ADDON_METRICS_TOKEN", value_name = "TOKEN")]
    pub(crate) metrics_token: Option<String>,
}

fn parse_opt_bool(raw: &str) -> Result<Opt<bool>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "y" | "on" => Ok(Opt(Some(true))),
        "false" | "0" | "no" | "n" | "off" => Ok(Opt(Some(false))),
        _ => Err(format!("invalid boolean value {raw:?} (expected true/false)")),
    }
}

fn parse_opt_usize(raw: &str) -> Result<Opt<usize>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    trimmed
        .parse::<usize>()
        .map(|n| Opt(Some(n)))
        .map_err(|_| format!("invalid integer value {raw:?}"))
}

fn parse_opt_u64(raw: &str) -> Result<Opt<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    trimmed
        .parse::<u64>()
        .map(|n| Opt(Some(n)))
        .map_err(|_| format!("invalid integer value {raw:?}"))
}

fn parse_opt_positive_usize(raw: &str) -> Result<Opt<usize>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    let n: usize = trimmed
        .parse()
        .map_err(|_| "--max-connections must be at least 1".to_string())?;
    if n < 1 {
        return Err("--max-connections must be at least 1".to_string());
    }
    Ok(Opt(Some(n)))
}

fn parse_opt_discord_cache_secs(raw: &str) -> Result<Opt<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    let n: u64 = trimmed
        .parse()
        .map_err(|_| "discord cache seconds must be between 5 and 86400".to_string())?;
    if !(5..=86_400).contains(&n) {
        return Err("discord cache seconds must be between 5 and 86400".to_string());
    }
    Ok(Opt(Some(n)))
}

fn parse_opt_discord_grace_secs(raw: &str) -> Result<Opt<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    let n: u64 = trimmed
        .parse()
        .map_err(|_| "discord grace seconds must be between 0 and 86400".to_string())?;
    if n > 86_400 {
        return Err("discord grace seconds must be between 0 and 86400".to_string());
    }
    Ok(Opt(Some(n)))
}

fn parse_opt_trusted_proxy(raw: &str) -> Result<Opt<TrustedProxyNet>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Opt(None));
    }
    trimmed.parse::<TrustedProxyNet>().map(|net| Opt(Some(net)))
}

fn unwrap_opt<T>(v: Option<Opt<T>>) -> Option<T> {
    v.and_then(|o| o.0)
}

fn parse_utc_arg(raw: &str) -> Result<String, String> {
    if addon_shared::parse_utc_timestamp_secs(raw).is_none() {
        return Err(format!(
            "{raw:?} must be a UTC ISO-8601 timestamp like 2027-01-01T00:00:00Z"
        ));
    }
    Ok(raw.to_string())
}

fn non_empty_path(p: Option<PathBuf>) -> Option<PathBuf> {
    p.filter(|v| !v.as_os_str().is_empty())
}

fn non_empty_str(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn merge_unique_strings(primary: Vec<String>, fallback: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in primary.into_iter().chain(fallback.iter().cloned()) {
        for part in item.split([',', ' ', '\t']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn merge_unique_proxies(primary: Vec<Opt<TrustedProxyNet>>, fallback: &[TrustedProxyNet]) -> Vec<TrustedProxyNet> {
    let mut out = Vec::new();
    for net in primary.into_iter().filter_map(|o| o.0).chain(fallback.iter().copied()) {
        if !out.contains(&net) {
            out.push(net);
        }
    }
    out
}

fn normalize_argv(args: impl IntoIterator<Item = String>) -> Vec<String> {
    let raw: Vec<String> = args.into_iter().collect();
    let mut argv = Vec::with_capacity(raw.len() + 2);
    argv.push("addon-server".to_string());
    let mut idx = 0;
    while idx < raw.len() {
        if raw[idx] == "--config" {
            idx += 2;
        } else if raw[idx].starts_with("--config=") {
            idx += 1;
        } else {
            break;
        }
    }
    let is_explicit_sub = raw.get(idx).is_some_and(|first| {
        matches!(
            first.as_str(),
            "serve"
                | "healthcheck"
                | "keygen"
                | "sign"
                | "sign-data"
                | "watch-data"
                | "verify"
                | "pack"
                | "help"
                | "-h"
                | "--help"
                | "-V"
                | "--version"
        )
    });
    if !is_explicit_sub {
        argv.push("serve".to_string());
    }
    argv.extend(raw);
    argv
}

#[derive(Debug, PartialEq)]
pub(crate) enum Command {
    Help(String),
    Version(String),
    Serve(Box<ServeArgs>),
    Healthcheck {
        addr: SocketAddr,
        tcp_only: bool,
    },
    Keygen {
        out: PathBuf,
    },
    Sign {
        key: Option<PathBuf>,
        dir: PathBuf,
        ids: Vec<String>,
        options: SignOptions,
        client: bool,
        json_out: Option<PathBuf>,
    },
    SignData {
        key: Option<PathBuf>,
        dir: PathBuf,
        ids: Vec<String>,
        replace_key: bool,
        force: bool,
        expires_at: Option<String>,
    },
    WatchData {
        key: Option<PathBuf>,
        dir: PathBuf,
        interval_secs: u64,
        debounce_ms: u64,
        replace_key: bool,
        expires_in_days: Option<u64>,
    },
    Verify {
        dir: PathBuf,
        publish_dir: Option<PathBuf>,
    },
    Pack {
        options: PackOptions,
        key: Option<PathBuf>,
    },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PublishQuotaFlags {
    pub(crate) max_addons_per_user: Option<usize>,
    pub(crate) max_total_addons: Option<usize>,
    pub(crate) max_user_storage_bytes: Option<u64>,
    pub(crate) max_total_storage_bytes: Option<u64>,
    pub(crate) pending_ttl: Option<Duration>,
}

#[derive(PartialEq)]
pub(crate) struct ServeArgs {
    pub(crate) config_loaded_from: Option<PathBuf>,
    pub(crate) dir: PathBuf,
    pub(crate) icon: Option<PathBuf>,
    pub(crate) bind: SocketAddr,
    pub(crate) tls: Option<(PathBuf, PathBuf)>,
    pub(crate) max_connections: usize,
    pub(crate) max_connections_per_ip: usize,
    pub(crate) discord_guild: Option<String>,
    pub(crate) discord_guild_from_cfg: Option<String>,
    pub(crate) discord_roles: Vec<String>,
    pub(crate) require_auth: bool,
    pub(crate) auth_client_updates: bool,
    pub(crate) public_url: Option<String>,
    pub(crate) public_url_from_cfg: Option<String>,
    pub(crate) discord_cache_secs: u64,
    pub(crate) discord_grace_secs: u64,
    pub(crate) discord_client_id_from_cfg: Option<String>,
    pub(crate) cfg_secrets: ConfigSecrets,
    pub(crate) publish_key: Option<PathBuf>,
    pub(crate) publish_data_key: Option<PathBuf>,
    pub(crate) publish_reviewer_roles: Vec<String>,
    pub(crate) publish_allowed_roles: Vec<String>,
    pub(crate) publish_review_updates: bool,
    pub(crate) publish_dir: Option<PathBuf>,
    pub(crate) publish_quotas: PublishQuotaFlags,
    pub(crate) publish_webhook_url: Option<Zeroizing<String>>,
    pub(crate) trusted_proxies: Vec<TrustedProxyNet>,
    pub(crate) metrics_token: Option<Zeroizing<String>>,
    pub(crate) dev_auth: bool,
    pub(crate) dev_user: Option<String>,
    pub(crate) dev_user_id: Option<String>,
    pub(crate) dev_no_reviewer: bool,
}

impl std::fmt::Debug for ServeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeArgs")
            .field("config_loaded_from", &self.config_loaded_from)
            .field("dir", &self.dir)
            .field("icon", &self.icon)
            .field("bind", &self.bind)
            .field("tls", &self.tls)
            .field("max_connections", &self.max_connections)
            .field("max_connections_per_ip", &self.max_connections_per_ip)
            .field("discord_guild", &self.discord_guild)
            .field("discord_guild_from_cfg", &self.discord_guild_from_cfg)
            .field("discord_roles", &self.discord_roles)
            .field("require_auth", &self.require_auth)
            .field("auth_client_updates", &self.auth_client_updates)
            .field("public_url", &self.public_url)
            .field("public_url_from_cfg", &self.public_url_from_cfg)
            .field("discord_cache_secs", &self.discord_cache_secs)
            .field("discord_grace_secs", &self.discord_grace_secs)
            .field("discord_client_id_from_cfg", &self.discord_client_id_from_cfg)
            .field("cfg_secrets", &self.cfg_secrets)
            .field("publish_key", &self.publish_key)
            .field("publish_data_key", &self.publish_data_key)
            .field("publish_reviewer_roles", &self.publish_reviewer_roles)
            .field("publish_allowed_roles", &self.publish_allowed_roles)
            .field("publish_review_updates", &self.publish_review_updates)
            .field("publish_dir", &self.publish_dir)
            .field("publish_quotas", &self.publish_quotas)
            .field(
                "publish_webhook_url",
                &self.publish_webhook_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("trusted_proxies", &self.trusted_proxies)
            .field("metrics_token", &self.metrics_token.as_ref().map(|_| "[REDACTED]"))
            .field("dev_auth", &self.dev_auth)
            .field("dev_user", &self.dev_user)
            .field("dev_user_id", &self.dev_user_id)
            .field("dev_no_reviewer", &self.dev_no_reviewer)
            .finish()
    }
}

fn resolve_expires_at(expires_at: Option<String>, expires_in_days: Option<u64>) -> Option<String> {
    if let Some(ts) = expires_at {
        return Some(ts);
    }
    expires_in_days.map(|days| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        addon_shared::format_utc_timestamp_secs(now + (days as i64) * 86_400)
    })
}

pub(crate) fn parse_args_with_options(
    args: impl IntoIterator<Item = String>,
    allow_auto_discover_config: bool,
) -> anyhow::Result<Command> {
    let argv = normalize_argv(args);
    let cli = match Cli::try_parse_from(argv) {
        Ok(c) => c,
        Err(e) => match e.kind() {
            ErrorKind::DisplayHelp => return Ok(Command::Help(e.to_string())),
            ErrorKind::DisplayVersion => return Ok(Command::Version(e.to_string())),
            _ => bail!("{e}"),
        },
    };
    let explicit_cfg = non_empty_path(cli.config);
    let file_cfg = load_server_config(explicit_cfg.as_deref(), allow_auto_discover_config)?;
    build_command(cli.command, file_cfg)
}

fn build_command(sub: SubCmd, mut cfg: ServerFileConfig) -> anyhow::Result<Command> {
    let defaults = Limits::default();
    match sub {
        SubCmd::Serve(s) => {
            let dir = non_empty_path(s.dir)
                .or_else(|| cfg.dir.take())
                .unwrap_or_else(|| PathBuf::from("addons"));
            let bind = s.bind.or(cfg.bind).unwrap_or_else(|| "127.0.0.1:3000".parse().unwrap());
            let max_connections = unwrap_opt(s.max_connections)
                .or(cfg.max_connections)
                .unwrap_or(defaults.max_connections);
            let max_connections_per_ip = unwrap_opt(s.max_connections_per_ip)
                .or(cfg.max_connections_per_ip)
                .unwrap_or(defaults.max_connections_per_ip);
            let dev_http = unwrap_opt(s.dev_http).or(cfg.dev_http).unwrap_or(false);
            let cert = non_empty_path(s.tls_cert).or_else(|| cfg.tls_cert.take());
            let key = non_empty_path(s.tls_key).or_else(|| cfg.tls_key.take());
            let tls = match (cert, key, dev_http) {
                (Some(cert), Some(key), false) => Some((cert, key)),
                (None, None, true) => None,
                (None, None, false) => bail!(
                    "addon-server serves HTTPS: give --tls-cert CERT.pem and --tls-key KEY.pem \
                     (or set them in addon-server.kdl / ADDON_SERVER_TLS_CERT & ADDON_SERVER_TLS_KEY).\n\
                     For development only, --dev-http serves plain HTTP instead."
                ),
                (Some(_), None, _) | (None, Some(_), _) => {
                    bail!("--tls-cert and --tls-key go together; give both")
                }
                (Some(_), Some(_), true) => {
                    bail!("--dev-http turns HTTPS off; don't combine it with --tls-cert/--tls-key")
                }
            };
            let discord_guild = non_empty_str(s.discord_guild);
            let discord_guild_from_cfg = cfg.discord_guild.take();
            let dev_auth = s.dev_auth.unwrap_or(false);
            if dev_auth {
                if tls.is_some() {
                    bail!("--dev-auth requires --dev-http (it is strictly for local development)");
                }
                if !bind.ip().is_loopback() {
                    bail!("--dev-auth may only bind to a loopback address like 127.0.0.1:3000 (got {bind})");
                }
                if discord_guild.is_some() || discord_guild_from_cfg.is_some() {
                    bail!("--dev-auth cannot be combined with --discord-guild");
                }
            }
            let publish_quotas = PublishQuotaFlags {
                max_addons_per_user: unwrap_opt(s.publish_max_addons_per_user).or(cfg.publish_max_addons_per_user),
                max_total_addons: unwrap_opt(s.publish_max_total_addons).or(cfg.publish_max_total_addons),
                max_user_storage_bytes: unwrap_opt(s.publish_max_user_storage_mib)
                    .or(cfg.publish_max_user_storage_mib)
                    .map(|mib| mib.saturating_mul(1024 * 1024)),
                max_total_storage_bytes: unwrap_opt(s.publish_max_total_storage_mib)
                    .or(cfg.publish_max_total_storage_mib)
                    .map(|mib| mib.saturating_mul(1024 * 1024)),
                pending_ttl: unwrap_opt(s.publish_pending_ttl_hours)
                    .or(cfg.publish_pending_ttl_hours)
                    .map(|h| Duration::from_secs(h.saturating_mul(3600))),
            };
            Ok(Command::Serve(Box::new(ServeArgs {
                config_loaded_from: cfg.source_path.take(),
                dir,
                icon: non_empty_path(s.icon).or_else(|| cfg.icon.take()),
                bind,
                tls,
                max_connections,
                max_connections_per_ip,
                discord_guild,
                discord_guild_from_cfg,
                discord_roles: merge_unique_strings(s.discord_role, &cfg.discord_roles),
                require_auth: unwrap_opt(s.require_auth).or(cfg.require_auth).unwrap_or(false),
                auth_client_updates: unwrap_opt(s.auth_client_updates)
                    .or(cfg.auth_client_updates)
                    .unwrap_or(false),
                public_url: non_empty_str(s.public_url),
                public_url_from_cfg: cfg.public_url.take(),
                discord_cache_secs: unwrap_opt(s.discord_cache_secs)
                    .or(cfg.discord_cache_secs)
                    .unwrap_or(300),
                discord_grace_secs: unwrap_opt(s.discord_grace_secs)
                    .or(cfg.discord_grace_secs)
                    .unwrap_or(3600),
                discord_client_id_from_cfg: cfg.discord_client_id.take(),
                cfg_secrets: std::mem::take(&mut cfg.secrets),
                publish_key: non_empty_path(s.publish_key).or_else(|| cfg.publish_key.take()),
                publish_data_key: non_empty_path(s.publish_data_key).or_else(|| cfg.publish_data_key.take()),
                publish_reviewer_roles: merge_unique_strings(s.publish_reviewer_role, &cfg.publish_reviewer_roles),
                publish_allowed_roles: merge_unique_strings(s.publish_allowed_role, &cfg.publish_allowed_roles),
                publish_review_updates: unwrap_opt(s.publish_review_updates)
                    .or(cfg.publish_review_updates)
                    .unwrap_or(false),
                publish_dir: non_empty_path(s.publish_dir).or_else(|| cfg.publish_dir.take()),
                publish_quotas,
                publish_webhook_url: non_empty_str(s.publish_webhook_url).map(Zeroizing::new),
                trusted_proxies: merge_unique_proxies(s.trusted_proxy, &cfg.trusted_proxies),
                metrics_token: non_empty_str(s.metrics_token).map(Zeroizing::new),
                dev_auth,
                dev_user: non_empty_str(s.dev_user),
                dev_user_id: non_empty_str(s.dev_user_id),
                dev_no_reviewer: s.dev_no_reviewer.unwrap_or(false),
            })))
        }
        SubCmd::Healthcheck { addr, tcp } => Ok(Command::Healthcheck { addr, tcp_only: tcp }),
        SubCmd::Keygen { out } => Ok(Command::Keygen { out }),
        SubCmd::Sign {
            key,
            dir,
            bump,
            changed,
            version,
            replace_key,
            client,
            json_out,
            dedicated_key,
            expires_in_days,
            expires_at,
            ids,
        } => {
            if json_out.is_some() && !client {
                bail!("--json-out requires --client");
            }
            let dir = non_empty_path(dir)
                .or_else(|| cfg.dir.take())
                .unwrap_or_else(|| PathBuf::from("addons"));
            Ok(Command::Sign {
                key: non_empty_path(key),
                dir,
                ids,
                options: SignOptions {
                    replace_key,
                    bump,
                    only_changed: changed,
                    version,
                    expires_at: resolve_expires_at(expires_at, expires_in_days),
                    dedicated_client_key: dedicated_key,
                },
                client,
                json_out,
            })
        }
        SubCmd::SignData {
            key,
            dir,
            replace_key,
            force,
            expires_in_days,
            expires_at,
            ids,
        } => {
            let dir = non_empty_path(dir)
                .or_else(|| cfg.dir.take())
                .unwrap_or_else(|| PathBuf::from("addons"));
            Ok(Command::SignData {
                key: non_empty_path(key),
                dir,
                ids,
                replace_key,
                force,
                expires_at: resolve_expires_at(expires_at, expires_in_days),
            })
        }
        SubCmd::WatchData {
            key,
            dir,
            interval,
            debounce_ms,
            expires_in_days,
            replace_key,
        } => {
            let dir = non_empty_path(dir)
                .or_else(|| cfg.dir.take())
                .unwrap_or_else(|| PathBuf::from("addons"));
            Ok(Command::WatchData {
                key: non_empty_path(key),
                dir,
                interval_secs: interval,
                debounce_ms,
                replace_key,
                expires_in_days,
            })
        }
        SubCmd::Verify { dir, publish_dir } => {
            let dir = non_empty_path(dir)
                .or_else(|| cfg.dir.take())
                .unwrap_or_else(|| PathBuf::from("addons"));
            let publish_dir = non_empty_path(publish_dir).or_else(|| cfg.publish_dir.take());
            Ok(Command::Verify { dir, publish_dir })
        }
        SubCmd::Pack {
            addon_dir,
            dir,
            id,
            path,
            version,
            key,
            bump,
            replace_key,
            check_api,
            api_spec,
        } => {
            let dir = non_empty_path(dir)
                .or_else(|| cfg.dir.take())
                .unwrap_or_else(|| PathBuf::from("addons"));
            let api_spec = non_empty_path(api_spec);
            Ok(Command::Pack {
                options: PackOptions {
                    addon_dir,
                    out_dir: dir,
                    id,
                    path,
                    version,
                    bump,
                    replace_key,
                    check_api: check_api || api_spec.is_some(),
                    api_spec,
                },
                key: non_empty_path(key),
            })
        }
    }
}
