//! Optional KDL server configuration file (`addon-server.kdl` next to the binary, or `--config FILE`).
//!
//! Precedence (highest wins):
//! 1. CLI flags
//! 2. Environment variables (`ADDON_SERVER_*`, `DISCORD_*`, `PUBLISH_*`, `*_FILE`)
//! 3. `addon-server.kdl` config file
//! 4. Built-in defaults

use std::{
    fmt,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use addon_server::TrustedProxyNet;
use anyhow::{bail, Context, Result};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const DEFAULT_CONFIG_FILE: &str = "addon-server.kdl";
const MAX_CONFIG_BYTES: u64 = 256 * 1024;

/// Inline secrets loaded from `addon-server.kdl`, automatically zeroized on drop and redacted in `Debug`.
#[derive(Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ConfigSecrets {
    pub discord_client_secret: Option<String>,
    pub discord_bot_token: Option<String>,
    pub auth_session_secret: Option<String>,
    pub metrics_token: Option<String>,
    pub publish_webhook_url: Option<String>,
}

#[cfg(unix)]
impl ConfigSecrets {
    pub fn has_any(&self) -> bool {
        self.discord_client_secret.is_some()
            || self.discord_bot_token.is_some()
            || self.auth_session_secret.is_some()
            || self.metrics_token.is_some()
            || self.publish_webhook_url.is_some()
    }
}

impl fmt::Debug for ConfigSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigSecrets")
            .field(
                "discord_client_secret",
                &self.discord_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "discord_bot_token",
                &self.discord_bot_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "auth_session_secret",
                &self.auth_session_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("metrics_token", &self.metrics_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "publish_webhook_url",
                &self.publish_webhook_url.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Default, PartialEq, Eq)]
pub struct ServerFileConfig {
    pub source_path: Option<PathBuf>,
    pub dir: Option<PathBuf>,
    pub icon: Option<PathBuf>,
    pub bind: Option<SocketAddr>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub dev_http: Option<bool>,
    pub max_connections: Option<usize>,
    pub max_connections_per_ip: Option<usize>,
    pub trusted_proxies: Vec<TrustedProxyNet>,
    pub discord_guild: Option<String>,
    pub discord_roles: Vec<String>,
    pub require_auth: Option<bool>,
    pub auth_client_updates: Option<bool>,
    pub public_url: Option<String>,
    pub discord_cache_secs: Option<u64>,
    pub discord_grace_secs: Option<u64>,
    pub discord_client_id: Option<String>,
    pub publish_key: Option<PathBuf>,
    pub publish_data_key: Option<PathBuf>,
    pub publish_reviewer_roles: Vec<String>,
    pub publish_allowed_roles: Vec<String>,
    pub publish_review_updates: Option<bool>,
    pub publish_dir: Option<PathBuf>,
    pub publish_max_addons_per_user: Option<usize>,
    pub publish_max_total_addons: Option<usize>,
    pub publish_max_user_storage_mib: Option<u64>,
    pub publish_max_total_storage_mib: Option<u64>,
    pub publish_pending_ttl_hours: Option<u64>,
    pub secrets: ConfigSecrets,
}

impl fmt::Debug for ServerFileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerFileConfig")
            .field("source_path", &self.source_path)
            .field("dir", &self.dir)
            .field("bind", &self.bind)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("dev_http", &self.dev_http)
            .field("discord_guild", &self.discord_guild)
            .field("public_url", &self.public_url)
            .field("secrets", &self.secrets)
            .finish()
    }
}

/// Returns `<exe_dir>/addon-server.kdl` if the running binary path can be resolved.
pub fn default_config_path_next_to_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join(DEFAULT_CONFIG_FILE))
}

/// Loads `explicit` if provided (erroring if missing), or auto-loads `<exe_dir>/addon-server.kdl`
/// if `allow_auto_discover` is true and that file exists.
pub fn load_server_config(explicit: Option<&Path>, allow_auto_discover: bool) -> Result<ServerFileConfig> {
    if let Some(path) = explicit {
        return load_from_path(path);
    }
    if allow_auto_discover {
        if let Some(candidate) = default_config_path_next_to_binary() {
            match std::fs::symlink_metadata(&candidate) {
                Ok(_) => return load_from_path(&candidate),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("inspecting {}", candidate.display()));
                }
            }
        }
    }
    Ok(ServerFileConfig::default())
}

pub fn load_from_path(path: &Path) -> Result<ServerFileConfig> {
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("reading server config {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to load symlinked server config {}", path.display());
    }
    if !meta.is_file() {
        bail!("server config {} is not a regular file", path.display());
    }
    if meta.len() > MAX_CONFIG_BYTES {
        bail!(
            "server config {} exceeds maximum size ({} KiB)",
            path.display(),
            MAX_CONFIG_BYTES / 1024
        );
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("reading server config {}", path.display()))?,
    );
    let base_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut cfg =
        parse_server_config(&text, base_dir).with_context(|| format!("parsing server config {}", path.display()))?;
    cfg.source_path = Some(path.to_path_buf());

    #[cfg(unix)]
    if cfg.secrets.has_any() {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "WARNING: server config {} contains secrets and is group/world-accessible (mode {:04o}); run `chmod 600 {}`",
                path.display(),
                mode,
                path.display()
            );
        }
    }
    Ok(cfg)
}

fn resolve_rel(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_relative() {
        base_dir.join(p)
    } else {
        p.to_path_buf()
    }
}

fn req_str(node: &kdl::KdlNode, key: &str) -> Result<String> {
    let s = node
        .entries()
        .first()
        .and_then(|e| e.value().as_string())
        .with_context(|| format!("{key} expects a quoted string value"))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        bail!("{key} cannot be empty");
    }
    Ok(trimmed.to_string())
}

fn req_bool(node: &kdl::KdlNode, key: &str) -> Result<bool> {
    node.entries()
        .first()
        .and_then(|e| e.value().as_bool())
        .with_context(|| format!("{key} expects #true or #false"))
}

fn req_u64(node: &kdl::KdlNode, key: &str) -> Result<u64> {
    let v = node
        .entries()
        .first()
        .and_then(|e| e.value().as_integer())
        .with_context(|| format!("{key} expects a non-negative integer"))?;
    u64::try_from(v).with_context(|| format!("{key} must be a non-negative integer"))
}

fn req_usize(node: &kdl::KdlNode, key: &str) -> Result<usize> {
    let v = req_u64(node, key)?;
    usize::try_from(v).with_context(|| format!("{key} is out of range"))
}

fn push_strings(node: &kdl::KdlNode, key: &str, out: &mut Vec<String>) -> Result<()> {
    if node.entries().is_empty() {
        bail!("{key} expects at least one string argument");
    }
    for entry in node.entries() {
        let s = entry
            .value()
            .as_string()
            .with_context(|| format!("{key} expects quoted string values"))?;
        let trimmed = s.trim();
        if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    Ok(())
}

pub fn parse_server_config(text: &str, base_dir: &Path) -> Result<ServerFileConfig> {
    let doc: kdl::KdlDocument = text.parse().context("invalid KDL syntax")?;
    let mut cfg = ServerFileConfig::default();
    for node in doc.nodes() {
        let name = node.name().value();
        match name {
            "dir" => cfg.dir = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "icon" => cfg.icon = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "bind" => {
                let raw = req_str(node, name)?;
                cfg.bind = Some(
                    raw.parse::<SocketAddr>()
                        .with_context(|| format!("bind {raw:?} must be an address like 0.0.0.0:8443"))?,
                );
            }
            "tls-cert" => cfg.tls_cert = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "tls-key" => cfg.tls_key = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "dev-http" => cfg.dev_http = Some(req_bool(node, name)?),
            "max-connections" => {
                let n = req_usize(node, name)?;
                if n < 1 {
                    bail!("max-connections must be at least 1");
                }
                cfg.max_connections = Some(n);
            }
            "max-connections-per-ip" => cfg.max_connections_per_ip = Some(req_usize(node, name)?),
            "trusted-proxy" | "trusted-proxies" => {
                if node.entries().is_empty() {
                    bail!("{name} expects at least one IP address or CIDR");
                }
                for entry in node.entries() {
                    let raw = entry
                        .value()
                        .as_string()
                        .with_context(|| format!("{name} expects quoted IP/CIDR strings"))?;
                    let net: TrustedProxyNet = raw
                        .trim()
                        .parse()
                        .map_err(|e: String| anyhow::anyhow!("invalid IP/CIDR {raw:?} in {name}: {e}"))?;
                    if !cfg.trusted_proxies.contains(&net) {
                        cfg.trusted_proxies.push(net);
                    }
                }
            }
            "discord-guild" => cfg.discord_guild = Some(req_str(node, name)?),
            "discord-role" | "discord-roles" => push_strings(node, name, &mut cfg.discord_roles)?,
            "require-auth" => cfg.require_auth = Some(req_bool(node, name)?),
            "auth-client-updates" => cfg.auth_client_updates = Some(req_bool(node, name)?),
            "public-url" => cfg.public_url = Some(req_str(node, name)?),
            "discord-cache-secs" => {
                let n = req_u64(node, name)?;
                if !(5..=86_400).contains(&n) {
                    bail!("discord-cache-secs must be between 5 and 86400");
                }
                cfg.discord_cache_secs = Some(n);
            }
            "discord-grace-secs" => {
                let n = req_u64(node, name)?;
                if n > 86_400 {
                    bail!("discord-grace-secs must be between 0 and 86400");
                }
                cfg.discord_grace_secs = Some(n);
            }
            "discord-client-id" => cfg.discord_client_id = Some(req_str(node, name)?),
            "discord-client-secret" => cfg.secrets.discord_client_secret = Some(req_str(node, name)?),
            "discord-bot-token" => cfg.secrets.discord_bot_token = Some(req_str(node, name)?),
            "auth-session-secret" => cfg.secrets.auth_session_secret = Some(req_str(node, name)?),
            "publish-key" => cfg.publish_key = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "publish-data-key" => cfg.publish_data_key = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "publish-reviewer-role" | "publish-reviewer-roles" => {
                push_strings(node, name, &mut cfg.publish_reviewer_roles)?;
            }
            "publish-allowed-role" | "publish-allowed-roles" => {
                push_strings(node, name, &mut cfg.publish_allowed_roles)?;
            }
            "publish-review-updates" => cfg.publish_review_updates = Some(req_bool(node, name)?),
            "publish-dir" => cfg.publish_dir = Some(resolve_rel(base_dir, &req_str(node, name)?)),
            "publish-max-addons-per-user" => cfg.publish_max_addons_per_user = Some(req_usize(node, name)?),
            "publish-max-total-addons" => cfg.publish_max_total_addons = Some(req_usize(node, name)?),
            "publish-max-user-storage-mib" => cfg.publish_max_user_storage_mib = Some(req_u64(node, name)?),
            "publish-max-total-storage-mib" => cfg.publish_max_total_storage_mib = Some(req_u64(node, name)?),
            "publish-pending-ttl-hours" => cfg.publish_pending_ttl_hours = Some(req_u64(node, name)?),
            "publish-webhook-url" => cfg.secrets.publish_webhook_url = Some(req_str(node, name)?),
            "metrics-token" => cfg.secrets.metrics_token = Some(req_str(node, name)?),
            "dev-auth" | "dev-user" | "dev-user-id" | "dev-no-reviewer" => {
                bail!("{name} cannot be set in addon-server.kdl; pass --dev-auth flags on the command line for local development only");
            }
            other => bail!("unknown setting {other:?} in server config"),
        }
    }
    Ok(cfg)
}
