//! CLI entrypoint for serving, packing, signing, and verifying addon repositories.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use addon_server::{
    has_client_release, load_tls, pack_addon, serve_with_options, sign_addons_with_options,
    sign_client_release_with_options, sign_data_addons_with_expiry, snapshot_live_files,
    verify_dir_with_publish, wait_for_stable_live_files, zeroize_bytes, DiscordAuth, DiscordAuthConfig,
    Limits, PackOptions, PublishConfig, PublishQuotas, PublishService, SignOptions, Transport,
    VerifyStatus,
};
use addon_shared::{format_public_key, format_secret_key, parse_secret_key};
use anyhow::{bail, Context};

const USAGE: &str = "\
Usage:
  addon-server [serve] [--dir FOLDER] [--bind ADDRESS] [--max-connections N] [--max-connections-per-ip N] --tls-cert CERT.pem --tls-key KEY.pem
  addon-server [serve] [--dir FOLDER] [--bind ADDRESS] [--max-connections N] [--max-connections-per-ip N] --dev-http
  addon-server healthcheck [--addr ADDRESS] [--tcp]
  addon-server keygen --out FILE
  addon-server pack <ADDON_DIR> [--dir FOLDER] [--id ID] [--path NAME] [--version VER] [--key FILE] [--bump] [--replace-key]
  addon-server sign [--key FILE] [--dir FOLDER] [--bump] [--changed] [--version VER] [--expires-in-days N | --expires-at UTC] [--dedicated-key] [--replace-key] [--client] [--json-out FILE] [ID ...]
  addon-server sign-data [--key FILE] [--dir FOLDER] [--replace-key] [--force] [ID ...]
  addon-server watch-data [--key FILE] [--dir FOLDER] [--interval SECS] [--debounce-ms MS] [--replace-key]
  addon-server verify [--dir FOLDER]

serve (the default): serve the addons in a folder over HTTPS
  --dir FOLDER                folder holding the addon .zip files (default: ./addons)
  --bind ADDRESS              address and port to listen on (default: 127.0.0.1:3000;
                              use 0.0.0.0:3000 to accept connections from other machines)
  --max-connections N         maximum total concurrent connections (default: 512)
  --max-connections-per-ip N  maximum concurrent connections per peer IP (default: 32;
                              pass 0 when running behind a reverse proxy)
  --tls-cert FILE             certificate chain for HTTPS, PEM
  --tls-key FILE              private key of that certificate, PEM
  --dev-http                  serve plain HTTP instead, without a certificate. For
                              development or loopback/internal reverse-proxy use only.
  --dev-auth                  local development auth bypass (no Discord required) for testing
                              publishing & review locally. Requires --dev-http and a loopback
                              --bind address (e.g. 127.0.0.1:3000).
  --dev-user NAME             username used with --dev-auth (default: dev-local)
  --dev-user-id ID            15-22 digit user ID used with --dev-auth (default: 100000000000000001)
  --dev-no-reviewer           with --dev-auth, omit moderator reviewer role (test as regular author)
  --discord-guild ID          enable Discord Bot-synced auth for this Discord server ID
                              (or set $DISCORD_GUILD_ID; requires $DISCORD_CLIENT_ID,
                              $DISCORD_CLIENT_SECRET, $DISCORD_BOT_TOKEN,
                              $AUTH_SESSION_SECRET, and --public-url / $ADDON_PUBLIC_URL)
  --discord-role ID           require this Discord role ID server-wide (repeatable, or
                              comma-separated $DISCORD_REQUIRED_ROLES)
  --require-auth              require Discord sign-in for ALL addons (not just addons
                              with require-auth / require-roles in <id>.kdl)
  --auth-client-updates       also require Discord sign-in for /api/client/* updates
  --public-url URL            external https:// URL used for the Discord OAuth2 callback
                              (or set $ADDON_PUBLIC_URL)
  --discord-cache-secs N      how long to cache Discord roles (default: 300)
  --discord-grace-secs N      outage grace window for cached members (default: 3600)
  --publish-key FILE          enable per-server addon publishing & review (requires Discord
                              auth; secret key used to counter-sign approved addons, or set
                              $ADDON_PUBLISH_SIGNING_KEY)
  --publish-data-key FILE     optional dedicated secret key for signing live=#true synced files
                              in Publish Studio (defaults to --publish-key, or set
                              $ADDON_PUBLISH_DATA_SIGNING_KEY)
  --publish-reviewer-role ID  Discord role ID allowed to approve/reject submissions and
                              collaborators (repeatable, or comma-separated $PUBLISH_REVIEWER_ROLES)
  --publish-allowed-role ID   optional Discord role ID required to submit addons (repeatable,
                              or comma-separated $PUBLISH_ALLOWED_ROLES)
  --publish-review-updates    require moderator review for updates too (default: new addons only)
  --publish-dir FOLDER        directory for publishing state & pending zips (default: FOLDER/.publish)
  --publish-max-addons-per-user N  max published addons per author (default: 20, 0 = unlimited)
  --publish-max-total-addons N     max total published addons (default: 500, 0 = unlimited)
  --publish-max-user-storage-mib N max live+staged MiB per author (default: 256, 0 = unlimited)
  --publish-max-total-storage-mib N max total catalog+staged+history MiB (default: 4096, 0 = unlimited)
  --publish-pending-ttl-hours N    expire abandoned pending submissions after N hours (default: 336)
  --metrics-token TOKEN       Bearer token for Prometheus /metrics (default: loopback-only without token;
                              or set $ADDON_METRICS_TOKEN / $ADDON_METRICS_TOKEN_FILE)

healthcheck: probe a running addon-server (for Docker HEALTHCHECK / monitoring)
  --addr ADDRESS              address to probe (default: 127.0.0.1:3000)
  --tcp                       only verify TCP connectivity (for direct-TLS listeners)

sign-data: sign live=#true synced data files with a dedicated data-signing key
  --key FILE                  data secret key (defaults to $ADDON_DATA_SIGNING_KEY)
  --dir FOLDER                folder holding the addon .zip files (default: ./addons)
  --replace-key               allow replacing a different key in FOLDER/data.pub
  --force                     re-sign even when live data files have not changed
  --expires-in-days N         set live-data expires-at to N days from now (UTC, anti-freeze)
  --expires-at UTC            set live-data expires-at (e.g. 2027-01-01T00:00:00Z)
  ID ...                      specific addon IDs (default: all addons with live=#true)

watch-data: automatically re-sign changed live=#true synced data files on an interval
  --key FILE                  data secret key (defaults to $ADDON_DATA_SIGNING_KEY)
  --dir FOLDER                folder holding the addon .zip files (default: ./addons)
  --interval SECS             poll interval in seconds (default: 5)
  --debounce-ms MS            stability window before signing changed files (default: 300)
  --expires-in-days N         re-sign live data with a rolling N-day UTC expiration (anti-freeze)
  --replace-key               allow replacing a different key in FOLDER/data.pub

keygen: make a publisher key for signing addons
  --out FILE          where to write the secret key (readable only by you; an
                      existing file is never overwritten). The public key goes
                      to FILE.pub and is printed. Keep the secret key off the
                      server and never share it.

sign: sign addons so clients can check they come from you
  --key FILE          secret key made by 'addon-server keygen' (defaults to
                      $ADDON_SIGNING_KEY if set)
  --dir FOLDER        folder holding the addon .zip files (default: ./addons)
  --bump              automatically raise 'release' in changed/unsigned KDL files
                      (or add 'release 1' when missing); skips unchanged addons
                      when no IDs are given
  --changed           only sign addons whose signature is missing or out of date
  --version VER       update 'version' in the KDL file before signing (for one
                      named addon ID or with --client)
  --replace-key       allow replacing a different key in FOLDER/publisher.pub
                      (clients that trust the old key will reject the addons)
  --client            sign FOLDER/client/release.kdl only (writes client/release.sig)
  --json-out FILE     with --client: also write the signed ClientRelease JSON to FILE
                      (e.g. client-release.json for GitHub Releases self-updates)
  --dedicated-key     with --client: write/check client/client.pub separately from
                      publisher.pub so app updates use their own signing key
  --expires-in-days N with --client: set expires-at to N days from now (UTC)
  --expires-at UTC    with --client: set expires-at (e.g. 2027-01-01T00:00:00Z)
  ID ...              addons to sign (default: all addons, plus client/release.kdl
                      if present)

verify: check all addon (and client) signatures against FOLDER/publisher.pub
  --dir FOLDER        folder holding the addon .zip files (default: ./addons)
  --publish-dir DIR   optional publish state directory to check (default: FOLDER/.publish if present)

pack: validate main.lua, zip an addon folder, update <id>.kdl, and optionally sign
  <ADDON_DIR>         source addon directory containing main.lua
  --dir FOLDER        server output folder (default: ./addons)
  --id ID             override addon id (default: sanitized folder name)
  --path NAME         override in-game folder name (default: folder name)
  --version VER       override version in <id>.kdl (default: from main.lua)
  --key FILE          secret key to sign immediately (or set $ADDON_SIGNING_KEY)
  --bump              bump release number when signing (implied if release missing)
  --replace-key       allow replacing a different key in FOLDER/publisher.pub";

#[derive(Debug, PartialEq)]
enum Command {
    Help,
    Serve(Box<ServeArgs>),
    Healthcheck {
        addr: SocketAddr,
        tcp_only: bool,
    },
    Keygen { out: PathBuf },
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
struct PublishQuotaFlags {
    max_addons_per_user: Option<usize>,
    max_total_addons: Option<usize>,
    max_user_storage_bytes: Option<u64>,
    max_total_storage_bytes: Option<u64>,
    pending_ttl: Option<Duration>,
}

#[derive(Debug, PartialEq)]
struct ServeArgs {
    dir: PathBuf,
    bind: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
    max_connections: usize,
    max_connections_per_ip: usize,
    discord_guild: Option<String>,
    discord_roles: Vec<String>,
    require_auth: bool,
    auth_client_updates: bool,
    public_url: Option<String>,
    discord_cache_secs: u64,
    discord_grace_secs: u64,
    publish_key: Option<PathBuf>,
    publish_data_key: Option<PathBuf>,
    publish_reviewer_roles: Vec<String>,
    publish_allowed_roles: Vec<String>,
    publish_review_updates: bool,
    publish_dir: Option<PathBuf>,
    publish_quotas: PublishQuotaFlags,
    trusted_proxies: Vec<std::net::IpAddr>,
    metrics_token: Option<String>,
    dev_auth: bool,
    dev_user: Option<String>,
    dev_user_id: Option<String>,
    dev_no_reviewer: bool,
}

fn value(args: &mut impl Iterator<Item = String>, flag: &str, what: &str) -> anyhow::Result<String> {
    args.next().with_context(|| format!("{flag} needs {what}\n\n{USAGE}"))
}

fn parse_args(args: impl IntoIterator<Item = String>) -> anyhow::Result<Command> {
    let mut args = args.into_iter().peekable();
    let sub = match args.peek().map(String::as_str) {
        Some("serve" | "healthcheck" | "keygen" | "sign" | "sign-data" | "watch-data" | "verify" | "pack" | "help") => {
            args.next().unwrap()
        }
        _ => "serve".to_string(),
    };
    let defaults = Limits::default();
    let mut dir = PathBuf::from("addons");
    let mut bind: SocketAddr = "127.0.0.1:3000".parse()?;
    let mut max_connections = defaults.max_connections;
    let mut max_connections_per_ip = defaults.max_connections_per_ip;
    let mut discord_guild: Option<String> = None;
    let mut discord_roles: Vec<String> = Vec::new();
    let mut require_auth = false;
    let mut auth_client_updates = false;
    let mut public_url: Option<String> = None;
    let mut discord_cache_secs: u64 = 300;
    let mut discord_grace_secs: u64 = 3600;
    let mut publish_key: Option<PathBuf> = None;
    let mut publish_data_key: Option<PathBuf> = None;
    let mut publish_reviewer_roles: Vec<String> = Vec::new();
    let mut publish_allowed_roles: Vec<String> = Vec::new();
    let mut publish_review_updates = false;
    let mut publish_dir: Option<PathBuf> = None;
    let mut publish_quotas = PublishQuotaFlags::default();
    let mut trusted_proxies: Vec<std::net::IpAddr> = Vec::new();
    let mut metrics_token: Option<String> = None;
    let mut dev_auth = false;
    let mut dev_user: Option<String> = None;
    let mut dev_user_id: Option<String> = None;
    let mut dev_no_reviewer = false;
    let mut health_addr: SocketAddr = "127.0.0.1:3000".parse()?;
    let mut health_tcp = false;
    let (mut cert, mut key, mut dev_http) = (None, None, false);
    let (mut out, mut replace_key, mut force, mut client, mut ids) = (None, false, false, false, Vec::new());
    let mut watch_interval_secs: u64 = 5;
    let mut watch_debounce_ms: u64 = 300;
    let mut watch_expires_in_days: Option<u64> = None;
    let (mut bump, mut only_changed, mut version) = (false, false, None);
    let (mut expires_at, mut dedicated_client_key, mut json_out) = (None, false, None);
    let (mut pack_dir, mut pack_id, mut pack_path) = (None, None, None);
    while let Some(arg) = args.next() {
        match (sub.as_str(), arg.as_str()) {
            (_, "-h" | "--help") | ("help", _) => return Ok(Command::Help),
            ("serve" | "sign" | "sign-data" | "watch-data" | "verify" | "pack", "--dir") => {
                dir = value(&mut args, "--dir", "a folder")?.into()
            }
            ("serve", "--bind") => {
                bind = value(&mut args, "--bind", "an address such as 0.0.0.0:3000")?
                    .parse()
                    .context("--bind needs an address such as 0.0.0.0:3000")?
            }
            ("serve", "--max-connections") => {
                max_connections = value(&mut args, "--max-connections", "a positive integer")?
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n >= 1)
                    .context("--max-connections must be at least 1")?;
            }
            ("serve", "--max-connections-per-ip") => {
                max_connections_per_ip = value(&mut args, "--max-connections-per-ip", "a non-negative integer")?
                    .parse::<usize>()
                    .context("--max-connections-per-ip must be 0 or a positive integer")?;
            }
            ("serve", "--trusted-proxy") => {
                let ip: std::net::IpAddr = value(&mut args, "--trusted-proxy", "a proxy IP address")?
                    .parse()
                    .context("--trusted-proxy must be a valid IPv4 or IPv6 address")?;
                trusted_proxies.push(ip);
            }
            ("serve", "--tls-cert") => cert = Some(PathBuf::from(value(&mut args, "--tls-cert", "a PEM file")?)),
            ("serve", "--tls-key") => key = Some(PathBuf::from(value(&mut args, "--tls-key", "a PEM file")?)),
            ("serve", "--dev-http") => dev_http = true,
            ("serve", "--discord-guild") => {
                discord_guild = Some(value(&mut args, "--discord-guild", "a Discord server snowflake ID")?)
            }
            ("serve", "--discord-role") => {
                discord_roles.push(value(&mut args, "--discord-role", "a Discord role snowflake ID")?)
            }
            ("serve", "--require-auth") => require_auth = true,
            ("serve", "--auth-client-updates") => auth_client_updates = true,
            ("serve", "--public-url") => {
                public_url = Some(value(&mut args, "--public-url", "an https:// URL")?)
            }
            ("serve", "--discord-cache-secs") => {
                discord_cache_secs = value(&mut args, "--discord-cache-secs", "seconds")?
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| (5..=86_400).contains(&n))
                    .context("--discord-cache-secs must be between 5 and 86400")?;
            }
            ("serve", "--discord-grace-secs") => {
                discord_grace_secs = value(&mut args, "--discord-grace-secs", "seconds")?
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n <= 86_400)
                    .context("--discord-grace-secs must be between 0 and 86400")?;
            }
            ("serve", "--publish-key") => {
                publish_key = Some(PathBuf::from(value(&mut args, "--publish-key", "a secret key file")?));
            }
            ("serve", "--publish-data-key") => {
                publish_data_key = Some(PathBuf::from(value(
                    &mut args,
                    "--publish-data-key",
                    "a data secret key file",
                )?));
            }
            ("serve", "--publish-reviewer-role") => {
                publish_reviewer_roles.push(value(
                    &mut args,
                    "--publish-reviewer-role",
                    "a Discord role snowflake ID",
                )?);
            }
            ("serve", "--publish-allowed-role") => {
                publish_allowed_roles.push(value(
                    &mut args,
                    "--publish-allowed-role",
                    "a Discord role snowflake ID",
                )?);
            }
            ("serve", "--publish-review-updates") => publish_review_updates = true,
            ("serve" | "verify", "--publish-dir") => {
                publish_dir = Some(PathBuf::from(value(&mut args, "--publish-dir", "a folder")?));
            }
            ("serve", "--publish-max-addons-per-user") => {
                publish_quotas.max_addons_per_user = Some(
                    value(&mut args, "--publish-max-addons-per-user", "a non-negative integer")?
                        .parse::<usize>()
                        .context("--publish-max-addons-per-user must be 0 or a positive integer")?,
                );
            }
            ("serve", "--publish-max-total-addons") => {
                publish_quotas.max_total_addons = Some(
                    value(&mut args, "--publish-max-total-addons", "a non-negative integer")?
                        .parse::<usize>()
                        .context("--publish-max-total-addons must be 0 or a positive integer")?,
                );
            }
            ("serve", "--publish-max-user-storage-mib") => {
                let mib = value(&mut args, "--publish-max-user-storage-mib", "MiB")?
                    .parse::<u64>()
                    .context("--publish-max-user-storage-mib must be 0 or a positive integer")?;
                publish_quotas.max_user_storage_bytes = Some(mib.saturating_mul(1024 * 1024));
            }
            ("serve", "--publish-max-total-storage-mib") => {
                let mib = value(&mut args, "--publish-max-total-storage-mib", "MiB")?
                    .parse::<u64>()
                    .context("--publish-max-total-storage-mib must be 0 or a positive integer")?;
                publish_quotas.max_total_storage_bytes = Some(mib.saturating_mul(1024 * 1024));
            }
            ("serve", "--publish-pending-ttl-hours") => {
                let hours = value(&mut args, "--publish-pending-ttl-hours", "hours")?
                    .parse::<u64>()
                    .context("--publish-pending-ttl-hours must be 0 or a positive integer")?;
                publish_quotas.pending_ttl = Some(Duration::from_secs(hours.saturating_mul(3600)));
            }
            ("serve", "--metrics-token") => {
                metrics_token = Some(value(&mut args, "--metrics-token", "a bearer token")?);
            }
            ("serve", "--dev-auth") => dev_auth = true,
            ("serve", "--dev-user") => {
                dev_user = Some(value(&mut args, "--dev-user", "a dev username")?);
            }
            ("serve", "--dev-user-id") => {
                dev_user_id = Some(value(&mut args, "--dev-user-id", "a 15-22 digit numeric ID")?);
            }
            ("serve", "--dev-no-reviewer") => dev_no_reviewer = true,
            ("healthcheck", "--addr") => {
                health_addr = value(&mut args, "--addr", "an address such as 127.0.0.1:3000")?
                    .parse()
                    .context("--addr needs an address such as 127.0.0.1:3000")?
            }
            ("healthcheck", "--tcp") => health_tcp = true,
            ("keygen", "--out") => out = Some(PathBuf::from(value(&mut args, "--out", "a file name")?)),
            ("sign" | "sign-data" | "watch-data" | "pack", "--key") => {
                key = Some(PathBuf::from(value(&mut args, "--key", "a key file")?))
            }
            ("sign" | "sign-data" | "watch-data" | "pack", "--replace-key") => replace_key = true,
            ("sign-data", "--force") => force = true,
            ("watch-data", "--interval") => {
                watch_interval_secs = value(&mut args, "--interval", "seconds")?
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| (1..=3600).contains(&n))
                    .context("--interval must be between 1 and 3600 seconds")?;
            }
            ("watch-data", "--debounce-ms") => {
                watch_debounce_ms = value(&mut args, "--debounce-ms", "milliseconds")?
                    .parse::<u64>()
                    .ok()
                    .filter(|&n| n <= 5000)
                    .context("--debounce-ms must be between 0 and 5000")?;
            }
            ("sign", "--client") => client = true,
            ("sign", "--json-out") => {
                json_out = Some(PathBuf::from(value(&mut args, "--json-out", "a JSON output file")?))
            }
            ("sign", "--dedicated-key") => dedicated_client_key = true,
            ("sign" | "sign-data", "--expires-at") => {
                let raw = value(&mut args, "--expires-at", "a UTC timestamp like 2027-01-01T00:00:00Z")?;
                if addon_shared::parse_utc_timestamp_secs(&raw).is_none() {
                    bail!("--expires-at {raw:?} must be a UTC ISO-8601 timestamp like 2027-01-01T00:00:00Z");
                }
                expires_at = Some(raw);
            }
            ("sign" | "sign-data", "--expires-in-days") => {
                let days: u64 = value(&mut args, "--expires-in-days", "a positive number of days")?
                    .parse()
                    .ok()
                    .filter(|&d| (1..=3650).contains(&d))
                    .context("--expires-in-days must be between 1 and 3650")?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                expires_at = Some(addon_shared::format_utc_timestamp_secs(now + (days as i64) * 86_400));
            }
            ("watch-data", "--expires-in-days") => {
                let days: u64 = value(&mut args, "--expires-in-days", "a positive number of days")?
                    .parse()
                    .ok()
                    .filter(|&d| (1..=3650).contains(&d))
                    .context("--expires-in-days must be between 1 and 3650")?;
                watch_expires_in_days = Some(days);
            }
            ("sign" | "pack", "--bump") => bump = true,
            ("sign", "--changed") => only_changed = true,
            ("sign" | "pack", "--version") => version = Some(value(&mut args, "--version", "a version string")?),
            ("pack", "--id") => pack_id = Some(value(&mut args, "--id", "an addon id")?),
            ("pack", "--path") => pack_path = Some(value(&mut args, "--path", "an in-game folder name")?),
            ("pack", p) if !p.starts_with('-') && pack_dir.is_none() => pack_dir = Some(PathBuf::from(p)),
            ("sign" | "sign-data", id) if !id.starts_with('-') => ids.push(id.to_string()),
            (sub, other) => bail!("unknown argument {other:?} for {sub}\n\n{USAGE}"),
        }
    }
    match sub.as_str() {
        "help" => Ok(Command::Help),
        "serve" => {
            let tls = match (cert, key, dev_http) {
                (Some(cert), Some(key), false) => Some((cert, key)),
                (None, None, true) => None,
                (None, None, false) => bail!(
                    "addon-server serves HTTPS: give --tls-cert CERT.pem and --tls-key KEY.pem.\n\
                     For development only, --dev-http serves plain HTTP instead.\n\n{USAGE}"
                ),
                (Some(_), None, _) | (None, Some(_), _) => {
                    bail!("--tls-cert and --tls-key go together; give both\n\n{USAGE}")
                }
                (Some(_), Some(_), true) => {
                    bail!("--dev-http turns HTTPS off; don't combine it with --tls-cert/--tls-key\n\n{USAGE}")
                }
            };
            if dev_auth {
                if tls.is_some() {
                    bail!("--dev-auth requires --dev-http (it is strictly for local development)");
                }
                if !bind.ip().is_loopback() {
                    bail!(
                        "--dev-auth may only bind to a loopback address like 127.0.0.1:3000 (got {bind})"
                    );
                }
                if discord_guild.is_some() {
                    bail!("--dev-auth cannot be combined with --discord-guild");
                }
            }
            Ok(Command::Serve(Box::new(ServeArgs {
                dir,
                bind,
                tls,
                max_connections,
                max_connections_per_ip,
                discord_guild,
                discord_roles,
                require_auth,
                auth_client_updates,
                public_url,
                discord_cache_secs,
                discord_grace_secs,
                publish_key,
                publish_data_key,
                publish_reviewer_roles,
                publish_allowed_roles,
                publish_review_updates,
                publish_dir,
                publish_quotas,
                trusted_proxies,
                metrics_token,
                dev_auth,
                dev_user,
                dev_user_id,
                dev_no_reviewer,
            })))
        }
        "healthcheck" => Ok(Command::Healthcheck {
            addr: health_addr,
            tcp_only: health_tcp,
        }),
        "keygen" => Ok(Command::Keygen {
            out: out.with_context(|| format!("keygen needs --out FILE\n\n{USAGE}"))?,
        }),
        "sign" => {
            if json_out.is_some() && !client {
                bail!("--json-out requires --client\n\n{USAGE}");
            }
            Ok(Command::Sign {
                key,
                dir,
                ids,
                options: SignOptions {
                    replace_key,
                    bump,
                    only_changed,
                    version,
                    expires_at,
                    dedicated_client_key,
                },
                client,
                json_out,
            })
        }
        "sign-data" => Ok(Command::SignData {
            key,
            dir,
            ids,
            replace_key,
            force,
            expires_at,
        }),
        "watch-data" => Ok(Command::WatchData {
            key,
            dir,
            interval_secs: watch_interval_secs,
            debounce_ms: watch_debounce_ms,
            replace_key,
            expires_in_days: watch_expires_in_days,
        }),
        "verify" => Ok(Command::Verify { dir, publish_dir }),
        "pack" => Ok(Command::Pack {
            options: PackOptions {
                addon_dir: pack_dir.with_context(|| format!("pack needs <ADDON_DIR>\n\n{USAGE}"))?,
                out_dir: dir,
                id: pack_id,
                path: pack_path,
                version,
                bump,
                replace_key,
            },
            key,
        }),
        _ => unreachable!(),
    }
}

fn resolve_signing_key_path(flag: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(path) = flag {
        return Ok(path);
    }
    if let Some(env_path) = std::env::var_os("ADDON_SIGNING_KEY").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_path));
    }
    bail!("sign needs --key FILE (or set the ADDON_SIGNING_KEY environment variable)\n\n{USAGE}");
}

fn resolve_data_signing_key_path(flag: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(path) = flag {
        return Ok(path);
    }
    if let Some(env_path) = std::env::var_os("ADDON_DATA_SIGNING_KEY").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_path));
    }
    bail!("sign-data/watch-data needs --key FILE (or set the ADDON_DATA_SIGNING_KEY environment variable)\n\n{USAGE}");
}

fn env_secret(name: &str) -> anyhow::Result<Option<String>> {
    let file_var = format!("{name}_FILE");
    if let Some(path) = std::env::var_os(&file_var).filter(|v| !v.is_empty()) {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {file_var} ({})", PathBuf::from(&path).display()))?;
        return Ok(Some(text.trim().to_string()));
    }
    Ok(std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

fn env_bool(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

const DEV_DEFAULT_USER_ID: &str = "100000000000000001";
const DEV_DEFAULT_USERNAME: &str = "dev-local";
const DEV_DEFAULT_REVIEWER_ROLE: &str = "999000000000000001";

fn merge_role_list(cli_roles: &[String], env_var: &str) -> Vec<String> {
    let mut roles = cli_roles.to_vec();
    if let Ok(raw) = std::env::var(env_var) {
        for part in raw.split([',', ' ', '\t']) {
            let t = part.trim();
            if !t.is_empty() && !roles.iter().any(|r| r == t) {
                roles.push(t.to_string());
            }
        }
    }
    roles
}

fn build_discord_auth(args: &ServeArgs) -> anyhow::Result<Option<Arc<DiscordAuth>>> {
    if args.dev_auth {
        if args.tls.is_some() || !args.bind.ip().is_loopback() {
            bail!("--dev-auth requires --dev-http and a loopback --bind address");
        }
        if args.discord_guild.is_some() || env_secret("DISCORD_GUILD_ID")?.is_some() {
            bail!("--dev-auth cannot be combined with --discord-guild / DISCORD_GUILD_ID");
        }
        let user = addon_shared::AuthUser {
            id: args
                .dev_user_id
                .clone()
                .unwrap_or_else(|| DEV_DEFAULT_USER_ID.into()),
            username: args
                .dev_user
                .clone()
                .unwrap_or_else(|| DEV_DEFAULT_USERNAME.into()),
        };
        let mut roles = merge_role_list(&args.publish_allowed_roles, "PUBLISH_ALLOWED_ROLES");
        if !args.dev_no_reviewer {
            let reviewer_roles = merge_role_list(&args.publish_reviewer_roles, "PUBLISH_REVIEWER_ROLES");
            if reviewer_roles.is_empty() {
                if !roles.iter().any(|r| r == DEV_DEFAULT_REVIEWER_ROLE) {
                    roles.push(DEV_DEFAULT_REVIEWER_ROLE.into());
                }
            } else {
                for r in reviewer_roles {
                    if !roles.contains(&r) {
                        roles.push(r);
                    }
                }
            }
        }
        return Ok(Some(Arc::new(DiscordAuth::new_dev(user, roles)?)));
    }
    let guild_id = match args.discord_guild.clone() {
        Some(g) => Some(g),
        None => env_secret("DISCORD_GUILD_ID")?,
    };
    let Some(guild_id) = guild_id else {
        return Ok(None);
    };
    let mut required_roles = args.discord_roles.clone();
    if let Ok(raw) = std::env::var("DISCORD_REQUIRED_ROLES") {
        for part in raw.split([',', ' ', '\t']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !required_roles.iter().any(|r| r == trimmed) {
                required_roles.push(trimmed.to_string());
            }
        }
    }
    let require_auth_all = args.require_auth || env_bool("ADDON_REQUIRE_AUTH");
    let auth_client_updates = args.auth_client_updates || env_bool("ADDON_AUTH_CLIENT_UPDATES");
    let public_url = match args.public_url.clone() {
        Some(u) => Some(u),
        None => env_secret("ADDON_PUBLIC_URL")?,
    }
    .context("Discord auth requires --public-url URL (or ADDON_PUBLIC_URL)")?;
    let client_id = env_secret("DISCORD_CLIENT_ID")?
        .context("Discord auth requires DISCORD_CLIENT_ID (or DISCORD_CLIENT_ID_FILE)")?;
    let client_secret = env_secret("DISCORD_CLIENT_SECRET")?
        .context("Discord auth requires DISCORD_CLIENT_SECRET (or DISCORD_CLIENT_SECRET_FILE)")?;
    let bot_token = env_secret("DISCORD_BOT_TOKEN")?
        .context("Discord auth requires DISCORD_BOT_TOKEN (or DISCORD_BOT_TOKEN_FILE)")?;
    let session_secret_str = env_secret("AUTH_SESSION_SECRET")?
        .context("Discord auth requires AUTH_SESSION_SECRET (or AUTH_SESSION_SECRET_FILE, at least 32 bytes)")?;

    let cfg = DiscordAuthConfig {
        guild_id,
        required_roles,
        require_auth_all,
        auth_client_updates,
        client_id,
        client_secret,
        bot_token,
        session_secret: session_secret_str.into_bytes(),
        public_url,
        role_cache_ttl: Duration::from_secs(args.discord_cache_secs),
        outage_grace_ttl: Duration::from_secs(args.discord_grace_secs),
        session_ttl: Duration::from_secs(30 * 86_400),
        discord_api_base: "https://discord.com/api/v10".into(),
        discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
    };
    let mut proxies = args.trusted_proxies.clone();
    if let Ok(raw) = std::env::var("ADDON_TRUSTED_PROXIES") {
        for part in raw.split([',', ' ', '\t']) {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                let ip: std::net::IpAddr = trimmed
                    .parse()
                    .with_context(|| format!("invalid IP {trimmed:?} in ADDON_TRUSTED_PROXIES"))?;
                if !proxies.contains(&ip) {
                    proxies.push(ip);
                }
            }
        }
    }
    Ok(Some(Arc::new(DiscordAuth::new(cfg)?.with_trusted_proxies(proxies))))
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> anyhow::Result<()> {
    match parse_args(std::env::args().skip(1))? {
        Command::Help => println!("{USAGE}"),
        Command::Serve(args) => serve(*args).await?,
        Command::Healthcheck { addr, tcp_only } => healthcheck(addr, tcp_only).await?,
        Command::Keygen { out } => keygen(&out)?,
        Command::Pack { options, key } => {
            let key_path = key.or_else(|| {
                std::env::var_os("ADDON_SIGNING_KEY")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            });
            let secret = match key_path {
                Some(p) => {
                    let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
                    Some(parse_secret_key(&text).with_context(|| {
                        format!("{} is not a secret key made by 'addon-server keygen'", p.display())
                    })?)
                }
                None => None,
            };
            let report = pack_addon(&options, secret.as_ref()).await?;
            println!(
                "packed {} ({} file{}) -> {}",
                report.id,
                report.file_count,
                if report.file_count == 1 { "" } else { "s" },
                report.zip_path.display()
            );
            if report.skipped_symlinks > 0 {
                println!(
                    "note: skipped {} symlink{} inside {}",
                    report.skipped_symlinks,
                    if report.skipped_symlinks == 1 { "" } else { "s" },
                    options.addon_dir.display()
                );
            }
            println!("updated {}", report.kdl_path.display());
            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
            if let Some(info) = &report.signed {
                println!(
                    "signed {} (release {}, version {}, sha256 {})",
                    info.id,
                    info.release.unwrap_or_default(),
                    info.version,
                    info.sha256
                );
            }
        }
        Command::Verify { dir, publish_dir } => {
            let report = verify_dir_with_publish(&dir, publish_dir.as_deref()).await?;
            println!("publisher key: {}", report.public_key);
            for entry in &report.addons {
                let rel = entry.release.map_or("-".to_string(), |r| r.to_string());
                match &entry.status {
                    VerifyStatus::Ok => {
                        println!("  OK       {} (release {}, version {})", entry.id, rel, entry.version);
                    }
                    VerifyStatus::Unsigned => {
                        println!("  UNSIGNED {} (release {}, version {})", entry.id, rel, entry.version);
                    }
                    VerifyStatus::Invalid(why) => {
                        println!("  INVALID  {} (release {}, version {}): {why}", entry.id, rel, entry.version);
                    }
                    VerifyStatus::Error(why) => {
                        println!("  ERROR    {}: {why}", entry.id);
                    }
                }
            }
            if let Some(c) = &report.client {
                let rel = c.release.map_or("-".to_string(), |r| r.to_string());
                match &c.status {
                    VerifyStatus::Ok => println!("  OK       client (release {}, version {})", rel, c.version),
                    VerifyStatus::Unsigned => println!("  UNSIGNED client (release {}, version {})", rel, c.version),
                    VerifyStatus::Invalid(why) => println!("  INVALID  client (release {}, version {}): {why}", rel, c.version),
                    VerifyStatus::Error(why) => println!("  ERROR    client: {why}"),
                }
            }
            if report.publish_checked {
                if report.publish_issues.is_empty() {
                    println!("  OK       publish database & staged submissions consistent");
                } else {
                    for issue in &report.publish_issues {
                        println!("  INVALID  publish state: {issue}");
                    }
                }
            }
            if !report.all_ok() {
                bail!("one or more entries failed verification");
            }
        }
        Command::SignData {
            key,
            dir,
            ids,
            replace_key,
            force,
            expires_at,
        } => {
            let key = resolve_data_signing_key_path(key)?;
            let text = std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?;
            let secret = parse_secret_key(&text).with_context(|| {
                format!("{} is not a secret key made by 'addon-server keygen'", key.display())
            })?;
            let report = sign_data_addons_with_expiry(
                &dir,
                &secret,
                &ids,
                replace_key,
                force,
                expires_at.as_deref(),
            )
            .await?;
            for (id, rel) in &report.signed {
                println!("signed live data {id} (data release {rel})");
            }
            for id in &report.skipped {
                println!("unchanged live data {id} (skipped)");
            }
            if report.signed.is_empty() && report.skipped.is_empty() {
                println!("no addons with live=#true synced files found in {}", dir.display());
            }
            println!(
                "data public key in {}: {}",
                dir.join(addon_server::DATA_KEY_FILE).display(),
                format_public_key(&secret.verifying_key())
            );
        }
        Command::WatchData {
            key,
            dir,
            interval_secs,
            debounce_ms,
            replace_key,
            expires_in_days,
        } => {
            let key = resolve_data_signing_key_path(key)?;
            let text = std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?;
            let secret = parse_secret_key(&text).with_context(|| {
                format!("{} is not a secret key made by 'addon-server keygen'", key.display())
            })?;
            let debounce = Duration::from_millis(debounce_ms);
            println!(
                "Watching {} for live=#true data changes every {}s (debounce {}ms, data key: {})",
                dir.display(),
                interval_secs,
                debounce_ms,
                format_public_key(&secret.verifying_key())
            );
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_snapshot = None;
            loop {
                tokio::select! {
                    _ = wait_for_shutdown_signal() => {
                        println!("Stopping watch-data.");
                        break;
                    }
                    _ = ticker.tick() => {
                        let current = snapshot_live_files(&dir).await;
                        if last_snapshot.as_ref() != Some(&current)
                            && !debounce.is_zero()
                            && !wait_for_stable_live_files(&dir, debounce).await
                        {
                            eprintln!("watch-data: live files still changing, deferring signing to next tick");
                            continue;
                        }
                        let rolling_exp = expires_in_days.map(|days| {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs() as i64;
                            addon_shared::format_utc_timestamp_secs(now + (days as i64) * 86_400)
                        });
                        match sign_data_addons_with_expiry(
                            &dir,
                            &secret,
                            &[],
                            replace_key,
                            false,
                            rolling_exp.as_deref(),
                        )
                        .await
                        {
                            Ok(report) => {
                                last_snapshot = Some(snapshot_live_files(&dir).await);
                                for (id, rel) in &report.signed {
                                    println!("signed live data {id} (data release {rel})");
                                }
                            }
                            Err(e) => eprintln!("watch-data warning: {e:#}"),
                        }
                    }
                }
            }
        }
        Command::Sign {
            key,
            dir,
            ids,
            options,
            client,
            json_out,
        } => {
            let key = resolve_signing_key_path(key)?;
            let text = std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?;
            let secret = parse_secret_key(&text).with_context(|| {
                format!("{} is not a secret key made by 'addon-server keygen'", key.display())
            })?;
            let sign_client_too = client || (ids.is_empty() && has_client_release(&dir));
            if !client {
                match sign_addons_with_options(&dir, &secret, &ids, &options).await {
                    Ok(report) => {
                        for info in &report.signed {
                            println!(
                                "signed {} (release {}, version {}, sha256 {})",
                                info.id,
                                info.release.unwrap_or_default(),
                                info.version,
                                info.sha256
                            );
                        }
                        for id in &report.skipped {
                            println!("unchanged {id} (skipped)");
                        }
                    }
                    // Allow client-only folders with no addon zips.
                    Err(_) if ids.is_empty() && sign_client_too && !has_any_addon_zip(&dir) => {}
                    Err(e) => return Err(e),
                }
            }
            if sign_client_too {
                let mut client_opts = options.clone();
                if !client && options.bump && options.version.is_none() {
                    client_opts.only_changed = true;
                }
                match sign_client_release_with_options(&dir, &secret, &client_opts).await? {
                    Some(rel) => {
                        let targets: Vec<&str> = rel.targets.iter().map(|t| t.target.as_str()).collect();
                        println!(
                            "signed client release {} (release {}, targets: {})",
                            rel.version,
                            rel.release,
                            targets.join(", ")
                        );
                        if let Some(out_path) = &json_out {
                            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                                std::fs::create_dir_all(parent)
                                    .with_context(|| format!("creating {}", parent.display()))?;
                            }
                            let mut json = serde_json::to_string_pretty(&rel)
                                .context("serializing signed client release JSON")?;
                            json.push('\n');
                            std::fs::write(out_path, json)
                                .with_context(|| format!("writing {}", out_path.display()))?;
                            println!("wrote signed manifest to {}", out_path.display());
                        }
                    }
                    None => println!("unchanged client release (skipped)"),
                }
            }
            let pub_file = if client
                && (options.dedicated_client_key
                    || dir
                        .join(addon_server::CLIENT_DIR)
                        .join(addon_server::CLIENT_PUBLISHER_KEY_FILE)
                        .is_file())
            {
                dir.join(addon_server::CLIENT_DIR)
                    .join(addon_server::CLIENT_PUBLISHER_KEY_FILE)
            } else {
                dir.join(addon_server::PUBLISHER_KEY_FILE)
            };
            println!(
                "public key in {}: {}",
                pub_file.display(),
                format_public_key(&secret.verifying_key())
            );
        }
    }
    Ok(())
}

fn build_publish_service(
    args: &ServeArgs,
    auth: Option<&Arc<DiscordAuth>>,
) -> anyhow::Result<Option<Arc<PublishService>>> {
    let key_path = args.publish_key.clone().or_else(|| {
        std::env::var_os("ADDON_PUBLISH_SIGNING_KEY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let Some(key_path) = key_path else {
        return Ok(None);
    };
    if auth.is_none() {
        bail!("--publish-key / ADDON_PUBLISH_SIGNING_KEY requires Discord auth (--discord-guild) or --dev-auth");
    }
    if std::fs::symlink_metadata(&key_path)
        .with_context(|| format!("inspecting publish signing key {}", key_path.display()))?
        .file_type()
        .is_symlink()
    {
        bail!("refusing to read symlinked publish signing key {}", key_path.display());
    }
    let mut key_bytes = std::fs::read(&key_path)
        .with_context(|| format!("reading publish signing key {}", key_path.display()))?;
    let parsed_key = std::str::from_utf8(&key_bytes)
        .ok()
        .and_then(parse_secret_key);
    zeroize_bytes(&mut key_bytes);
    let signing_key = parsed_key.with_context(|| {
        format!(
            "{} is not a secret key made by 'addon-server keygen'",
            key_path.display()
        )
    })?;
    if !args.dir.is_dir() {
        std::fs::create_dir_all(&args.dir)
            .with_context(|| format!("creating addon folder {}", args.dir.display()))?;
    }
    let pub_path = args.dir.join(addon_server::PUBLISHER_KEY_FILE);
    if let Ok(existing_pub) = std::fs::read_to_string(&pub_path) {
        if addon_shared::parse_public_key(&existing_pub) != Some(signing_key.verifying_key()) {
            bail!(
                "{} does not match --publish-key ({}); refusing to start with mismatched signing key",
                pub_path.display(),
                format_public_key(&signing_key.verifying_key())
            );
        }
    } else if !pub_path.exists() {
        let pub_line = format!("{}\n", format_public_key(&signing_key.verifying_key()));
        std::fs::write(&pub_path, pub_line)
            .with_context(|| format!("writing {}", pub_path.display()))?;
    }
    let mut reviewer_roles = merge_role_list(&args.publish_reviewer_roles, "PUBLISH_REVIEWER_ROLES");
    if args.dev_auth && reviewer_roles.is_empty() {
        reviewer_roles.push(DEV_DEFAULT_REVIEWER_ROLE.into());
    }
    let allowed_roles = merge_role_list(&args.publish_allowed_roles, "PUBLISH_ALLOWED_ROLES");
    let review_updates = args.publish_review_updates || env_bool("PUBLISH_REVIEW_UPDATES");
    let state_dir = args
        .publish_dir
        .clone()
        .or_else(|| {
            std::env::var_os("PUBLISH_STATE_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| args.dir.join(".publish"));
    let mut quotas = PublishQuotas::default();
    if let Some(n) = args.publish_quotas.max_addons_per_user {
        quotas.max_addons_per_user = n;
    } else if let Ok(v) = std::env::var("PUBLISH_MAX_ADDONS_PER_USER") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            quotas.max_addons_per_user = trimmed
                .parse::<usize>()
                .with_context(|| format!("invalid PUBLISH_MAX_ADDONS_PER_USER {trimmed:?}"))?;
        }
    }
    if let Some(n) = args.publish_quotas.max_total_addons {
        quotas.max_total_addons = n;
    } else if let Ok(v) = std::env::var("PUBLISH_MAX_TOTAL_ADDONS") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            quotas.max_total_addons = trimmed
                .parse::<usize>()
                .with_context(|| format!("invalid PUBLISH_MAX_TOTAL_ADDONS {trimmed:?}"))?;
        }
    }
    if let Some(b) = args.publish_quotas.max_user_storage_bytes {
        quotas.max_user_storage_bytes = b;
    } else if let Ok(v) = std::env::var("PUBLISH_MAX_USER_STORAGE_MIB") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let mib = trimmed
                .parse::<u64>()
                .with_context(|| format!("invalid PUBLISH_MAX_USER_STORAGE_MIB {trimmed:?}"))?;
            quotas.max_user_storage_bytes = mib.saturating_mul(1024 * 1024);
        }
    }
    if let Some(b) = args.publish_quotas.max_total_storage_bytes {
        quotas.max_total_storage_bytes = b;
    } else if let Ok(v) = std::env::var("PUBLISH_MAX_TOTAL_STORAGE_MIB") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let mib = trimmed
                .parse::<u64>()
                .with_context(|| format!("invalid PUBLISH_MAX_TOTAL_STORAGE_MIB {trimmed:?}"))?;
            quotas.max_total_storage_bytes = mib.saturating_mul(1024 * 1024);
        }
    }
    if let Some(ttl) = args.publish_quotas.pending_ttl {
        quotas.pending_ttl = ttl;
    } else if let Ok(v) = std::env::var("PUBLISH_PENDING_TTL_HOURS") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            let hours = trimmed
                .parse::<u64>()
                .with_context(|| format!("invalid PUBLISH_PENDING_TTL_HOURS {trimmed:?}"))?;
            quotas.pending_ttl = Duration::from_secs(hours.saturating_mul(3600));
        }
    }
    let data_key_path = args.publish_data_key.clone().or_else(|| {
        std::env::var_os("ADDON_PUBLISH_DATA_SIGNING_KEY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let data_signing_key = match data_key_path {
        Some(dk_path) => {
            if std::fs::symlink_metadata(&dk_path)
                .with_context(|| format!("inspecting publish data signing key {}", dk_path.display()))?
                .file_type()
                .is_symlink()
            {
                bail!("refusing to read symlinked publish data signing key {}", dk_path.display());
            }
            let mut dk_bytes = std::fs::read(&dk_path)
                .with_context(|| format!("reading publish data signing key {}", dk_path.display()))?;
            let parsed_dk = std::str::from_utf8(&dk_bytes)
                .ok()
                .and_then(parse_secret_key);
            zeroize_bytes(&mut dk_bytes);
            Some(parsed_dk.with_context(|| {
                format!(
                    "{} is not a secret key made by 'addon-server keygen'",
                    dk_path.display()
                )
            })?)
        }
        None => None,
    };
    let cfg = PublishConfig {
        signing_key,
        data_signing_key,
        reviewer_roles,
        allowed_roles,
        review_updates,
        state_dir,
    };
    Ok(Some(Arc::new(PublishService::new(cfg)?.with_quotas(quotas))))
}

async fn serve(args: ServeArgs) -> anyhow::Result<()> {
    let transport = match &args.tls {
        Some((cert, key)) => Transport::Https(load_tls(cert, key)?),
        None => Transport::DevHttp,
    };
    let auth = build_discord_auth(&args)?;
    let publish = build_publish_service(&args, auth.as_ref())?;
    if !args.dir.is_dir() {
        std::fs::create_dir_all(&args.dir)
            .with_context(|| format!("creating addon folder {}", args.dir.display()))?;
    }
    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("listening on {}", args.bind))?;
    let scheme = match transport {
        Transport::Https(_) => "https",
        Transport::DevHttp => {
            eprintln!(
                "WARNING: --dev-http serves plain HTTP. Use --tls-cert/--tls-key or terminate TLS \
                 at a reverse proxy in front of an internal/loopback bind."
            );
            "http"
        }
    };
    println!(
        "Serving addons from {} on {scheme}://{}",
        args.dir.canonicalize().unwrap_or(args.dir.clone()).display(),
        args.bind
    );
    if let Some(ref a) = auth {
        if let Some(dev) = a.dev_member() {
            eprintln!(
                "WARNING: --dev-auth is active (loopback development only). Every request authenticates as @{} (id={}, reviewer={}).",
                dev.user.username,
                dev.user.id,
                !args.dev_no_reviewer
            );
        } else {
            let cfg = a.config();
            println!(
                "Discord auth enabled for guild {} (require_all={}, client_updates_gated={}, cache={}s, grace={}s)",
                cfg.guild_id,
                cfg.require_auth_all,
                cfg.auth_client_updates,
                cfg.role_cache_ttl.as_secs(),
                cfg.outage_grace_ttl.as_secs(),
            );
        }
    }
    if publish.is_some() {
        println!("Per-server addon publishing & review queue enabled");
    }
    let handle = axum_server::Handle::new();
    let on_signal = handle.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        on_signal.graceful_shutdown(Some(Duration::from_secs(10)));
    });
    let metrics_token = match args.metrics_token.clone() {
        Some(t) => Some(t),
        None => env_secret("ADDON_METRICS_TOKEN")?,
    };
    let limits = Limits {
        max_connections: args.max_connections,
        max_connections_per_ip: args.max_connections_per_ip,
        metrics_token,
        ..Limits::default()
    };
    serve_with_options(listener, args.dir, transport, limits, handle, auth, publish).await?;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn healthcheck(addr: SocketAddr, tcp_only: bool) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let timeout = Duration::from_secs(3);
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .with_context(|| format!("timed out connecting to {addr}"))?
        .with_context(|| format!("connecting to {addr}"))?;
    if tcp_only {
        return Ok(());
    }
    tokio::time::timeout(
        timeout,
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
    .await
    .context("timed out writing /healthz request")?
    .context("writing /healthz request")?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, stream.read(&mut buf))
        .await
        .context("timed out reading /healthz response")?
        .context("reading /healthz response")?;
    let head = std::str::from_utf8(&buf[..n]).unwrap_or("");
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        bail!("unexpected healthcheck response from {addr}: {:?}", head.lines().next().unwrap_or(""))
    }
}

fn keygen(out: &Path) -> anyhow::Result<()> {
    let mut pub_path = out.as_os_str().to_owned();
    pub_path.push(".pub");
    let pub_path = PathBuf::from(pub_path);
    for path in [out, pub_path.as_path()] {
        if path.symlink_metadata().is_ok() {
            bail!("{} already exists; not overwriting it", path.display());
        }
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("getting random bytes from the OS: {e}"))?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    zeroize_bytes(&mut seed);
    let public = format_public_key(&key.verifying_key());
    let mut secret_buf = format!("{}\n", format_secret_key(&key)).into_bytes();
    let write_res = write_new(out, &secret_buf, 0o600);
    zeroize_bytes(&mut secret_buf);
    write_res?;
    write_new(&pub_path, format!("{public}\n").as_bytes(), 0o644)?;
    println!("secret key: {} (keep it private, off the server)", out.display());
    #[cfg(windows)]
    println!(
        "note: on Windows, restrict NTFS permissions on the secret key (e.g. icacls \"{}\" /inheritance:r /grant:r \"%USERNAME%:R\")",
        out.display()
    );
    println!("public key: {} in {}", public, pub_path.display());
    Ok(())
}

fn write_new(path: &Path, contents: &[u8], mode: u32) -> anyhow::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path).with_context(|| format!("creating {}", path.display()))?;
    file.write_all(contents).with_context(|| format!("writing {}", path.display()))?;
    file.sync_all().with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn has_any_addon_zip(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("zip"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> anyhow::Result<Command> {
        parse_args(args.iter().map(|s| s.to_string()))
    }

    fn serve_args(cmd: Command) -> ServeArgs {
        match cmd {
            Command::Serve(args) => *args,
            other => panic!("expected serve, got {other:?}"),
        }
    }

    #[test]
    fn serve_needs_a_certificate_or_dev_http() {
        for args in [&[][..], &["--dir", "x"], &["serve"], &["serve", "--bind", "0.0.0.0:1"]] {
            let err = parse(args).unwrap_err().to_string();
            assert!(err.contains("--tls-cert") && err.contains("--dev-http"), "{args:?}: {err}");
        }
        for args in [
            &["--tls-cert", "c.pem"][..],
            &["--tls-key", "k.pem"],
            &["--tls-cert", "c.pem", "--dev-http"],
            &["--tls-cert", "c.pem", "--tls-key", "k.pem", "--dev-http"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn serve_arguments() {
        let defaults = Limits::default();
        let args = serve_args(parse(&["--dir", "example-addons", "--dev-http"]).unwrap());
        assert_eq!(args, ServeArgs {
            dir: "example-addons".into(),
            bind: "127.0.0.1:3000".parse().unwrap(),
            tls: None,
            max_connections: defaults.max_connections,
            max_connections_per_ip: defaults.max_connections_per_ip,
            discord_guild: None,
            discord_roles: vec![],
            require_auth: false,
            auth_client_updates: false,
            public_url: None,
            discord_cache_secs: 300,
            discord_grace_secs: 3600,
            publish_key: None,
            publish_data_key: None,
            publish_reviewer_roles: Vec::new(),
            publish_allowed_roles: Vec::new(),
            publish_review_updates: false,
            publish_dir: None,
            publish_quotas: PublishQuotaFlags::default(),
            trusted_proxies: Vec::new(),
            metrics_token: None,
            dev_auth: false,
            dev_user: None,
            dev_user_id: None,
            dev_no_reviewer: false,
        });
        let args = serve_args(
            parse(&[
                "serve",
                "--bind",
                "0.0.0.0:8443",
                "--max-connections",
                "1024",
                "--max-connections-per-ip",
                "0",
                "--discord-guild",
                "123456789012345678",
                "--discord-role",
                "222222222222222222",
                "--require-auth",
                "--auth-client-updates",
                "--public-url",
                "https://addons.example.com",
                "--discord-cache-secs",
                "120",
                "--discord-grace-secs",
                "1800",
                "--tls-key",
                "k.pem",
                "--tls-cert",
                "c.pem",
            ])
            .unwrap(),
        );
        assert_eq!(args, ServeArgs {
            dir: "addons".into(),
            bind: "0.0.0.0:8443".parse().unwrap(),
            tls: Some(("c.pem".into(), "k.pem".into())),
            max_connections: 1024,
            max_connections_per_ip: 0,
            discord_guild: Some("123456789012345678".into()),
            discord_roles: vec!["222222222222222222".into()],
            require_auth: true,
            auth_client_updates: true,
            public_url: Some("https://addons.example.com".into()),
            discord_cache_secs: 120,
            discord_grace_secs: 1800,
            publish_key: None,
            publish_data_key: None,
            publish_reviewer_roles: Vec::new(),
            publish_allowed_roles: Vec::new(),
            publish_review_updates: false,
            publish_dir: None,
            publish_quotas: PublishQuotaFlags::default(),
            trusted_proxies: Vec::new(),
            metrics_token: None,
            dev_auth: false,
            dev_user: None,
            dev_user_id: None,
            dev_no_reviewer: false,
        });
        assert_eq!(
            parse(&["sign-data", "--key", "data.key", "--dir", "d", "--force", "a"]).unwrap(),
            Command::SignData {
                key: Some("data.key".into()),
                dir: "d".into(),
                ids: vec!["a".into()],
                replace_key: false,
                force: true,
                expires_at: None,
            }
        );
        assert_eq!(
            parse(&[
                "watch-data",
                "--key",
                "data.key",
                "--dir",
                "d",
                "--interval",
                "10",
                "--debounce-ms",
                "500"
            ])
            .unwrap(),
            Command::WatchData {
                key: Some("data.key".into()),
                dir: "d".into(),
                interval_secs: 10,
                debounce_ms: 500,
                replace_key: false,
                expires_in_days: None,
            }
        );
        assert_eq!(
            parse(&["healthcheck", "--addr", "127.0.0.1:3443", "--tcp"]).unwrap(),
            Command::Healthcheck {
                addr: "127.0.0.1:3443".parse().unwrap(),
                tcp_only: true,
            }
        );
        assert!(parse(&["--max-connections", "0", "--dev-http"]).is_err());
        assert!(parse(&["--bind", "nonsense", "--dev-http"]).is_err());
        assert!(parse(&["--dev-http", "--bogus"]).is_err());
        assert!(parse(&["--dev-http", "extra"]).is_err());
        // --dev-auth safety guards: requires --dev-http, loopback bind, and no --discord-guild.
        assert!(parse(&["--dev-auth", "--tls-cert", "c.pem", "--tls-key", "k.pem"]).is_err());
        assert!(parse(&["--dev-http", "--dev-auth", "--bind", "0.0.0.0:3000"]).is_err());
        assert!(parse(&["--dev-http", "--dev-auth", "--discord-guild", "123456789012345678"]).is_err());
        let dev_args = serve_args(
            parse(&["--dev-http", "--dev-auth", "--dev-user", "tester", "--dev-no-reviewer"]).unwrap(),
        );
        assert!(dev_args.dev_auth);
        assert_eq!(dev_args.dev_user.as_deref(), Some("tester"));
        assert!(dev_args.dev_no_reviewer);
        assert_eq!(parse(&["--help"]).unwrap(), Command::Help);
        assert_eq!(parse(&["sign", "-h"]).unwrap(), Command::Help);
        assert_eq!(parse(&["help"]).unwrap(), Command::Help);
    }

    #[test]
    fn keygen_and_sign_arguments() {
        assert_eq!(parse(&["keygen", "--out", "k"]).unwrap(), Command::Keygen { out: "k".into() });
        assert!(parse(&["keygen"]).is_err());
        assert!(parse(&["keygen", "--out"]).is_err());
        assert_eq!(
            parse(&["sign", "--key", "k", "--dir", "d", "a", "b", "--replace-key", "--bump", "--changed"]).unwrap(),
            Command::Sign {
                key: Some("k".into()),
                dir: "d".into(),
                ids: vec!["a".into(), "b".into()],
                options: SignOptions {
                    replace_key: true,
                    bump: true,
                    only_changed: true,
                    version: None,
                    expires_at: None,
                    dedicated_client_key: false,
                },
                client: false,
                json_out: None,
            }
        );
        assert_eq!(
            parse(&[
                "sign",
                "--key",
                "k",
                "--client",
                "--dedicated-key",
                "--expires-at",
                "2028-01-01T00:00:00Z",
                "--bump",
                "--version",
                "0.3.0",
                "--json-out",
                "dist/client-release.json"
            ])
            .unwrap(),
            Command::Sign {
                key: Some("k".into()),
                dir: "addons".into(),
                ids: vec![],
                options: SignOptions {
                    replace_key: false,
                    bump: true,
                    only_changed: false,
                    version: Some("0.3.0".into()),
                    expires_at: Some("2028-01-01T00:00:00Z".into()),
                    dedicated_client_key: true,
                },
                client: true,
                json_out: Some("dist/client-release.json".into()),
            }
        );
        assert!(parse(&["sign", "--key", "k", "--json-out", "out.json"]).is_err());
        assert_eq!(
            parse(&["sign", "--bump", "a"]).unwrap(),
            Command::Sign {
                key: None,
                dir: "addons".into(),
                ids: vec!["a".into()],
                options: SignOptions {
                    replace_key: false,
                    bump: true,
                    only_changed: false,
                    version: None,
                    expires_at: None,
                    dedicated_client_key: false,
                },
                client: false,
                json_out: None,
            }
        );
        assert_eq!(
            parse(&["verify", "--dir", "example-addons"]).unwrap(),
            Command::Verify {
                dir: "example-addons".into(),
                publish_dir: None,
            }
        );
        assert_eq!(
            parse(&["pack", "./MyAddon", "--dir", "out", "--id", "my-addon", "--bump", "--key", "k"]).unwrap(),
            Command::Pack {
                options: PackOptions {
                    addon_dir: "./MyAddon".into(),
                    out_dir: "out".into(),
                    id: Some("my-addon".into()),
                    path: None,
                    version: None,
                    bump: true,
                    replace_key: false,
                },
                key: Some("k".into()),
            }
        );
        assert!(parse(&["pack"]).is_err());
        assert!(parse(&["sign", "--key", "k", "--dev-http"]).is_err());
    }

    #[test]
    fn keygen_writes_a_private_key_once() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("publisher.key");
        keygen(&out).unwrap();
        let secret = parse_secret_key(&std::fs::read_to_string(&out).unwrap()).unwrap();
        let public = std::fs::read_to_string(dir.path().join("publisher.key.pub")).unwrap();
        assert_eq!(addon_shared::parse_public_key(&public).unwrap(), secret.verifying_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(keygen(&out).is_err());
        assert_eq!(parse_secret_key(&std::fs::read_to_string(&out).unwrap()).unwrap().to_bytes(), secret.to_bytes());
        keygen(&dir.path().join("second.key")).unwrap();
        let second = std::fs::read_to_string(dir.path().join("second.key")).unwrap();
        assert_ne!(parse_secret_key(&second).unwrap().to_bytes(), secret.to_bytes());
    }
}
