//! CLI entrypoint for serving, packing, signing, and verifying addon repositories.

#![forbid(unsafe_code)]

mod cli;
mod server_config;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use addon_server::{
    auth::{DiscordAuth, DiscordAuthConfig},
    has_client_release, load_tls, pack_addon,
    publish::{PublishConfig, PublishQuotas, PublishService},
    serve_with_options, sign_addons_with_options, sign_client_release_with_options, sign_data_addons_with_expiry,
    sign_data_addons_with_rolling_expiry, snapshot_live_files, verify_dir_with_publish, wait_for_stable_live_files,
    Limits, Transport, VerifyStatus,
};
use addon_shared::{format_public_key, format_secret_key, parse_secret_key};
use anyhow::{bail, Context};
use zeroize::Zeroizing;

#[cfg(test)]
use crate::cli::PublishQuotaFlags;
use crate::cli::{parse_args_with_options, Command, ServeArgs};
#[cfg(test)]
use crate::server_config::ConfigSecrets;
#[cfg(test)]
use addon_server::{PackOptions, SignOptions};

fn resolve_signing_key_path(flag: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(path) = flag {
        return Ok(path);
    }
    if let Some(env_path) = std::env::var_os("ADDON_SIGNING_KEY").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_path));
    }
    bail!("sign needs --key FILE (or set the ADDON_SIGNING_KEY environment variable)");
}

fn resolve_data_signing_key_path(flag: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(path) = flag {
        return Ok(path);
    }
    if let Some(env_path) = std::env::var_os("ADDON_DATA_SIGNING_KEY").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_path));
    }
    bail!("sign-data/watch-data needs --key FILE (or set the ADDON_DATA_SIGNING_KEY environment variable)");
}

fn read_secret_key_file(path: &Path, label: &str) -> anyhow::Result<ed25519_dalek::SigningKey> {
    if std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {label} {}", path.display()))?
        .file_type()
        .is_symlink()
    {
        bail!("refusing to read symlinked {label} {}", path.display());
    }
    let bytes = Zeroizing::new(std::fs::read(path).with_context(|| format!("reading {label} {}", path.display()))?);
    let parsed = std::str::from_utf8(&bytes).ok().and_then(parse_secret_key);
    parsed.with_context(|| format!("{} is not a secret key made by 'addon-server keygen'", path.display()))
}

fn env_secret(name: &str) -> anyhow::Result<Option<String>> {
    let file_var = format!("{name}_FILE");
    if let Some(path) = std::env::var_os(&file_var).filter(|v| !v.is_empty()) {
        let text = Zeroizing::new(
            std::fs::read_to_string(&path)
                .with_context(|| format!("reading {file_var} ({})", PathBuf::from(&path).display()))?,
        );
        let trimmed = text.trim();
        return Ok((!trimmed.is_empty()).then(|| trimmed.to_string()));
    }
    Ok(std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()))
}

const DEV_DEFAULT_USER_ID: &str = "100000000000000001";
const DEV_DEFAULT_USERNAME: &str = "dev-local";
const DEV_DEFAULT_REVIEWER_ROLE: &str = "999000000000000001";

fn resolve_with_env_file(
    cli_or_env: Option<String>,
    env_name: &str,
    from_cfg: Option<String>,
) -> anyhow::Result<Option<String>> {
    if let Some(v) = cli_or_env {
        return Ok(Some(v));
    }
    if let Some(v) = env_secret(env_name)? {
        return Ok(Some(v));
    }
    Ok(from_cfg)
}

fn build_discord_auth(args: &mut ServeArgs) -> anyhow::Result<Option<Arc<DiscordAuth>>> {
    if args.dev_auth {
        if args.tls.is_some() || !args.bind.ip().is_loopback() {
            bail!("--dev-auth requires --dev-http and a loopback --bind address");
        }
        if args.discord_guild.is_some()
            || args.discord_guild_from_cfg.is_some()
            || env_secret("DISCORD_GUILD_ID")?.is_some()
        {
            bail!("--dev-auth cannot be combined with --discord-guild / DISCORD_GUILD_ID");
        }
        let user = addon_shared::AuthUser {
            id: args.dev_user_id.clone().unwrap_or_else(|| DEV_DEFAULT_USER_ID.into()),
            username: args.dev_user.clone().unwrap_or_else(|| DEV_DEFAULT_USERNAME.into()),
        };
        let mut roles = args.publish_allowed_roles.clone();
        if !args.dev_no_reviewer {
            if args.publish_reviewer_roles.is_empty() {
                if !roles.iter().any(|r| r == DEV_DEFAULT_REVIEWER_ROLE) {
                    roles.push(DEV_DEFAULT_REVIEWER_ROLE.into());
                }
            } else {
                for r in &args.publish_reviewer_roles {
                    if !roles.contains(r) {
                        roles.push(r.clone());
                    }
                }
            }
        }
        return Ok(Some(Arc::new(DiscordAuth::new_dev(user, roles)?)));
    }
    let guild_id = resolve_with_env_file(
        args.discord_guild.take(),
        "DISCORD_GUILD_ID",
        args.discord_guild_from_cfg.take(),
    )?;
    let Some(guild_id) = guild_id else {
        return Ok(None);
    };
    let public_url = resolve_with_env_file(
        args.public_url.take(),
        "ADDON_PUBLIC_URL",
        args.public_url_from_cfg.take(),
    )?
    .context("Discord auth requires --public-url URL (or ADDON_PUBLIC_URL / public-url in addon-server.kdl)")?;
    let client_id = env_secret("DISCORD_CLIENT_ID")?
        .or_else(|| args.discord_client_id_from_cfg.take())
        .context("Discord auth requires DISCORD_CLIENT_ID (or DISCORD_CLIENT_ID_FILE / discord-client-id in addon-server.kdl)")?;
    let client_secret = env_secret("DISCORD_CLIENT_SECRET")?
        .or_else(|| args.cfg_secrets.discord_client_secret.take())
        .context("Discord auth requires DISCORD_CLIENT_SECRET (or DISCORD_CLIENT_SECRET_FILE / discord-client-secret in addon-server.kdl)")?;
    let bot_token = env_secret("DISCORD_BOT_TOKEN")?
        .or_else(|| args.cfg_secrets.discord_bot_token.take())
        .context("Discord auth requires DISCORD_BOT_TOKEN (or DISCORD_BOT_TOKEN_FILE / discord-bot-token in addon-server.kdl)")?;
    let session_secret_str = env_secret("AUTH_SESSION_SECRET")?
        .or_else(|| args.cfg_secrets.auth_session_secret.take())
        .context("Discord auth requires AUTH_SESSION_SECRET (or AUTH_SESSION_SECRET_FILE / auth-session-secret in addon-server.kdl, at least 32 bytes)")?;

    let cfg = DiscordAuthConfig {
        guild_id,
        required_roles: args.discord_roles.clone(),
        require_auth_all: args.require_auth,
        auth_client_updates: args.auth_client_updates,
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
    Ok(Some(Arc::new(
        DiscordAuth::new(cfg)?.with_trusted_proxies(args.trusted_proxies.clone()),
    )))
}

fn main() -> std::process::ExitCode {
    match run_sync() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run_sync() -> anyhow::Result<()> {
    match parse_args_with_options(std::env::args().skip(1), true)? {
        Command::Help(text) | Command::Version(text) => {
            print!("{text}");
            Ok(())
        }
        Command::Healthcheck { addr, tcp_only } => healthcheck(addr, tcp_only),
        Command::Keygen { out } => keygen(&out),
        other => {
            let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .max_blocking_threads(64)
                .enable_all()
                .build()
                .context("starting async runtime")?;
            rt.block_on(run_async(other))
        }
    }
}

async fn run_async(cmd: Command) -> anyhow::Result<()> {
    match cmd {
        Command::Help(_) | Command::Version(_) | Command::Healthcheck { .. } | Command::Keygen { .. } => {
            unreachable!("handled synchronously before starting Tokio")
        }
        Command::Serve(args) => serve(*args).await?,
        Command::Pack { options, key } => {
            let secret = match key {
                Some(p) => Some(read_secret_key_file(&p, "signing key")?),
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
            if !report.api_notes.is_empty() {
                println!("api notes (advisory: api.lua does not include all valid AAC API files):");
                for note in &report.api_notes {
                    println!("  {note}");
                }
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
                        println!(
                            "  INVALID  {} (release {}, version {}): {why}",
                            entry.id, rel, entry.version
                        );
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
                    VerifyStatus::Invalid(why) => {
                        println!("  INVALID  client (release {}, version {}): {why}", rel, c.version)
                    }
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
            let secret = read_secret_key_file(&key, "data signing key")?;
            let report =
                sign_data_addons_with_expiry(&dir, &secret, &ids, replace_key, force, expires_at.as_deref()).await?;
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
            let secret = read_secret_key_file(&key, "data signing key")?;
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
                        if last_snapshot.as_ref() == Some(&current) && expires_in_days.is_none() {
                            continue;
                        }
                        if last_snapshot.as_ref() != Some(&current)
                            && !debounce.is_zero()
                            && !wait_for_stable_live_files(&dir, debounce).await
                        {
                            eprintln!("watch-data: live files still changing, deferring signing to next tick");
                            continue;
                        }
                        let (rolling_exp, renew_threshold) = match expires_in_days {
                            Some(days) => {
                                let ttl_secs = (days as i64).saturating_mul(86_400);
                                let now = addon_shared::now_unix_secs();
                                let exp = addon_shared::format_utc_timestamp_secs(now.saturating_add(ttl_secs));
                                (Some(exp), Some((ttl_secs / 2).max(1)))
                            }
                            None => (None, None),
                        };
                        match sign_data_addons_with_rolling_expiry(
                            &dir,
                            &secret,
                            &[],
                            replace_key,
                            false,
                            rolling_exp.as_deref(),
                            renew_threshold,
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
            let secret = read_secret_key_file(&key, "signing key")?;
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
                            let mut json =
                                serde_json::to_string_pretty(&rel).context("serializing signed client release JSON")?;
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
    args: &mut ServeArgs,
    auth: Option<&Arc<DiscordAuth>>,
) -> anyhow::Result<Option<Arc<PublishService>>> {
    let Some(key_path) = args.publish_key.as_ref() else {
        return Ok(None);
    };
    if auth.is_none() {
        bail!("--publish-key / ADDON_PUBLISH_SIGNING_KEY requires Discord auth (--discord-guild) or --dev-auth");
    }
    let signing_key = read_secret_key_file(key_path, "publish signing key")?;
    if !args.dir.is_dir() {
        std::fs::create_dir_all(&args.dir).with_context(|| format!("creating addon folder {}", args.dir.display()))?;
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
        std::fs::write(&pub_path, pub_line).with_context(|| format!("writing {}", pub_path.display()))?;
    }
    let mut reviewer_roles = args.publish_reviewer_roles.clone();
    if args.dev_auth && reviewer_roles.is_empty() {
        reviewer_roles.push(DEV_DEFAULT_REVIEWER_ROLE.into());
    }
    let state_dir = args.publish_dir.clone().unwrap_or_else(|| args.dir.join(".publish"));
    let mut quotas = PublishQuotas::default();
    if let Some(n) = args.publish_quotas.max_addons_per_user {
        quotas.max_addons_per_user = n;
    }
    if let Some(n) = args.publish_quotas.max_total_addons {
        quotas.max_total_addons = n;
    }
    if let Some(b) = args.publish_quotas.max_user_storage_bytes {
        quotas.max_user_storage_bytes = b;
    }
    if let Some(b) = args.publish_quotas.max_total_storage_bytes {
        quotas.max_total_storage_bytes = b;
    }
    if let Some(ttl) = args.publish_quotas.pending_ttl {
        quotas.pending_ttl = ttl;
    }
    let data_signing_key = match args.publish_data_key.as_ref() {
        Some(dk_path) => Some(read_secret_key_file(dk_path, "publish data signing key")?),
        None => None,
    };
    let webhook_url = resolve_with_env_file(
        args.publish_webhook_url.take().map(|mut z| std::mem::take(&mut *z)),
        "PUBLISH_WEBHOOK_URL",
        args.cfg_secrets.publish_webhook_url.take(),
    )?;
    let cfg = PublishConfig {
        signing_key,
        data_signing_key,
        reviewer_roles,
        allowed_roles: args.publish_allowed_roles.clone(),
        review_updates: args.publish_review_updates,
        state_dir,
    };
    let mut svc = PublishService::new(cfg)?.with_quotas(quotas);
    if let Some(ref url) = webhook_url {
        svc = svc.with_webhook_url(url, args.tls.is_none())?;
    }
    Ok(Some(Arc::new(svc)))
}

fn init_serve_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("addon_server=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn serve(mut args: ServeArgs) -> anyhow::Result<()> {
    init_serve_tracing();
    if let Some(ref cfg_path) = args.config_loaded_from {
        tracing::info!(path = %cfg_path.display(), "loaded server config");
    }
    let transport = match &args.tls {
        Some((cert, key)) => Transport::Https(load_tls(cert, key)?),
        None => Transport::DevHttp,
    };
    let auth = build_discord_auth(&mut args)?;
    let publish = build_publish_service(&mut args, auth.as_ref())?;
    if !args.dir.is_dir() {
        std::fs::create_dir_all(&args.dir).with_context(|| format!("creating addon folder {}", args.dir.display()))?;
    }
    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("listening on {}", args.bind))?;
    let scheme = match transport {
        Transport::Https(_) => "https",
        Transport::DevHttp => {
            tracing::warn!(
                "--dev-http serves plain HTTP; use --tls-cert/--tls-key or terminate TLS at a reverse proxy in front of an internal/loopback bind"
            );
            "http"
        }
    };
    let dir_display = args.dir.canonicalize().unwrap_or(args.dir.clone());
    tracing::info!(
        dir = %dir_display.display(),
        addr = %format!("{scheme}://{}", args.bind),
        "serving addons"
    );
    if let Some(ref a) = auth {
        if let Some(dev) = a.dev_member() {
            tracing::warn!(
                user = %dev.user.username,
                user_id = %dev.user.id,
                reviewer = !args.dev_no_reviewer,
                "--dev-auth is active (loopback development only)"
            );
        } else {
            let cfg = a.config();
            tracing::info!(
                guild_id = %cfg.guild_id,
                require_all = cfg.require_auth_all,
                client_updates_gated = cfg.auth_client_updates,
                cache_secs = cfg.role_cache_ttl.as_secs(),
                grace_secs = cfg.outage_grace_ttl.as_secs(),
                "Discord auth enabled"
            );
        }
    }
    if publish.is_some() {
        tracing::info!("per-server addon publishing & review queue enabled");
    }
    let handle = axum_server::Handle::new();
    let on_signal = handle.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("shutdown signal received; draining connections");
        on_signal.graceful_shutdown(Some(Duration::from_secs(10)));
    });
    let metrics_token = resolve_with_env_file(
        args.metrics_token.take().map(|mut z| std::mem::take(&mut *z)),
        "ADDON_METRICS_TOKEN",
        args.cfg_secrets.metrics_token.take(),
    )?;
    if let Some(ref icon_path) = args.icon {
        if let Err(why) = addon_server::validate_server_icon_path(icon_path) {
            tracing::warn!(path = %icon_path.display(), error = %why, "configured server --icon is invalid and will not be served");
        }
    }
    let limits = Limits {
        max_connections: args.max_connections,
        max_connections_per_ip: args.max_connections_per_ip,
        metrics_token,
        server_icon: args.icon.take(),
        listing_verify_freshness: Duration::from_millis(500),
        ..Limits::default()
    };
    let dir = std::mem::take(&mut args.dir);
    // Drop ServeArgs now so any remaining Zeroizing secret buffers are wiped before serving.
    drop(args);
    serve_with_options(listener, dir, transport, limits, handle, auth, publish).await?;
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

fn healthcheck(addr: SocketAddr, tcp_only: bool) -> anyhow::Result<()> {
    use std::io::{ErrorKind, Read, Write};
    let timeout = Duration::from_secs(3);
    let deadline = std::time::Instant::now() + timeout;
    let mut stream =
        std::net::TcpStream::connect_timeout(&addr, timeout).with_context(|| format!("connecting to {addr}"))?;
    if tcp_only {
        return Ok(());
    }
    let write_remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if write_remaining.is_zero() {
        bail!("timed out before writing /healthz request to {addr}");
    }
    let _ = stream.set_write_timeout(Some(write_remaining));
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .context("writing /healthz request")?;
    let mut buf = [0u8; 64];
    let mut total = 0usize;
    while total < buf.len() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            bail!("timed out reading /healthz response from {addr}");
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("reading /healthz response"),
        }
    }
    let head = std::str::from_utf8(&buf[..total]).unwrap_or("");
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let proto_ok = matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0"));
    let code_ok = parts.next() == Some("200");
    if proto_ok && code_ok {
        Ok(())
    } else {
        bail!("unexpected healthcheck response from {addr}: {first_line:?}")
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
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| anyhow::anyhow!("getting random bytes from the OS: {e}"))?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    drop(seed);
    let public = format_public_key(&key.verifying_key());
    let secret_buf = Zeroizing::new(format!("{}\n", format_secret_key(&key)).into_bytes());
    write_new(out, &secret_buf, 0o600)?;
    drop(secret_buf);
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
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("writing {}", path.display()))?;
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
        parse_args_with_options(args.iter().map(|s| s.to_string()), false)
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
            assert!(
                err.contains("--tls-cert") && err.contains("--dev-http"),
                "{args:?}: {err}"
            );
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
        assert_eq!(
            args,
            ServeArgs {
                config_loaded_from: None,
                dir: "example-addons".into(),
                icon: None,
                bind: "127.0.0.1:3000".parse().unwrap(),
                tls: None,
                max_connections: defaults.max_connections,
                max_connections_per_ip: defaults.max_connections_per_ip,
                discord_guild: None,
                discord_guild_from_cfg: None,
                discord_roles: vec![],
                require_auth: false,
                auth_client_updates: false,
                public_url: None,
                public_url_from_cfg: None,
                discord_cache_secs: 300,
                discord_grace_secs: 3600,
                discord_client_id_from_cfg: None,
                cfg_secrets: ConfigSecrets::default(),
                publish_key: None,
                publish_data_key: None,
                publish_reviewer_roles: Vec::new(),
                publish_allowed_roles: Vec::new(),
                publish_review_updates: false,
                publish_dir: None,
                publish_quotas: PublishQuotaFlags::default(),
                publish_webhook_url: None,
                trusted_proxies: Vec::new(),
                metrics_token: None,
                dev_auth: false,
                dev_user: None,
                dev_user_id: None,
                dev_no_reviewer: false,
            }
        );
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
        assert_eq!(
            args,
            ServeArgs {
                config_loaded_from: None,
                dir: "addons".into(),
                icon: None,
                bind: "0.0.0.0:8443".parse().unwrap(),
                tls: Some(("c.pem".into(), "k.pem".into())),
                max_connections: 1024,
                max_connections_per_ip: 0,
                discord_guild: Some("123456789012345678".into()),
                discord_guild_from_cfg: None,
                discord_roles: vec!["222222222222222222".into()],
                require_auth: true,
                auth_client_updates: true,
                public_url: Some("https://addons.example.com".into()),
                public_url_from_cfg: None,
                discord_cache_secs: 120,
                discord_grace_secs: 1800,
                discord_client_id_from_cfg: None,
                cfg_secrets: ConfigSecrets::default(),
                publish_key: None,
                publish_data_key: None,
                publish_reviewer_roles: Vec::new(),
                publish_allowed_roles: Vec::new(),
                publish_review_updates: false,
                publish_dir: None,
                publish_quotas: PublishQuotaFlags::default(),
                publish_webhook_url: None,
                trusted_proxies: Vec::new(),
                metrics_token: None,
                dev_auth: false,
                dev_user: None,
                dev_user_id: None,
                dev_no_reviewer: false,
            }
        );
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
        let dev_args =
            serve_args(parse(&["--dev-http", "--dev-auth", "--dev-user", "tester", "--dev-no-reviewer"]).unwrap());
        assert!(dev_args.dev_auth);
        assert_eq!(dev_args.dev_user.as_deref(), Some("tester"));
        assert!(dev_args.dev_no_reviewer);

        // Empty optional flag values (as produced by unset Docker env expansions) must resolve to defaults.
        let empty_env_like = serve_args(
            parse(&[
                "--dev-http",
                "--require-auth=",
                "--auth-client-updates=",
                "--publish-review-updates=",
                "--max-connections=",
                "--max-connections-per-ip=",
                "--publish-max-addons-per-user=",
                "--trusted-proxy=",
            ])
            .unwrap(),
        );
        assert!(!empty_env_like.require_auth);
        assert_eq!(empty_env_like.max_connections, defaults.max_connections);
        assert!(empty_env_like.trusted_proxies.is_empty());

        // CIDR trusted proxies parse cleanly.
        let cidr_args = serve_args(parse(&["--dev-http", "--trusted-proxy", "172.28.0.0/24"]).unwrap());
        assert_eq!(cidr_args.trusted_proxies.len(), 1);
        assert!(cidr_args.trusted_proxies[0].contains("172.28.0.42".parse().unwrap()));

        assert!(matches!(parse(&["--help"]).unwrap(), Command::Help(_)));
        assert!(matches!(parse(&["sign", "-h"]).unwrap(), Command::Help(_)));
        assert!(matches!(parse(&["help"]).unwrap(), Command::Help(_)));
    }

    #[test]
    fn server_config_file_defaults_and_cli_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("addon-server.kdl");
        std::fs::write(
            &cfg_path,
            r#"
dir "./my-addons"
bind "0.0.0.0:8443"
tls-cert "certs/fullchain.pem"
tls-key "certs/privkey.pem"
max-connections 1024
max-connections-per-ip 16
trusted-proxy "127.0.0.1" "::1"
discord-guild "123456789012345678"
discord-role "222222222222222222"
require-auth #true
public-url "https://addons.example.com"
publish-key "keys/publisher.key"
publish-data-key "keys/data.key"
publish-reviewer-role "333333333333333333"
publish-max-addons-per-user 40
"#,
        )
        .unwrap();

        // Loading purely from config file (no CLI flags other than --config).
        let cfg_str = cfg_path.to_string_lossy().into_owned();
        let loaded = serve_args(parse(&["--config", &cfg_str]).unwrap());
        assert_eq!(loaded.config_loaded_from.as_deref(), Some(cfg_path.as_path()));
        assert_eq!(loaded.dir, tmp.path().join("./my-addons"));
        assert_eq!(loaded.bind, "0.0.0.0:8443".parse().unwrap());
        assert_eq!(
            loaded.tls,
            Some((
                tmp.path().join("certs/fullchain.pem"),
                tmp.path().join("certs/privkey.pem")
            ))
        );
        assert_eq!(loaded.max_connections, 1024);
        assert_eq!(loaded.max_connections_per_ip, 16);
        assert_eq!(loaded.trusted_proxies.len(), 2);
        assert_eq!(loaded.discord_guild_from_cfg.as_deref(), Some("123456789012345678"));
        assert!(loaded.require_auth);
        assert_eq!(loaded.publish_key, Some(tmp.path().join("keys/publisher.key")));
        assert_eq!(loaded.publish_data_key, Some(tmp.path().join("keys/data.key")));
        assert_eq!(loaded.publish_quotas.max_addons_per_user, Some(40));

        // Secrets in ServeArgs must be redacted in Debug output.
        let secret_cfg = tmp.path().join("secrets.kdl");
        std::fs::write(
            &secret_cfg,
            r#"
dev-http #true
discord-client-secret "super-secret-client"
discord-bot-token "super-secret-bot"
auth-session-secret "super-secret-session-0123456789abcdef"
metrics-token "super-secret-metrics"
"#,
        )
        .unwrap();
        let secret_loaded = serve_args(parse(&["--config", &secret_cfg.to_string_lossy()]).unwrap());
        let dbg = format!("{secret_loaded:?}");
        for leak in [
            "super-secret-client",
            "super-secret-bot",
            "super-secret-session",
            "super-secret-metrics",
        ] {
            assert!(!dbg.contains(leak), "Debug output leaked secret {leak}: {dbg}");
        }
        assert!(dbg.contains("[REDACTED]"));

        // dev-auth must be rejected in addon-server.kdl (CLI-only).
        let dev_auth_cfg = tmp.path().join("dev-auth.kdl");
        std::fs::write(&dev_auth_cfg, "dev-http #true\ndev-auth #true\n").unwrap();
        assert!(parse(&["--config", &dev_auth_cfg.to_string_lossy()]).is_err());

        // CLI flags override config file values.
        let overridden = serve_args(
            parse(&[
                "--config",
                &cfg_str,
                "--bind",
                "127.0.0.1:4000",
                "--max-connections",
                "256",
                "--require-auth=false",
            ])
            .unwrap(),
        );
        assert_eq!(overridden.bind, "127.0.0.1:4000".parse().unwrap());
        assert_eq!(overridden.max_connections, 256);
        assert!(!overridden.require_auth);

        // Global --config works before or after non-serve subcommands too (inherits `dir`).
        assert_eq!(
            parse(&["--config", &cfg_str, "verify"]).unwrap(),
            Command::Verify {
                dir: tmp.path().join("./my-addons"),
                publish_dir: None,
            }
        );

        // Unknown KDL keys fail fast.
        let bad_cfg = tmp.path().join("bad.kdl");
        std::fs::write(&bad_cfg, "unknown-key \"oops\"\n").unwrap();
        assert!(parse(&["--config", &bad_cfg.to_string_lossy()]).is_err());

        // Missing explicit --config fails.
        assert!(parse(&["--config", &tmp.path().join("missing.kdl").to_string_lossy()]).is_err());

        // Optional server icon from addon-server.kdl and --icon CLI override.
        let icon_cfg = tmp.path().join("with-icon.kdl");
        std::fs::write(&icon_cfg, "dev-http #true\nicon \"assets/guild.png\"\n").unwrap();
        let icon_loaded = serve_args(parse(&["--config", &icon_cfg.to_string_lossy()]).unwrap());
        assert_eq!(icon_loaded.icon, Some(tmp.path().join("assets/guild.png")));
        let icon_overridden =
            serve_args(parse(&["--config", &icon_cfg.to_string_lossy(), "--icon", "custom.webp"]).unwrap());
        assert_eq!(icon_overridden.icon, Some(PathBuf::from("custom.webp")));
    }

    #[test]
    fn keygen_and_sign_arguments() {
        assert_eq!(
            parse(&["keygen", "--out", "k"]).unwrap(),
            Command::Keygen { out: "k".into() }
        );
        assert!(parse(&["keygen"]).is_err());
        assert!(parse(&["keygen", "--out"]).is_err());
        assert_eq!(
            parse(&[
                "sign",
                "--key",
                "k",
                "--dir",
                "d",
                "a",
                "b",
                "--replace-key",
                "--bump",
                "--changed"
            ])
            .unwrap(),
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
            parse(&[
                "pack",
                "./MyAddon",
                "--dir",
                "out",
                "--id",
                "my-addon",
                "--bump",
                "--key",
                "k"
            ])
            .unwrap(),
            Command::Pack {
                options: PackOptions {
                    addon_dir: "./MyAddon".into(),
                    out_dir: "out".into(),
                    id: Some("my-addon".into()),
                    path: None,
                    version: None,
                    bump: true,
                    replace_key: false,
                    check_api: false,
                    api_spec: None,
                },
                key: Some("k".into()),
            }
        );
        assert_eq!(
            parse(&["pack", "./MyAddon", "--check-api", "--api-spec", "custom_api.lua"]).unwrap(),
            Command::Pack {
                options: PackOptions {
                    addon_dir: "./MyAddon".into(),
                    out_dir: "addons".into(),
                    id: None,
                    path: None,
                    version: None,
                    bump: false,
                    replace_key: false,
                    check_api: true,
                    api_spec: Some("custom_api.lua".into()),
                },
                key: None,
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
        assert_eq!(
            parse_secret_key(&std::fs::read_to_string(&out).unwrap())
                .unwrap()
                .to_bytes(),
            secret.to_bytes()
        );
        keygen(&dir.path().join("second.key")).unwrap();
        let second = std::fs::read_to_string(dir.path().join("second.key")).unwrap();
        assert_ne!(parse_secret_key(&second).unwrap().to_bytes(), secret.to_bytes());
    }
}
