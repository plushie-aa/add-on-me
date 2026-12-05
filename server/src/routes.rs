//! HTTP routes and Axum handlers for ddon-server.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Instant};

use addon_shared::config::parse_client_release_config;
use addon_shared::{
    clean_rel_path, is_valid_target, AddonInfo, AuthInfo, DiscordPollRequest, DiscordStartRequest,
    AUTH_DISCORD_CALLBACK_PATH, AUTH_DISCORD_POLL_PATH, AUTH_DISCORD_START_PATH, AUTH_INFO_PATH,
    CLIENT_PUBLISHER_KEY_PATH, CLIENT_RELEASE_PATH, DATA_KEY_PATH, PUBLISHER_KEY_PATH,
};
use anyhow::Context;
use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, Path as UrlPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use sha2::{Digest, Sha256};
use tokio_util::io::ReaderStream;

use crate::{
    auth::{AccessPolicy, AuthFailure, DiscordAuth, VerifiedMember},
    catalog::{
        addon_requires_auth, check_client_signature, check_no_symlinks_under, check_signatures,
        collect_listing_stamps, files_dir, find, load_client_release, load_info_with_policy, policy_of,
        read_bounded_text, read_config, resolve_addon_icon, scan_with_policies, try_cached_listing, AppState,
        CachedListing, FileStamp, MAX_ICON_BYTES,
    },
    CLIENT_DIR, CLIENT_PUBLISHER_KEY_FILE, CLIENT_RELEASE_FILE, DATA_KEY_FILE, MAX_KDL_BYTES, MAX_SIG_BYTES,
    PUBLISHER_KEY_FILE,
};
/// Builds the router serving the addons in `dir`.
pub fn router(dir: PathBuf) -> Router {
    router_with_auth(dir, None)
}

/// Builds the router serving the addons in `dir` with optional Discord auth.
pub fn router_with_auth(dir: PathBuf, auth: Option<Arc<DiscordAuth>>) -> Router {
    const MAX_AUTH_POST_BYTES: usize = 4 * 1024;
    Router::new()
        .route("/healthz", get(healthz))
        .route(AUTH_INFO_PATH, get(auth_info))
        .route(
            AUTH_DISCORD_START_PATH,
            post(auth_discord_start).layer(DefaultBodyLimit::max(MAX_AUTH_POST_BYTES)),
        )
        .route(AUTH_DISCORD_CALLBACK_PATH, get(auth_discord_callback))
        .route(
            AUTH_DISCORD_POLL_PATH,
            post(auth_discord_poll).layer(DefaultBodyLimit::max(MAX_AUTH_POST_BYTES)),
        )
        .route("/api/addons", get(list_addons))
        .route("/api/addons/{id}", get(get_addon))
        .route("/api/addons/{id}/download", get(download_addon))
        .route("/api/addons/{id}/icon", get(download_addon_icon))
        .route("/api/addons/{id}/files/{*path}", get(download_synced_file))
        .route(PUBLISHER_KEY_PATH, get(publisher_key))
        .route(DATA_KEY_PATH, get(data_key))
        .route(CLIENT_PUBLISHER_KEY_PATH, get(client_publisher_key))
        .route(CLIENT_RELEASE_PATH, get(get_client_release))
        .route("/api/client/download/{target}", get(download_client_binary))
        .layer(middleware::from_fn(security_headers))
        .with_state(AppState::with_auth(dir, auth))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // Prevent proxies/CDNs from caching mutable manifests, keys, or health checks
    // (stale manifests could cause mismatched signature/hash pairs during rollout).
    let is_download = path.ends_with("/download")
        || path.ends_with("/icon")
        || path.contains("/files/")
        || path.starts_with("/api/client/download/");
    if !is_download {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    res
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "ok\n",
    )
}


pub(crate) enum ApiError {
    NotFound(&'static str),
    Auth(AuthFailure),
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError::Internal(e)
    }
}

impl From<AuthFailure> for ApiError {
    fn from(e: AuthFailure) -> Self {
        ApiError::Auth(e)
    }
}

const ADDON_NOT_FOUND: ApiError = ApiError::NotFound("addon not found");

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::NotFound(what) => (StatusCode::NOT_FOUND, what).into_response(),
            ApiError::Auth(failure) => {
                let status = failure.status();
                let msg = failure.message();
                if status == StatusCode::UNAUTHORIZED {
                    (
                        status,
                        [(header::WWW_AUTHENTICATE, "Bearer realm=\"addon-server\"")],
                        msg,
                    )
                        .into_response()
                } else {
                    (status, msg).into_response()
                }
            }
            ApiError::Internal(e) => {
                eprintln!("error: {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        }
    }
}

async fn authenticate_request(state: &AppState, headers: &HeaderMap) -> Result<Option<VerifiedMember>, ApiError> {
    let Some(ref auth) = state.auth else {
        return Ok(None);
    };
    Ok(auth.authenticate_optional(headers).await?)
}

fn check_addon_policy(
    state: &AppState,
    member: Option<&VerifiedMember>,
    policy: &AccessPolicy,
) -> Result<(), ApiError> {
    let Some(ref auth) = state.auth else {
        return Ok(());
    };
    Ok(auth.check_addon_access(member, policy)?)
}

async fn auth_info(State(state): State<AppState>, headers: HeaderMap) -> Json<AuthInfo> {
    match &state.auth {
        Some(auth) => Json(auth.auth_info(&headers).await),
        None => Json(AuthInfo {
            enabled: false,
            provider: None,
            required: false,
            user: None,
            status: None,
            message: None,
        }),
    }
}

async fn auth_discord_start(
    State(state): State<AppState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<DiscordStartRequest>,
) -> Response {
    let Some(ref auth) = state.auth else {
        return (StatusCode::NOT_FOUND, "Discord auth is not enabled").into_response();
    };
    let ip = connect.map(|Extension(ConnectInfo(addr))| addr.ip());
    if let Err(st) = auth.check_ip_rate_limit("start", ip) {
        return (st, "too many auth requests").into_response();
    }
    match auth.start_login_for_ip(req, ip) {
        Ok(resp) => Json(resp).into_response(),
        Err((st, msg)) => (st, msg).into_response(),
    }
}

#[derive(serde::Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn auth_discord_callback(
    State(state): State<AppState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(ref auth) = state.auth else {
        return (StatusCode::NOT_FOUND, "Discord auth is not enabled").into_response();
    };
    let ip = connect.map(|Extension(ConnectInfo(addr))| addr.ip());
    if let Err(st) = auth.check_ip_rate_limit("callback", ip) {
        return (st, "too many auth requests").into_response();
    }
    let (status, html) = auth
        .handle_callback(q.code.as_deref(), q.state.as_deref(), q.error.as_deref())
        .await;
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
        ],
        html,
    )
        .into_response()
}

async fn auth_discord_poll(
    State(state): State<AppState>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<DiscordPollRequest>,
) -> Response {
    let Some(ref auth) = state.auth else {
        return (StatusCode::NOT_FOUND, "Discord auth is not enabled").into_response();
    };
    let ip = connect.map(|Extension(ConnectInfo(addr))| addr.ip());
    if let Err(st) = auth.check_poll_rate_limit_for_ip(&req.login_id, ip) {
        return (st, "too many auth requests").into_response();
    }
    match auth.poll_login(req) {
        Ok(resp) => Json(resp).into_response(),
        Err((st, msg)) => (st, msg).into_response(),
    }
}


async fn list_addons(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let require_all = state.auth.as_ref().is_some_and(|a| a.config().require_auth_all);
    let member = match authenticate_request(&state, &headers).await {
        Ok(m) => m,
        Err(ApiError::Auth(
            AuthFailure::Unauthorized(_) | AuthFailure::Forbidden(_) | AuthFailure::Unavailable(_),
        )) if !require_all => {
            // On mixed public+private servers, an expired, revoked, or temporarily
            // unverifiable token falls back to anonymous visibility so public addons
            // stay reachable.
            None
        }
        Err(e) => return Err(e),
    };
    if require_all && member.is_none() {
        return Err(AuthFailure::Unauthorized("Discord sign-in required").into());
    }

    let cached_hit = if let Some(cached) = try_cached_listing(&state).await {
        Some(cached)
    } else {
        // Coalesce concurrent cache misses into a single directory scan.
        let _build_guard = state.listing_build.lock().await;
        if let Some(cached) = try_cached_listing(&state).await {
            Some(cached)
        } else {
            let dir_stamp = tokio::fs::metadata(&*state.dir).await.ok().map(|m| FileStamp::of(&m));
            let mut entries = Vec::new();
            let mut skipped_any = false;
            for (path, result) in scan_with_policies(&state).await? {
                match result {
                    Ok(pair) => entries.push(pair),
                    Err(e) => {
                        skipped_any = true;
                        eprintln!("skipping {}: {e:#}", path.display());
                    }
                }
            }
            let infos: Vec<AddonInfo> = entries.iter().map(|(i, _)| i.clone()).collect();
            check_signatures(&state, &infos).await;
            let public_json = if state.auth.is_none() {
                Some(serialize_json_with_etag(&infos)?)
            } else {
                None
            };
            if !skipped_any {
                if let Some(dir_stamp) = dir_stamp {
                    let file_stamps = Arc::new(collect_listing_stamps(&state, &infos).await);
                    let built = Arc::new(CachedListing {
                        built_at: Instant::now(),
                        dir_stamp,
                        file_stamps,
                        addons: entries,
                        public_json,
                    });
                    *state.listing_cache.lock().unwrap() = Some(built.clone());
                    Some(built)
                } else {
                    if let Some((body, etag)) = public_json {
                        return Ok(cached_json_response(&headers, &body, &etag, false));
                    }
                    return filter_and_respond(&state, &headers, member.as_ref(), &entries);
                }
            } else {
                *state.listing_cache.lock().unwrap() = None;
                if let Some((body, etag)) = public_json {
                    return Ok(cached_json_response(&headers, &body, &etag, false));
                }
                return filter_and_respond(&state, &headers, member.as_ref(), &entries);
            }
        }
    };

    let listing = cached_hit.expect("cached listing built above");
    // Fast path for public (no-auth) servers: serve pre-serialized JSON & ETag
    // with zero per-request cloning, serialization, or SHA-256 hashing.
    if state.auth.is_none() {
        if let Some((ref body, ref etag)) = listing.public_json {
            return Ok(cached_json_response(&headers, body, etag, false));
        }
    }

    filter_and_respond(&state, &headers, member.as_ref(), &listing.addons)
}

fn filter_and_respond(
    state: &AppState,
    headers: &HeaderMap,
    member: Option<&VerifiedMember>,
    addons: &[(AddonInfo, AccessPolicy)],
) -> Result<Response, ApiError> {
    // Filter the cached catalog per caller's verified Discord roles so
    // restricted addons are never leaked to unauthorized users.
    let visible: Vec<AddonInfo> = addons
        .iter()
        .filter(|(_, policy)| check_addon_policy(state, member, policy).is_ok())
        .map(|(info, policy)| {
            let mut info = info.clone();
            info.restricted = addon_requires_auth(state, policy);
            info
        })
        .collect();
    json_with_etag(headers, &visible, state.auth.is_some())
}

async fn get_client_release(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let vary_auth = state.auth.as_ref().is_some_and(|a| a.config().auth_client_updates);
    if vary_auth {
        let member = authenticate_request(&state, &headers).await?;
        if member.is_none() {
            return Err(AuthFailure::Unauthorized("Discord sign-in required").into());
        }
    }
    let Some((release, _)) = load_client_release(&state).await? else {
        return Err(ApiError::NotFound("no client release"));
    };
    check_client_signature(&state, &release).await;
    json_with_etag(&headers, &release, vary_auth)
}

fn serialize_json_with_etag<T: serde::Serialize>(
    value: &T,
) -> Result<(axum::body::Bytes, HeaderValue), ApiError> {
    let body = serde_json::to_vec(value).context("serializing JSON response")?;
    let digest = Sha256::digest(&body);
    let etag = format!("\"{}\"", hex::encode(&digest[..16]));
    let etag_val = HeaderValue::from_str(&etag).context("formatting ETag")?;
    Ok((axum::body::Bytes::from(body), etag_val))
}

fn cached_json_response(
    req_headers: &HeaderMap,
    body: &axum::body::Bytes,
    etag_val: &HeaderValue,
    vary_auth: bool,
) -> Response {
    let etag = etag_val.to_str().unwrap_or("");
    let matched = req_headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .any(|tag| tag == "*" || tag == etag || tag.strip_prefix("W/") == Some(etag));

    let mut res = if matched {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body.clone(),
        )
            .into_response()
    };
    res.headers_mut().insert(header::ETAG, etag_val.clone());
    if vary_auth {
        res.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Authorization"));
    }
    res
}

fn json_with_etag<T: serde::Serialize>(
    req_headers: &HeaderMap,
    value: &T,
    vary_auth: bool,
) -> Result<Response, ApiError> {
    let (body, etag_val) = serialize_json_with_etag(value)?;
    Ok(cached_json_response(req_headers, &body, &etag_val, vary_auth))
}

async fn download_client_binary(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(target): UrlPath<String>,
) -> Result<Response, ApiError> {
    let restricted = state.auth.as_ref().is_some_and(|a| a.config().auth_client_updates);
    if restricted {
        let member = authenticate_request(&state, &headers).await?;
        if member.is_none() {
            return Err(AuthFailure::Unauthorized("Discord sign-in required").into());
        }
    }
    if !is_valid_target(&target) {
        return Err(ApiError::NotFound("client target not found"));
    }
    let client_dir = state.dir.join(CLIENT_DIR);
    let config_path = client_dir.join(CLIENT_RELEASE_FILE);
    let Some(text) = read_bounded_text(&config_path, MAX_KDL_BYTES, "client release config").await? else {
        return Err(ApiError::NotFound("no client release"));
    };
    let config = parse_client_release_config(&text)
        .with_context(|| format!("in {}", config_path.display()))?;
    let Some((_, rel_file)) = config.targets.into_iter().find(|(t, _)| t == &target) else {
        return Err(ApiError::NotFound("client target not found"));
    };
    let file_path = match check_no_symlinks_under(&client_dir, &rel_file).await {
        Ok(p) => p,
        Err(_) => return Err(ApiError::NotFound("client target not found")),
    };
    let file = match tokio::fs::File::open(&file_path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::NotFound("client target not found"));
        }
        Err(e) => return Err(anyhow::Error::from(e).context(format!("opening {}", file_path.display())).into()),
    };
    let len = file.metadata().await.context("reading file size")?.len();
    let raw_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("add-on-me");
    let safe_name: String = raw_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let filename = if safe_name.is_empty() { "add-on-me" } else { safe_name.as_str() };
    println!("download client {target} ({len} bytes)");
    let mut res = (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response();
    if restricted {
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    }
    Ok(res)
}

async fn get_addon(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<AddonInfo>, ApiError> {
    let (path, meta) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    let (mut info, policy) = load_info_with_policy(&state, &id, &path, &meta).await?;
    let restricted = addon_requires_auth(&state, &policy);
    if restricted {
        let member = authenticate_request(&state, &headers).await?;
        check_addon_policy(&state, member.as_ref(), &policy)?;
    }
    info.restricted = restricted;
    check_signatures(&state, std::slice::from_ref(&info)).await;
    Ok(Json(info))
}

async fn publisher_key(State(state): State<AppState>) -> Result<Response, ApiError> {
    let key_path = state.dir.join(PUBLISHER_KEY_FILE);
    match read_bounded_text(&key_path, MAX_SIG_BYTES, "publisher key").await? {
        Some(text) => Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()),
        None => Err(ApiError::NotFound("no publisher key")),
    }
}

async fn data_key(State(state): State<AppState>) -> Result<Response, ApiError> {
    let key_path = state.dir.join(DATA_KEY_FILE);
    match read_bounded_text(&key_path, MAX_SIG_BYTES, "data key").await? {
        Some(text) => Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()),
        None => Err(ApiError::NotFound("no data key")),
    }
}

async fn client_publisher_key(State(state): State<AppState>) -> Result<Response, ApiError> {
    let dedicated = state.dir.join(CLIENT_DIR).join(CLIENT_PUBLISHER_KEY_FILE);
    if let Some(text) = read_bounded_text(&dedicated, MAX_SIG_BYTES, "client publisher key").await? {
        return Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response());
    }
    publisher_key(State(state)).await
}

async fn download_addon(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let (path, _) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    let mut restricted = false;
    if state.auth.is_some() {
        let config = read_config(&path, &id).await?;
        let policy = policy_of(&config);
        if addon_requires_auth(&state, &policy) {
            restricted = true;
            let member = authenticate_request(&state, &headers).await?;
            check_addon_policy(&state, member.as_ref(), &policy)?;
        }
    }
    let file = tokio::fs::File::open(&path)
        .await
        .with_context(|| format!("opening {}", path.display()))?;
    // Take the length from the open file so it matches what is streamed.
    let len = file.metadata().await.context("reading file size")?.len();
    println!("download {id} ({len} bytes)");
    let mut res = (
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{id}.zip\""),
            ),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response();
    if restricted {
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    }
    Ok(res)
}

async fn download_addon_icon(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let (zip_path, _) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    let config = read_config(&zip_path, &id).await?;
    let policy = policy_of(&config);
    let restricted = addon_requires_auth(&state, &policy);
    if restricted {
        let member = authenticate_request(&state, &headers).await?;
        check_addon_policy(&state, member.as_ref(), &policy)?;
    }
    let Some((icon_file, content_type)) = resolve_addon_icon(&state, &id, config.icon.as_deref()).await else {
        return Err(ApiError::NotFound("icon not found"));
    };
    let file = match tokio::fs::File::open(&icon_file).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ApiError::NotFound("icon not found")),
        Err(e) => return Err(anyhow::Error::from(e).context(format!("opening {}", icon_file.display())).into()),
    };
    let len = file.metadata().await.context("reading icon size")?.len();
    if len == 0 || len > MAX_ICON_BYTES {
        return Err(ApiError::NotFound("icon not found"));
    }
    let cache_control = if restricted {
        "private, max-age=300"
    } else {
        "public, max-age=300"
    };
    Ok((
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CACHE_CONTROL, cache_control.to_string()),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response())
}

async fn download_synced_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath((id, path)): UrlPath<(String, String)>,
) -> Result<Response, ApiError> {
    let (zip_path, _) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    // Only files the addon's config lists are served.
    let wanted = clean_rel_path(&path).ok_or(ADDON_NOT_FOUND)?;
    let config = read_config(&zip_path, &id).await?;
    let policy = policy_of(&config);
    let restricted = addon_requires_auth(&state, &policy);
    if restricted {
        let member = authenticate_request(&state, &headers).await?;
        check_addon_policy(&state, member.as_ref(), &policy)?;
    }
    if !config.sync.iter().any(|e| e.path == wanted) {
        return Err(ApiError::NotFound("file not found"));
    }
    let base = files_dir(&state, &id);
    let file_path = match check_no_symlinks_under(&base, &wanted).await {
        Ok(p) => p,
        Err(e) => {
            if e.chain()
                .any(|c| c.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound))
            {
                return Err(ApiError::NotFound("file not found"));
            }
            return Err(ApiError::NotFound("file not found"));
        }
    };
    let file = match tokio::fs::File::open(&file_path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ApiError::NotFound("file not found")),
        Err(e) => return Err(anyhow::Error::from(e).context(format!("opening {}", file_path.display())).into()),
    };
    let len = file.metadata().await.context("reading file size")?.len();
    println!("sync {id}/{wanted} ({len} bytes)");
    let mut res = (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
        ],
        Body::from_stream(ReaderStream::new(file)),
    )
        .into_response();
    if restricted {
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    }
    Ok(res)
}
