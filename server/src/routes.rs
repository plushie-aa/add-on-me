//! HTTP routes and Axum handlers for `addon-server`.

use std::{
    io::Write,
    net::SocketAddr,
    path::PathBuf,
    sync::{atomic::AtomicU64, Arc},
    time::{Duration, Instant},
};

use addon_shared::config::parse_client_release_config;
use addon_shared::publish::{
    CollaboratorActionRequest, PublishSubmitRequest, PublishSyncFileRemoveRequest, PublishSyncFileUpsertRequest,
    RegisterKeyRequest, ReviewDecisionRequest, RollbackAddonRequest, TransferOwnerRequest, UnpublishAddonRequest,
    UpdateAddonPolicyRequest, PUBLISH_COLLAB_REMOVE_PATH, PUBLISH_COLLAB_REQUEST_PATH, PUBLISH_KEY_CHALLENGE_PATH,
    PUBLISH_KEY_REGISTER_PATH, PUBLISH_POLICY_PATH, PUBLISH_REVIEW_COLLAB_PATH, PUBLISH_REVIEW_SUBMISSION_PATH,
    PUBLISH_ROLLBACK_PATH, PUBLISH_STATUS_PATH, PUBLISH_SUBMIT_PATH, PUBLISH_SYNC_REMOVE_PATH,
    PUBLISH_SYNC_UPSERT_PATH, PUBLISH_TRANSFER_PATH, PUBLISH_UNPUBLISH_PATH,
};
use addon_shared::{
    clean_rel_path, is_valid_target, AddonInfo, AuthInfo, DiscordPollRequest, DiscordStartRequest,
    AUTH_DISCORD_CALLBACK_PATH, AUTH_DISCORD_POLL_PATH, AUTH_DISCORD_START_PATH, AUTH_INFO_PATH,
    CLIENT_PUBLISHER_KEY_PATH, CLIENT_RELEASE_PATH, DATA_KEY_PATH, PUBLISHER_KEY_PATH, SERVER_ICON_PATH,
};
use anyhow::Context;
use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Extension, FromRequestParts, Path as UrlPath, Query, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;
use tower_http::compression::{
    predicate::{DefaultPredicate, NotForContentType, Predicate},
    CompressionLayer,
};

use crate::{
    auth::{AccessPolicy, AuthFailure, DiscordAuth, VerifiedMember},
    catalog::{
        addon_requires_auth, cached_server_icon, check_client_signature, check_no_symlinks_under_meta,
        check_signatures, collect_listing_stamps, files_dir, find, load_client_release, load_info_with_policy,
        open_verified_addon_zip, open_verified_icon_file, open_verified_regular_file, policy_of, read_bounded_text,
        read_cached_small_file, read_config, resolve_addon_icon, resolve_server_icon, scan_with_policies,
        server_icon_url_path, try_cached_listing, AppState, CachedListing, CachedPublicListing, FileStamp,
        MAX_CACHED_ICON_ITEM_BYTES,
    },
    publish::{PublishError, PublishService, UploadPermit},
    CLIENT_DIR, CLIENT_PUBLISHER_KEY_FILE, CLIENT_RELEASE_FILE, DATA_KEY_FILE, MAX_KDL_BYTES, MAX_SIG_BYTES,
    PUBLISHER_KEY_FILE,
};
/// Streaming chunk size for file downloads (64 KiB avoids 4 KiB default `spawn_blocking` churn).
const FILE_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn stream_file_body(file: tokio::fs::File, len: u64) -> Body {
    let cap = (len as usize).clamp(1, FILE_STREAM_CHUNK_BYTES);
    Body::from_stream(ReaderStream::with_capacity(file.take(len), cap))
}

/// Builds the router serving the addons in `dir`.
pub fn router(dir: PathBuf) -> Router {
    router_with_options(dir, None, None)
}

/// Builds the router serving the addons in `dir` with optional Discord auth.
pub fn router_with_auth(dir: PathBuf, auth: Option<Arc<DiscordAuth>>) -> Router {
    router_with_options(dir, auth, None)
}

/// Builds the router with optional Discord auth and addon publishing.
pub fn router_with_options(
    dir: PathBuf,
    auth: Option<Arc<DiscordAuth>>,
    publish: Option<Arc<PublishService>>,
) -> Router {
    router_with_metrics(dir, auth, publish, Arc::default(), None)
}

/// Builds the router with optional Discord auth, addon publishing, and shared Prometheus metrics.
pub fn router_with_metrics(
    dir: PathBuf,
    auth: Option<Arc<DiscordAuth>>,
    publish: Option<Arc<PublishService>>,
    metrics: Arc<crate::metrics::ServerMetrics>,
    metrics_token: Option<Arc<String>>,
) -> Router {
    router_with_server_icon(dir, auth, publish, metrics, metrics_token, None)
}

/// Builds the router with optional Discord auth, publishing, metrics, and a custom server icon path.
pub fn router_with_server_icon(
    dir: PathBuf,
    auth: Option<Arc<DiscordAuth>>,
    publish: Option<Arc<PublishService>>,
    metrics: Arc<crate::metrics::ServerMetrics>,
    metrics_token: Option<Arc<String>>,
    server_icon: Option<PathBuf>,
) -> Router {
    router_with_freshness(dir, auth, publish, metrics, metrics_token, server_icon, Duration::ZERO)
}

pub(crate) fn router_with_freshness(
    dir: PathBuf,
    auth: Option<Arc<DiscordAuth>>,
    publish: Option<Arc<PublishService>>,
    metrics: Arc<crate::metrics::ServerMetrics>,
    metrics_token: Option<Arc<String>>,
    server_icon: Option<PathBuf>,
    listing_verify_freshness: Duration,
) -> Router {
    const MAX_AUTH_POST_BYTES: usize = 4 * 1024;
    const MAX_PUBLISH_JSON_BYTES: usize = 32 * 1024;
    // 16 MiB zip + 2 MiB icon + optional synced files base64-encoded + metadata JSON overhead.
    const MAX_PUBLISH_SUBMIT_BYTES: usize = 48 * 1024 * 1024;
    const MAX_PUBLISH_SYNC_BODY_BYTES: usize = 12 * 1024 * 1024;
    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(prometheus_metrics))
        .route(SERVER_ICON_PATH, get(download_server_icon))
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
        .route("/api/client/download/{target}", get(download_client_binary));

    // Only mount publishing routes (and the 28 MiB submit body limit) when publishing is actually enabled.
    if publish.is_some() && auth.is_some() {
        app = app
            .route(PUBLISH_STATUS_PATH, get(publish_status))
            .route(
                PUBLISH_KEY_CHALLENGE_PATH,
                post(publish_key_challenge).layer(DefaultBodyLimit::max(MAX_AUTH_POST_BYTES)),
            )
            .route(
                PUBLISH_KEY_REGISTER_PATH,
                post(publish_key_register).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_SUBMIT_PATH,
                post(publish_submit)
                    .layer(DefaultBodyLimit::max(MAX_PUBLISH_SUBMIT_BYTES))
                    .layer(middleware::from_fn(upload_timeout)),
            )
            .route(
                PUBLISH_COLLAB_REQUEST_PATH,
                post(publish_collab_request).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_COLLAB_REMOVE_PATH,
                post(publish_collab_remove).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_REVIEW_SUBMISSION_PATH,
                post(publish_review_submission).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route("/api/publish/review/submission/{id}/files", get(publish_review_files))
            .route(
                "/api/publish/review/submission/{id}/download",
                get(publish_review_download),
            )
            .route(
                PUBLISH_REVIEW_COLLAB_PATH,
                post(publish_review_collab).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_UNPUBLISH_PATH,
                post(publish_addon_unpublish).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_TRANSFER_PATH,
                post(publish_addon_transfer).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route("/api/publish/addon/{id}/history", get(publish_addon_history))
            .route(
                PUBLISH_ROLLBACK_PATH,
                post(publish_addon_rollback).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_POLICY_PATH,
                post(publish_addon_policy).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            )
            .route(
                PUBLISH_SYNC_UPSERT_PATH,
                post(publish_sync_file_upsert)
                    .layer(DefaultBodyLimit::max(MAX_PUBLISH_SYNC_BODY_BYTES))
                    .layer(middleware::from_fn(upload_timeout)),
            )
            .route(
                PUBLISH_SYNC_REMOVE_PATH,
                post(publish_sync_file_remove).layer(DefaultBodyLimit::max(MAX_PUBLISH_JSON_BYTES)),
            );
    }

    let compress_predicate = DefaultPredicate::new()
        .and(NotForContentType::new("application/zip"))
        .and(NotForContentType::new("application/octet-stream"));
    let state = AppState::with_server_icon(dir, auth, publish, metrics, metrics_token, server_icon)
        .with_listing_freshness(listing_verify_freshness);
    app.layer(CompressionLayer::new().compress_when(compress_predicate))
        .layer(middleware::from_fn_with_state(state.clone(), security_headers))
        .with_state(state)
}

async fn security_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path();
    let is_download = !path.starts_with("/api/publish/")
        && (path.ends_with("/download")
            || path.ends_with("/icon")
            || path.contains("/files/")
            || path.starts_with("/api/client/download/"));
    let is_high_freq_read = path == "/healthz"
        || (method == axum::http::Method::GET && !path.starts_with("/api/publish/") && path != "/metrics");
    let mut res = next.run(req).await;
    let status = res.status().as_u16();
    let latency_ms = start.elapsed().as_millis() as u64;
    state.metrics.record_status(status);
    if status >= 500 {
        tracing::error!(method = %method, path = %uri.path(), status, latency_ms, "http request failed");
    } else if status >= 400 && status != 404 {
        tracing::warn!(method = %method, path = %uri.path(), status, latency_ms, "http request rejected");
    } else if is_high_freq_read || status == 304 || status == 404 {
        tracing::debug!(method = %method, path = %uri.path(), status, latency_ms, "http request");
    } else {
        tracing::info!(method = %method, path = %uri.path(), status, latency_ms, "http request");
    }
    let headers = res.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // Prevent caching mutable manifests/keys and all publish endpoints so rollouts never serve stale state.
    if !is_download || status >= 400 {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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

async fn prometheus_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    // Protect internal metrics: require Bearer token if configured, otherwise allow loopback peers only.
    if let Some(ref expected) = state.metrics_token {
        let auth_hdr = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        if !crate::metrics::verify_metrics_bearer(expected, auth_hdr) {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Bearer realm=\"metrics\"")],
                "metrics bearer token required",
            )
                .into_response();
        }
    } else {
        let is_proxied = headers.contains_key("x-forwarded-for")
            || headers.contains_key("forwarded")
            || headers.contains_key("x-real-ip")
            || headers.contains_key("cf-connecting-ip");
        let non_loopback = connect
            .as_ref()
            .is_none_or(|Extension(ConnectInfo(addr))| !addr.ip().to_canonical().is_loopback());
        if is_proxied || non_loopback {
            return (
                StatusCode::FORBIDDEN,
                "metrics endpoint is restricted to direct loopback requests unless --metrics-token is configured",
            )
                .into_response();
        }
    }

    let dir_for_scan = (*state.dir).clone();
    let catalog = tokio::task::spawn_blocking(move || crate::metrics::scan_catalog_metrics(&dir_for_scan))
        .await
        .unwrap_or_default();
    let auth_snap = state.auth.as_ref().map(|a| a.metrics_snapshot());
    let pub_snap = match &state.publish {
        Some(p) => Some(p.metrics_snapshot().await),
        None => None,
    };
    let body = crate::metrics::render_prometheus(&state.metrics, catalog, auth_snap, pub_snap);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

pub(crate) enum ApiError {
    NotFound(&'static str),
    Auth(AuthFailure),
    Publish(PublishError),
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

impl From<PublishError> for ApiError {
    fn from(e: PublishError) -> Self {
        ApiError::Publish(e)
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
            ApiError::Publish(err) => (err.status, err.message).into_response(),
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

/// Extractor that authenticates a publish caller BEFORE Axum reads any request body,
/// using fresh guild-role verification (short TTL, zero outage grace, fails closed on Discord outage).
struct PublishFreshMember(Arc<PublishService>, VerifiedMember);

impl FromRequestParts<AppState> for PublishFreshMember {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Some(ref publish) = state.publish else {
            return Err(ApiError::NotFound("publishing is not enabled on this server"));
        };
        let Some(ref auth) = state.auth else {
            return Err(ApiError::NotFound("Discord auth is required for publishing"));
        };
        let member = auth.authenticate_fresh(&parts.headers).await?;
        Ok(PublishFreshMember(publish.clone(), member))
    }
}

/// Extractor for read-only publish status checks (still runs before any body).
struct PublishReadMember(Arc<PublishService>, VerifiedMember);

impl FromRequestParts<AppState> for PublishReadMember {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let Some(ref publish) = state.publish else {
            return Err(ApiError::NotFound("publishing is not enabled on this server"));
        };
        let Some(ref auth) = state.auth else {
            return Err(ApiError::NotFound("Discord auth is required for publishing"));
        };
        let member = auth
            .authenticate_optional(&parts.headers)
            .await?
            .ok_or(AuthFailure::Unauthorized("Discord sign-in required to publish addons"))?;
        Ok(PublishReadMember(publish.clone(), member))
    }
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
    let mut info = match &state.auth {
        Some(auth) => {
            let (mut info, member) = auth.auth_info_with_member(&headers).await;
            info.publish_enabled = state.publish.is_some();
            if let (Some(publish), Some(member)) = (&state.publish, &member) {
                if publish.is_reviewer(member) {
                    info.is_reviewer = true;
                    info.pending_reviews = publish.pending_review_count().await;
                }
            }
            info
        }
        None => AuthInfo::default(),
    };
    info.server_icon = server_icon_url_path(&state).await;
    Json(info)
}

async fn publish_status(
    State(state): State<AppState>,
    PublishReadMember(publish, member): PublishReadMember,
) -> Result<Json<addon_shared::publish::PublishStatus>, ApiError> {
    Ok(Json(publish.status_with_catalog(Some(&state), &member).await?))
}

async fn publish_key_challenge(
    PublishFreshMember(publish, member): PublishFreshMember,
) -> Result<Json<addon_shared::publish::KeyChallengeResponse>, ApiError> {
    Ok(Json(publish.issue_key_challenge(&member)?))
}

async fn publish_key_register(
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<RegisterKeyRequest>,
) -> Result<Json<addon_shared::publish::RegisterKeyResponse>, ApiError> {
    Ok(Json(publish.register_key(&member, req).await?))
}

async fn upload_timeout(req: Request, next: Next) -> Response {
    const UPLOAD_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
    match tokio::time::timeout(UPLOAD_REQUEST_TIMEOUT, next.run(req)).await {
        Ok(res) => res,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "upload request timed out").into_response(),
    }
}

/// Pre-body guard for `POST /api/publish/submit`: enforces auth, publish role, rate limit, linked key,
/// and acquires a concurrency semaphore permit BEFORE Axum buffers up to 48 MiB of JSON body.
struct PublishSubmitGuard(Arc<PublishService>, VerifiedMember, UploadPermit);

impl FromRequestParts<AppState> for PublishSubmitGuard {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let PublishFreshMember(publish, member) = PublishFreshMember::from_request_parts(parts, state).await?;
        let permit = publish.acquire_submit_precheck(&member).await?;
        Ok(PublishSubmitGuard(publish, member, permit))
    }
}

/// Pre-body guard for `POST /api/publish/addon/sync/upsert`: enforces auth, publish role, rate limit,
/// and acquires a concurrency semaphore permit BEFORE Axum buffers up to 12 MiB of JSON body.
struct PublishSyncUpsertGuard(Arc<PublishService>, VerifiedMember, UploadPermit);

impl FromRequestParts<AppState> for PublishSyncUpsertGuard {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let PublishFreshMember(publish, member) = PublishFreshMember::from_request_parts(parts, state).await?;
        let permit = publish.acquire_sync_upsert_precheck(&member).await?;
        Ok(PublishSyncUpsertGuard(publish, member, permit))
    }
}

/// Runs a publish mutation in a detached task so HTTP disconnects or timeouts cannot abort an
/// in-flight live catalog write / sign / SQLite commit mid-way.
async fn run_uncancellable<F, T>(fut: F) -> Result<Json<T>, ApiError>
where
    F: std::future::Future<Output = Result<T, crate::publish::PublishError>> + Send + 'static,
    T: Send + 'static,
{
    tokio::spawn(fut)
        .await
        .map_err(|e| ApiError::Internal(anyhow::Error::from(e).context("publish task panicked")))?
        .map(Json)
        .map_err(ApiError::from)
}

async fn publish_submit(
    State(state): State<AppState>,
    PublishSubmitGuard(publish, member, permit): PublishSubmitGuard,
    Json(req): Json<PublishSubmitRequest>,
) -> Result<Json<addon_shared::publish::PublishSubmitResponse>, ApiError> {
    run_uncancellable(async move { publish.submit_with_permit(&state, &member, req, permit).await }).await
}

async fn publish_collab_request(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<CollaboratorActionRequest>,
) -> Result<Json<addon_shared::publish::CollaboratorActionResponse>, ApiError> {
    Ok(Json(
        publish
            .request_collaborator(state.auth.as_deref(), &member, req)
            .await?,
    ))
}

async fn publish_collab_remove(
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<CollaboratorActionRequest>,
) -> Result<Json<addon_shared::publish::CollaboratorActionResponse>, ApiError> {
    Ok(Json(publish.remove_collaborator(&member, req).await?))
}

async fn publish_review_submission(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<ReviewDecisionRequest>,
) -> Result<Json<addon_shared::publish::ReviewDecisionResponse>, ApiError> {
    run_uncancellable(async move { publish.review_submission(&state, &member, req).await }).await
}

async fn publish_review_files(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<addon_shared::publish::SubmissionFilesResponse>, ApiError> {
    Ok(Json(publish.inspect_submission_files(&state, &member, &id).await?))
}

async fn publish_review_download(
    PublishFreshMember(publish, member): PublishFreshMember,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let (filename, file, len) = publish.staged_submission_zip_file(&member, &id).await?;
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let disp_name = if safe_name.is_empty() {
        "submission.zip"
    } else {
        safe_name.as_str()
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{disp_name}\""),
            ),
            (header::CACHE_CONTROL, "private, no-store".to_string()),
        ],
        stream_file_body(file, len),
    )
        .into_response())
}

async fn publish_review_collab(
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<ReviewDecisionRequest>,
) -> Result<Json<addon_shared::publish::ReviewDecisionResponse>, ApiError> {
    Ok(Json(publish.review_collaborator(&member, req).await?))
}

async fn publish_addon_unpublish(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<UnpublishAddonRequest>,
) -> Result<Json<addon_shared::publish::AddonManageResponse>, ApiError> {
    run_uncancellable(async move { publish.unpublish_addon(&state, &member, req).await }).await
}

async fn publish_addon_transfer(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<TransferOwnerRequest>,
) -> Result<Json<addon_shared::publish::AddonManageResponse>, ApiError> {
    run_uncancellable(async move { publish.transfer_owner(&state, &member, req).await }).await
}

async fn publish_addon_policy(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<UpdateAddonPolicyRequest>,
) -> Result<Json<addon_shared::publish::AddonManageResponse>, ApiError> {
    run_uncancellable(async move { publish.update_addon_policy(&state, &member, req).await }).await
}

async fn publish_addon_history(
    PublishReadMember(publish, member): PublishReadMember,
    UrlPath(id): UrlPath<String>,
) -> Result<Json<addon_shared::publish::AddonHistoryResponse>, ApiError> {
    Ok(Json(publish.addon_history(&member, &id).await?))
}

async fn publish_addon_rollback(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<RollbackAddonRequest>,
) -> Result<Json<addon_shared::publish::AddonManageResponse>, ApiError> {
    run_uncancellable(async move { publish.rollback_addon(&state, &member, req).await }).await
}

async fn publish_sync_file_upsert(
    State(state): State<AppState>,
    PublishSyncUpsertGuard(publish, member, permit): PublishSyncUpsertGuard,
    Json(req): Json<PublishSyncFileUpsertRequest>,
) -> Result<Json<addon_shared::publish::AddonManageResponse>, ApiError> {
    run_uncancellable(async move { publish.upsert_sync_file_with_permit(&state, &member, req, permit).await }).await
}

async fn publish_sync_file_remove(
    State(state): State<AppState>,
    PublishFreshMember(publish, member): PublishFreshMember,
    Json(req): Json<PublishSyncFileRemoveRequest>,
) -> Result<Json<addon_shared::publish::AddonManageResponse>, ApiError> {
    run_uncancellable(async move { publish.remove_sync_file(&state, &member, req).await }).await
}

async fn auth_discord_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<DiscordStartRequest>,
) -> Response {
    let Some(ref auth) = state.auth else {
        return (StatusCode::NOT_FOUND, "Discord auth is not enabled").into_response();
    };
    if auth.dev_member().is_some() {
        return (
            StatusCode::BAD_REQUEST,
            "This server is running with --dev-auth (automatic loopback login); refresh the source instead of signing in with Discord.",
        )
            .into_response();
    }
    let peer_ip = connect.map(|Extension(ConnectInfo(addr))| addr.ip());
    let ip = auth.resolve_client_ip(peer_ip, &headers);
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
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(ref auth) = state.auth else {
        return (StatusCode::NOT_FOUND, "Discord auth is not enabled").into_response();
    };
    if auth.dev_member().is_some() {
        return (
            StatusCode::BAD_REQUEST,
            "This server is running with --dev-auth (automatic loopback login); refresh the source instead of signing in with Discord.",
        )
            .into_response();
    }
    let peer_ip = connect.map(|Extension(ConnectInfo(addr))| addr.ip());
    let ip = auth.resolve_client_ip(peer_ip, &headers);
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
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            ),
        ],
        html,
    )
        .into_response()
}

async fn auth_discord_poll(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<DiscordPollRequest>,
) -> Response {
    let Some(ref auth) = state.auth else {
        return (StatusCode::NOT_FOUND, "Discord auth is not enabled").into_response();
    };
    if auth.dev_member().is_some() {
        return (
            StatusCode::BAD_REQUEST,
            "This server is running with --dev-auth (automatic loopback login); refresh the source instead of signing in with Discord.",
        )
            .into_response();
    }
    let peer_ip = connect.map(|Extension(ConnectInfo(addr))| addr.ip());
    let ip = auth.resolve_client_ip(peer_ip, &headers);
    if let Err(st) = auth.check_poll_rate_limit_for_ip(&req.login_id, ip) {
        return (st, "too many auth requests").into_response();
    }
    match auth.poll_login(req) {
        Ok(resp) => Json(resp).into_response(),
        Err((st, msg)) => (st, msg).into_response(),
    }
}

async fn list_addons(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let require_all = state.auth.as_ref().is_some_and(|a| a.config().require_auth_all);
    let member = match authenticate_request(&state, &headers).await {
        Ok(m) => m,
        Err(ApiError::Auth(AuthFailure::Unauthorized(_) | AuthFailure::Forbidden(_) | AuthFailure::Unavailable(_)))
            if !require_all =>
        {
            // Fall back to anonymous on mixed servers so expired/unverifiable tokens still see public addons.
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
            let info_refs: Vec<&AddonInfo> = entries.iter().map(|(i, _)| i).collect();
            check_signatures(&state, &info_refs).await;
            let public_json = Some(serialize_public_listing(&info_refs)?);
            if !skipped_any {
                if let Some(dir_stamp) = dir_stamp {
                    let file_stamps = Arc::new(collect_listing_stamps(&state, &info_refs).await);
                    let mut by_id = std::collections::HashMap::with_capacity(entries.len());
                    for (info, policy) in &entries {
                        if let Ok(raw) = serde_json::to_vec(info) {
                            by_id.insert(info.id.clone(), (axum::body::Bytes::from(raw), policy.clone()));
                        }
                    }
                    let cached_addons = if state.auth.is_none() { Vec::new() } else { entries };
                    let built = Arc::new(CachedListing {
                        built_at: Instant::now(),
                        verified_elapsed_ms: AtomicU64::new(0),
                        dir_stamp,
                        file_stamps,
                        addons: cached_addons,
                        by_id,
                        public_json,
                        filtered_cache: std::sync::RwLock::default(),
                    });
                    state.store_listing_cache(built.clone());
                    Some(built)
                } else {
                    if state.auth.is_none() {
                        if let Some(ref pub_listing) = public_json {
                            return Ok(cached_json_response(
                                &headers,
                                &pub_listing.json,
                                pub_listing.gzip.as_ref(),
                                &pub_listing.etag,
                                false,
                            ));
                        }
                    }
                    return filter_and_respond(&state, &headers, member.as_ref(), &entries);
                }
            } else {
                state.clear_listing_cache();
                if state.auth.is_none() {
                    if let Some(ref pub_listing) = public_json {
                        return Ok(cached_json_response(
                            &headers,
                            &pub_listing.json,
                            pub_listing.gzip.as_ref(),
                            &pub_listing.etag,
                            false,
                        ));
                    }
                }
                return filter_and_respond(&state, &headers, member.as_ref(), &entries);
            }
        }
    };

    let listing = cached_hit.expect("cached listing built above");
    if state.auth.is_none() {
        if let Some(ref pub_listing) = listing.public_json {
            return Ok(cached_json_response(
                &headers,
                &pub_listing.json,
                pub_listing.gzip.as_ref(),
                &pub_listing.etag,
                false,
            ));
        }
    }

    filter_and_respond_cached(&state, &headers, member.as_ref(), &listing)
}

fn filter_and_respond_cached(
    state: &AppState,
    headers: &HeaderMap,
    member: Option<&VerifiedMember>,
    listing: &CachedListing,
) -> Result<Response, ApiError> {
    let n = listing.addons.len();
    let words = n.div_ceil(64);
    let mut mask = vec![0u64; words];
    let mut all_visible = true;
    for (idx, (_, policy)) in listing.addons.iter().enumerate() {
        if check_addon_policy(state, member, policy).is_ok() {
            mask[idx >> 6] |= 1u64 << (idx & 63);
        } else {
            all_visible = false;
        }
    }
    if all_visible {
        if let Some(ref full) = listing.public_json {
            return Ok(cached_json_response(
                headers,
                &full.json,
                full.gzip.as_ref(),
                &full.etag,
                true,
            ));
        }
    }
    if let Some(hit) = listing.filtered_cache.read().unwrap().get(&mask).cloned() {
        return Ok(cached_json_response(
            headers,
            &hit.json,
            hit.gzip.as_ref(),
            &hit.etag,
            true,
        ));
    }
    let visible: Vec<&AddonInfo> = listing
        .addons
        .iter()
        .enumerate()
        .filter(|(idx, _)| (mask[idx >> 6] & (1u64 << (idx & 63))) != 0)
        .map(|(_, (info, _))| info)
        .collect();
    let built = Arc::new(serialize_public_listing(&visible)?);
    {
        let mut fc = listing.filtered_cache.write().unwrap();
        if fc.len() >= 64 && !fc.contains_key(&mask) {
            fc.clear();
        }
        fc.insert(mask, Arc::clone(&built));
    }
    Ok(cached_json_response(
        headers,
        &built.json,
        built.gzip.as_ref(),
        &built.etag,
        true,
    ))
}

fn filter_and_respond(
    state: &AppState,
    headers: &HeaderMap,
    member: Option<&VerifiedMember>,
    addons: &[(AddonInfo, AccessPolicy)],
) -> Result<Response, ApiError> {
    let visible: Vec<&AddonInfo> = addons
        .iter()
        .filter(|(_, policy)| check_addon_policy(state, member, policy).is_ok())
        .map(|(info, _)| info)
        .collect();
    json_with_etag(headers, &visible, state.auth.is_some())
}

async fn get_client_release(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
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

fn serialize_public_listing<T: serde::Serialize>(value: &T) -> Result<CachedPublicListing, ApiError> {
    let (json, etag) = serialize_json_with_etag(value)?;
    let gzip = if json.len() >= 256 {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        if enc.write_all(&json).is_ok() {
            enc.finish()
                .ok()
                .filter(|gz| gz.len() < json.len())
                .map(axum::body::Bytes::from)
        } else {
            None
        }
    } else {
        None
    };
    Ok(CachedPublicListing { json, gzip, etag })
}

fn client_accepts_gzip(req_headers: &HeaderMap) -> bool {
    req_headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|part| {
            let mut segs = part.split(';');
            let encoding = segs.next().map(str::trim).unwrap_or("");
            if !encoding.eq_ignore_ascii_case("gzip") && !encoding.eq_ignore_ascii_case("x-gzip") {
                return false;
            }
            for param in segs {
                if let Some(q) = param
                    .trim()
                    .strip_prefix("q=")
                    .or_else(|| param.trim().strip_prefix("Q="))
                {
                    if q.trim().parse::<f32>().is_ok_and(|v| v <= 0.0) {
                        return false;
                    }
                }
            }
            true
        })
}

fn serialize_json_with_etag<T: serde::Serialize>(value: &T) -> Result<(axum::body::Bytes, HeaderValue), ApiError> {
    let body = serde_json::to_vec(value).context("serializing JSON response")?;
    let digest = Sha256::digest(&body);
    let etag = format!("\"{}\"", hex::encode(&digest[..16]));
    let etag_val = HeaderValue::from_str(&etag).context("formatting ETag")?;
    Ok((axum::body::Bytes::from(body), etag_val))
}

fn cached_json_response(
    req_headers: &HeaderMap,
    body: &axum::body::Bytes,
    gzip: Option<&axum::body::Bytes>,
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
    } else if let Some(gz) = gzip.filter(|_| client_accepts_gzip(req_headers)) {
        (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("application/json")),
                (header::CONTENT_ENCODING, HeaderValue::from_static("gzip")),
            ],
            gz.clone(),
        )
            .into_response()
    } else {
        (
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            body.clone(),
        )
            .into_response()
    };
    res.headers_mut().insert(header::ETAG, etag_val.clone());
    match (vary_auth, gzip.is_some()) {
        (true, true) => {
            res.headers_mut()
                .insert(header::VARY, HeaderValue::from_static("Authorization, Accept-Encoding"));
        }
        (true, false) => {
            res.headers_mut()
                .insert(header::VARY, HeaderValue::from_static("Authorization"));
        }
        (false, true) => {
            res.headers_mut()
                .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        (false, false) => {}
    }
    res
}

fn json_with_etag<T: serde::Serialize>(
    req_headers: &HeaderMap,
    value: &T,
    vary_auth: bool,
) -> Result<Response, ApiError> {
    let (body, etag_val) = serialize_json_with_etag(value)?;
    Ok(cached_json_response(req_headers, &body, None, &etag_val, vary_auth))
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
    let config = parse_client_release_config(&text).with_context(|| format!("in {}", config_path.display()))?;
    let Some((_, rel_file)) = config.targets.into_iter().find(|(t, _)| t == &target) else {
        return Err(ApiError::NotFound("client target not found"));
    };
    let (file_path, expected_meta) = match check_no_symlinks_under_meta(&client_dir, &rel_file).await {
        Ok(pair) => pair,
        Err(_) => return Err(ApiError::NotFound("client target not found")),
    };
    let Some((file, opened_meta)) = open_verified_regular_file(&file_path, &expected_meta)
        .await
        .with_context(|| format!("opening {}", file_path.display()))?
    else {
        return Err(ApiError::NotFound("client target not found"));
    };
    let len = opened_meta.len();
    let raw_name = file_path.file_name().and_then(|n| n.to_str()).unwrap_or("add-on-me");
    let safe_name: String = raw_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let filename = if safe_name.is_empty() {
        "add-on-me"
    } else {
        safe_name.as_str()
    };
    tracing::info!(target = %target, bytes = len, "download client");
    let mut res = (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        stream_file_body(file, len),
    )
        .into_response();
    if restricted {
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    }
    Ok(res)
}

async fn precheck_require_auth_all(state: &AppState, headers: &HeaderMap) -> Result<Option<VerifiedMember>, ApiError> {
    if state.auth.as_ref().is_some_and(|a| a.config().require_auth_all) {
        let member = authenticate_request(state, headers).await?;
        if member.is_none() {
            return Err(AuthFailure::Unauthorized("Discord sign-in required").into());
        }
        return Ok(member);
    }
    Ok(None)
}

async fn get_addon(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let pre_member = precheck_require_auth_all(&state, &headers).await?;
    if !addon_shared::is_valid_id(&id) {
        return Err(ADDON_NOT_FOUND);
    }
    if let Some(cached) = try_cached_listing(&state).await {
        let Some((json, policy)) = cached.by_id.get(&id) else {
            return Err(ADDON_NOT_FOUND);
        };
        if addon_requires_auth(&state, policy) {
            let member = match pre_member {
                Some(m) => Some(m),
                None => authenticate_request(&state, &headers).await?,
            };
            check_addon_policy(&state, member.as_ref(), policy)?;
        }
        return Ok((
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/json"))],
            json.clone(),
        )
            .into_response());
    }
    let (path, meta) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    // Check per-addon auth policy BEFORE hashing the zip inside `load_info_with_policy`.
    if state.auth.is_some() {
        let config = read_config(&path, &id).await?;
        let policy = policy_of(&config);
        if addon_requires_auth(&state, &policy) {
            let member = match pre_member {
                Some(m) => Some(m),
                None => authenticate_request(&state, &headers).await?,
            };
            check_addon_policy(&state, member.as_ref(), &policy)?;
        }
    }
    let (info, _) = load_info_with_policy(&state, &id, &path, &meta).await?;
    check_signatures(&state, &[&info]).await;
    Ok(Json(info).into_response())
}

async fn publisher_key(State(state): State<AppState>) -> Result<Response, ApiError> {
    let key_path = state.dir.join(PUBLISHER_KEY_FILE);
    match read_cached_small_file(&state, key_path, MAX_SIG_BYTES, "publisher key").await? {
        Some(bytes) => Ok((
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )],
            bytes,
        )
            .into_response()),
        None => Err(ApiError::NotFound("no publisher key")),
    }
}

async fn data_key(State(state): State<AppState>) -> Result<Response, ApiError> {
    let key_path = state.dir.join(DATA_KEY_FILE);
    match read_cached_small_file(&state, key_path, MAX_SIG_BYTES, "data key").await? {
        Some(bytes) => Ok((
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )],
            bytes,
        )
            .into_response()),
        None => Err(ApiError::NotFound("no data key")),
    }
}

async fn client_publisher_key(State(state): State<AppState>) -> Result<Response, ApiError> {
    let dedicated = state.dir.join(CLIENT_DIR).join(CLIENT_PUBLISHER_KEY_FILE);
    if let Some(bytes) = read_cached_small_file(&state, dedicated, MAX_SIG_BYTES, "client publisher key").await? {
        return Ok((
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            )],
            bytes,
        )
            .into_response());
    }
    publisher_key(State(state)).await
}

async fn download_addon(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let pre_member = precheck_require_auth_all(&state, &headers).await?;
    let mut restricted = false;
    let (file, opened_meta) = if state.auth.is_some() {
        let cached_policy = try_cached_listing(&state)
            .await
            .and_then(|c| c.by_id.get(&id).map(|(_, p)| p.clone()));
        if let Some(policy) = cached_policy {
            if addon_requires_auth(&state, &policy) {
                restricted = true;
                let member = match pre_member {
                    Some(m) => Some(m),
                    None => authenticate_request(&state, &headers).await?,
                };
                check_addon_policy(&state, member.as_ref(), &policy)?;
            }
            let Some(pair) = open_verified_addon_zip(&state, &id)
                .await
                .with_context(|| format!("opening {id}.zip"))?
            else {
                return Err(ADDON_NOT_FOUND);
            };
            pair
        } else {
            let (path, expected_meta) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
            let config = read_config(&path, &id).await?;
            let policy = policy_of(&config);
            if addon_requires_auth(&state, &policy) {
                restricted = true;
                let member = match pre_member {
                    Some(m) => Some(m),
                    None => authenticate_request(&state, &headers).await?,
                };
                check_addon_policy(&state, member.as_ref(), &policy)?;
            }
            let Some(pair) = open_verified_regular_file(&path, &expected_meta)
                .await
                .with_context(|| format!("opening {}", path.display()))?
            else {
                return Err(ADDON_NOT_FOUND);
            };
            pair
        }
    } else {
        let Some(pair) = open_verified_addon_zip(&state, &id)
            .await
            .with_context(|| format!("opening {id}.zip"))?
        else {
            return Err(ADDON_NOT_FOUND);
        };
        pair
    };
    // Take the length from the open file and cap the stream to that exact length.
    let len = opened_meta.len();
    tracing::debug!(addon = %id, bytes = len, "download addon");
    let mut res = (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("application/zip")),
            (
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0")),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&format!("attachment; filename=\"{id}.zip\""))
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
        ],
        stream_file_body(file, len),
    )
        .into_response();
    if restricted {
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    }
    Ok(res)
}

async fn download_server_icon(State(state): State<AppState>) -> Result<Response, ApiError> {
    if let Some(cached) = cached_server_icon(&state).await {
        if let Some(bytes) = cached.bytes {
            let len = bytes.len() as u64;
            return Ok(icon_response(Body::from(bytes), len, cached.content_type, false));
        }
    }
    let Some((icon_file, expected_meta, content_type)) = resolve_server_icon(&state).await else {
        return Err(ApiError::NotFound("server icon not found"));
    };
    let Some((file, opened_meta)) = open_verified_icon_file(&icon_file, &expected_meta)
        .await
        .with_context(|| format!("opening {}", icon_file.display()))?
    else {
        return Err(ApiError::NotFound("server icon not found"));
    };
    let len = opened_meta.len();
    Ok(icon_response(stream_file_body(file, len), len, content_type, false))
}

fn icon_response(body: Body, len: u64, content_type: &'static str, restricted: bool) -> Response {
    let cache_control = if restricted {
        HeaderValue::from_static("private, no-store")
    } else {
        HeaderValue::from_static("public, max-age=300")
    };
    let mut res = (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&len.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0")),
            ),
            (header::CACHE_CONTROL, cache_control),
        ],
        body,
    )
        .into_response();
    if restricted {
        res.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Authorization"));
    }
    res
}

async fn download_addon_icon(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath(id): UrlPath<String>,
) -> Result<Response, ApiError> {
    let pre_member = precheck_require_auth_all(&state, &headers).await?;
    if !addon_shared::is_valid_id(&id) {
        return Err(ADDON_NOT_FOUND);
    }
    if let Some((bytes, content_type, policy)) = state.try_cached_icon(&id).await {
        let restricted = addon_requires_auth(&state, &policy);
        if restricted {
            let member = match pre_member {
                Some(m) => Some(m),
                None => authenticate_request(&state, &headers).await?,
            };
            check_addon_policy(&state, member.as_ref(), &policy)?;
        }
        let len = bytes.len() as u64;
        return Ok(icon_response(Body::from(bytes), len, content_type, restricted));
    }
    let (zip_path, zip_meta) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    let kdl_path = zip_path.with_extension("kdl");
    let kdl_stamp = tokio::fs::symlink_metadata(&kdl_path)
        .await
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_file())
        .map(|m| FileStamp::of(&m));
    let config = read_config(&zip_path, &id).await?;
    let policy = policy_of(&config);
    let restricted = addon_requires_auth(&state, &policy);
    if restricted {
        let member = match pre_member {
            Some(m) => Some(m),
            None => authenticate_request(&state, &headers).await?,
        };
        check_addon_policy(&state, member.as_ref(), &policy)?;
    }
    let Some((icon_file, expected_meta, content_type)) = resolve_addon_icon(&state, &id, config.icon.as_deref()).await
    else {
        return Err(ApiError::NotFound("icon not found"));
    };
    let Some((mut file, opened_meta)) = open_verified_icon_file(&icon_file, &expected_meta)
        .await
        .with_context(|| format!("opening {}", icon_file.display()))?
    else {
        return Err(ApiError::NotFound("icon not found"));
    };
    let len = opened_meta.len();
    if len <= MAX_CACHED_ICON_ITEM_BYTES {
        let mut buf = Vec::with_capacity(len as usize);
        let mut limited = (&mut file).take(len);
        limited
            .read_to_end(&mut buf)
            .await
            .with_context(|| format!("reading {}", icon_file.display()))?;
        if buf.len() as u64 == len {
            let bytes = axum::body::Bytes::from(buf);
            state.store_cached_icon(
                id,
                bytes.clone(),
                content_type,
                policy,
                zip_path,
                FileStamp::of(&zip_meta),
                kdl_path,
                kdl_stamp,
                icon_file,
                FileStamp::of(&opened_meta),
            );
            return Ok(icon_response(Body::from(bytes), len, content_type, restricted));
        }
        let actual_len = buf.len() as u64;
        return Ok(icon_response(Body::from(buf), actual_len, content_type, restricted));
    }
    Ok(icon_response(
        stream_file_body(file, len),
        len,
        content_type,
        restricted,
    ))
}

async fn download_synced_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    UrlPath((id, path)): UrlPath<(String, String)>,
) -> Result<Response, ApiError> {
    let pre_member = precheck_require_auth_all(&state, &headers).await?;
    let (zip_path, _) = find(&state, &id).await?.ok_or(ADDON_NOT_FOUND)?;
    let wanted = clean_rel_path(&path).ok_or(ADDON_NOT_FOUND)?;
    let config = read_config(&zip_path, &id).await?;
    let policy = policy_of(&config);
    let restricted = addon_requires_auth(&state, &policy);
    if restricted {
        let member = match pre_member {
            Some(m) => Some(m),
            None => authenticate_request(&state, &headers).await?,
        };
        check_addon_policy(&state, member.as_ref(), &policy)?;
    }
    if !config.sync.iter().any(|e| e.path == wanted) {
        return Err(ApiError::NotFound("file not found"));
    }
    let base = files_dir(&state, &id);
    let (file_path, expected_meta) = match check_no_symlinks_under_meta(&base, &wanted).await {
        Ok(pair) => pair,
        Err(_) => return Err(ApiError::NotFound("file not found")),
    };
    let Some((file, opened_meta)) = open_verified_regular_file(&file_path, &expected_meta)
        .await
        .with_context(|| format!("opening {}", file_path.display()))?
    else {
        return Err(ApiError::NotFound("file not found"));
    };
    let len = opened_meta.len();
    tracing::debug!(addon = %id, path = %wanted, bytes = len, "download synced file");
    let cache_control = if restricted { "private, no-store" } else { "no-store" };
    let res = (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CACHE_CONTROL, cache_control.to_string()),
        ],
        stream_file_body(file, len),
    )
        .into_response();
    Ok(res)
}
