//! Shared test fixtures, builders, and local mock servers for `addon-core` unit & integration tests.

use std::{
    collections::HashMap,
    fs,
    io::{Cursor, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use addon_server::{DiscordAuth, DiscordAuthConfig, Limits, PublishConfig, PublishService, Transport};
use axum::{
    extract::{Path as AxumPath, Query},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use zip::{write::SimpleFileOptions, ZipWriter};

use crate::{
    api::Api,
    app::{self, publish::PublishDraft, App, Shared},
    settings::{ManagedAddon, Source, SourceKind},
};

/// Builds a zip archive from `(path, bytes)` pairs. Paths ending in `/` create directory entries.
pub fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        for (name, body) in files {
            if name.ends_with('/') {
                w.add_directory(*name, opts).unwrap();
            } else {
                w.start_file(*name, opts).unwrap();
                w.write_all(body).unwrap();
            }
        }
        w.finish().unwrap();
    }
    buf.into_inner()
}

/// Convenience wrapper around [`make_zip`] for UTF-8 text entries.
pub fn make_text_zip(files: &[(&str, &str)]) -> Vec<u8> {
    let entries: Vec<(&str, &[u8])> = files.iter().map(|(k, v)| (*k, v.as_bytes())).collect();
    make_zip(&entries)
}

/// Generates a valid solid-colour `w x h` RGBA PNG image in memory.
pub fn make_png(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    image::RgbaImage::from_pixel(w, h, image::Rgba([0x40, 0x80, 0xc0, 0xff]))
        .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

/// Writes `content` to `path`, creating parent directories as needed.
pub fn write_file(path: impl AsRef<Path>, content: impl AsRef<[u8]>) {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

/// Writes `<id>.zip` and `<id>.kdl` into a served addon directory.
pub fn write_addon(dir: &Path, id: &str, zip_files: &[(&str, &str)], kdl: &str) {
    write_file(dir.join(format!("{id}.zip")), make_text_zip(zip_files));
    write_file(dir.join(format!("{id}.kdl")), kdl);
}

/// Spawns an Axum router on an ephemeral loopback port and returns `(base_url, handle)`.
pub async fn spawn_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

/// Starts a plain HTTP `addon-server` serving `dir` on an ephemeral loopback port.
pub async fn start_addon_server(dir: PathBuf) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(addon_server::serve(listener, dir));
    format!("http://{addr}")
}

/// Compact constructors for common test data types.
pub fn src(name: &str, url: &str) -> Source {
    Source {
        name: name.into(),
        url: url.into(),
        ..Default::default()
    }
}

pub fn signed_src(name: &str, url: &str, key: &SigningKey) -> Source {
    Source {
        name: name.into(),
        url: url.into(),
        key: Some(addon_shared::format_public_key(&key.verifying_key())),
        ..Default::default()
    }
}

pub fn classic_src(name: &str, url: &str) -> Source {
    Source {
        name: name.into(),
        url: url.into(),
        kind: SourceKind::Classic,
        ..Default::default()
    }
}

pub fn managed(id: &str, path: &str, source: Source, install_dir: &Path) -> ManagedAddon {
    ManagedAddon {
        id: id.into(),
        name: id.into(),
        version: "1.0".into(),
        path: path.into(),
        sha256: "00".into(),
        source,
        install_dir: install_dir.to_path_buf(),
        files: vec![format!("{path}/main.lua")],
        ..Default::default()
    }
}

pub fn draft(id: &str, name: &str, version: &str, path: &str, zip: &Path) -> PublishDraft {
    PublishDraft {
        id: id.into(),
        name: name.into(),
        version: version.into(),
        path: path.into(),
        zip_path: zip.display().to_string(),
        ..Default::default()
    }
}

/// Temporary test workspace with `served/`, `AddOns/`, `settings.kdl`, and a shared [`Api`].
pub struct TestEnv {
    pub tmp: tempfile::TempDir,
    pub served: PathBuf,
    pub addons: PathBuf,
    pub settings_path: PathBuf,
    pub api: Api,
}

impl Default for TestEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl TestEnv {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let served = tmp.path().join("served");
        let addons = tmp.path().join("AddOns");
        let settings_path = tmp.path().join("settings.kdl");
        fs::create_dir_all(&served).unwrap();
        Self {
            tmp,
            served,
            addons,
            settings_path,
            api: Api::new().unwrap(),
        }
    }

    pub fn app(&self, sources: Vec<Source>, allow_http: bool, allow_unsigned: bool) -> App {
        let (mut app, msg) = App::open(self.settings_path.clone());
        assert!(msg.is_none(), "{msg:?}");
        app.settings.sources = sources;
        app.settings.default_install_dir = Some(self.addons.clone());
        app.settings.allow_http = allow_http;
        app.settings.allow_unsigned = allow_unsigned;
        app.cam_managed_path = None;
        app.rescan_detected();
        app
    }

    pub fn shared(&self, sources: Vec<Source>, allow_http: bool, allow_unsigned: bool) -> Shared {
        Arc::new(RwLock::new(self.app(sources, allow_http, allow_unsigned)))
    }

    pub fn shared_for(&self, url: &str) -> Shared {
        self.shared(vec![src("Test", url)], true, true)
    }

    pub fn signed_shared(&self, url: &str, key: &SigningKey) -> Shared {
        self.shared(vec![signed_src("Test", url, key)], true, false)
    }

    pub fn read_addon(&self, rel: &str) -> String {
        fs::read_to_string(self.addons.join(rel)).unwrap()
    }

    pub async fn start_server(&self) -> String {
        start_addon_server(self.served.clone()).await
    }
}

/// Running local `addon-server` with dev-auth + `PublishService` wired to a ready `App`.
pub struct DevPublishHarness {
    pub env: TestEnv,
    pub server_url: String,
    pub shared: Shared,
    pub stop: axum_server::Handle<std::net::SocketAddr>,
}

pub async fn start_dev_publish_harness(
    key_seed: u8,
    reviewer_role: &str,
    user_id: &str,
    username: &str,
    source_name: &str,
) -> DevPublishHarness {
    let env = TestEnv::new();
    fs::create_dir_all(&env.addons).unwrap();
    let server_key = SigningKey::from_bytes(&[key_seed; 32]);
    write_file(
        env.served.join(addon_server::PUBLISHER_KEY_FILE),
        format!("{}\n", addon_shared::format_public_key(&server_key.verifying_key())),
    );
    let auth = Arc::new(
        DiscordAuth::new_dev(
            addon_shared::AuthUser {
                id: user_id.into(),
                username: username.into(),
            },
            vec![reviewer_role.into()],
        )
        .unwrap(),
    );
    let publish = Arc::new(
        PublishService::new(PublishConfig {
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec![reviewer_role.into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: env.served.join(".publish"),
        })
        .unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = axum_server::Handle::new();
    let stop_srv = stop.clone();
    let served = env.served.clone();
    tokio::spawn(async move {
        let _ = addon_server::serve_with_options(
            listener,
            served,
            Transport::DevHttp,
            Limits::default(),
            stop_srv,
            Some(auth),
            Some(publish),
        )
        .await;
    });
    let server_url = format!("http://{addr}");
    let shared = env.shared(vec![], true, false);
    app::add_source(&shared, &env.api, source_name, &server_url, "")
        .await
        .unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    DevPublishHarness {
        env,
        server_url,
        shared,
        stop,
    }
}

/// User entry served by [`MockDiscordServer`].
#[derive(Clone)]
pub struct MockDiscordUser {
    pub code: String,
    pub token: String,
    pub id: String,
    pub username: String,
    pub roles: Vec<String>,
}

/// Configurable mock Discord OAuth2 + Guild Member API server.
pub struct MockDiscordServer {
    pub base_url: String,
    pub guild_id: String,
    pub bot_token: String,
    users: Arc<Mutex<Vec<MockDiscordUser>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockDiscordServer {
    pub async fn start(guild_id: &str, bot_token: &str, users: Vec<MockDiscordUser>) -> Self {
        let users_state = Arc::new(Mutex::new(users));
        let u_tok = users_state.clone();
        let u_me = users_state.clone();
        let u_mem = users_state.clone();
        let expected_guild = guild_id.to_string();
        let expected_bot = format!("Bot {bot_token}");

        let router = Router::new()
            .route(
                "/oauth2/token",
                post(move |body: String| {
                    let users = u_tok.clone();
                    async move {
                        let tok = users
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|u| body.contains(&format!("code={}", u.code)))
                            .map(|u| u.token.clone());
                        match tok {
                            Some(t) => {
                                Json(serde_json::json!({ "access_token": t, "token_type": "Bearer" })).into_response()
                            }
                            None => StatusCode::BAD_REQUEST.into_response(),
                        }
                    }
                }),
            )
            .route(
                "/users/@me",
                get(move |headers: HeaderMap| {
                    let users = u_me.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let found = users
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|u| auth == format!("Bearer {}", u.token))
                            .map(|u| (u.id.clone(), u.username.clone()));
                        match found {
                            Some((id, username)) => {
                                Json(serde_json::json!({ "id": id, "username": username })).into_response()
                            }
                            None => StatusCode::UNAUTHORIZED.into_response(),
                        }
                    }
                }),
            )
            .route(
                "/guilds/{gid}/members/{uid}",
                get(
                    move |AxumPath((gid, uid)): AxumPath<(String, String)>, headers: HeaderMap| {
                        let users = u_mem.clone();
                        let expected_guild = expected_guild.clone();
                        let expected_bot = expected_bot.clone();
                        async move {
                            let auth = headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth != expected_bot || gid != expected_guild {
                                return StatusCode::UNAUTHORIZED.into_response();
                            }
                            let found = users
                                .lock()
                                .unwrap()
                                .iter()
                                .find(|u| u.id == uid)
                                .map(|u| u.roles.clone());
                            match found {
                                Some(roles) => Json(serde_json::json!({ "roles": roles })).into_response(),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    },
                ),
            );

        let (base_url, task) = spawn_router(router).await;
        Self {
            base_url,
            guild_id: guild_id.into(),
            bot_token: bot_token.into(),
            users: users_state,
            _task: task,
        }
    }

    pub fn set_roles(&self, user_id: &str, roles: Vec<String>) {
        if let Some(u) = self.users.lock().unwrap().iter_mut().find(|u| u.id == user_id) {
            u.roles = roles;
        }
    }

    pub fn discord_auth(&self, server_url: &str, client_id: &str, role_cache_ttl: Duration) -> Arc<DiscordAuth> {
        Arc::new(
            DiscordAuth::new(DiscordAuthConfig {
                guild_id: self.guild_id.clone(),
                required_roles: vec![],
                require_auth_all: false,
                auth_client_updates: false,
                client_id: client_id.into(),
                client_secret: format!("{client_id}-secret"),
                bot_token: self.bot_token.clone(),
                session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
                public_url: server_url.into(),
                role_cache_ttl,
                outage_grace_ttl: Duration::from_secs(300),
                session_ttl: Duration::from_secs(3600),
                discord_api_base: self.base_url.clone(),
                discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
            })
            .unwrap(),
        )
    }
}

/// Runs the client-side Discord OAuth2 start -> callback -> poll flow against a mock Discord server.
pub async fn sign_in_mock_discord(shared: &Shared, api: &Api, server_url: &str, code: &str) -> addon_shared::AuthUser {
    let (login_id, verifier, auth_url) = app::begin_discord_login(shared, api, server_url).await.unwrap();
    let state = reqwest::Url::parse(&auth_url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("authorize URL missing state");
    let cb = reqwest::get(format!(
        "{server_url}{}?code={code}&state={state}",
        addon_shared::AUTH_DISCORD_CALLBACK_PATH
    ))
    .await
    .unwrap();
    assert_eq!(cb.status(), reqwest::StatusCode::OK);
    app::poll_discord_login_once(shared, api, server_url, &login_id, &verifier)
        .await
        .unwrap()
        .expect("Discord login must complete")
}

/// Release payload served by [`ClassicMockServer`].
#[derive(Clone)]
pub struct ClassicMockRelease {
    pub tag: String,
    pub published_at: String,
    pub body: Option<String>,
    pub commit: Option<String>,
    pub zip: Vec<u8>,
    pub sha: String,
}

impl ClassicMockRelease {
    pub fn new(tag: &str, published_at: &str, zip: Vec<u8>) -> Self {
        let sha = hex::encode(Sha256::digest(&zip));
        Self {
            tag: tag.into(),
            published_at: published_at.into(),
            body: None,
            commit: None,
            zip,
            sha,
        }
    }

    pub fn with_meta(mut self, body: &str, commit: &str) -> Self {
        self.body = Some(body.into());
        self.commit = Some(commit.into());
        self
    }

    fn to_json(&self) -> serde_json::Value {
        let mut rel = serde_json::json!({
            "tag_name": self.tag,
            "published_at": self.published_at,
            "sha256": self.sha,
            "size_bytes": self.zip.len(),
        });
        if let Some(ref b) = self.body {
            rel["body"] = serde_json::json!(b);
        }
        if let Some(ref c) = self.commit {
            rel["tag"] = serde_json::json!({ "sha": c });
        }
        serde_json::json!({ "release": rel })
    }
}

/// Mock ArcheAge Classic catalog API + companion asset server (checks `x-client` isn't leaked).
pub struct ClassicMockServer {
    pub url: String,
    releases: Arc<Mutex<HashMap<String, ClassicMockRelease>>>,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ClassicMockServer {
    pub async fn start(
        addons: serde_json::Value,
        releases: Vec<(&str, ClassicMockRelease)>,
        extra: Option<Router>,
    ) -> Self {
        let state: Arc<Mutex<HashMap<String, ClassicMockRelease>>> = Arc::new(Mutex::new(
            releases.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        ));
        let asset_state = state.clone();
        let (asset_base, asset_task) = spawn_router(Router::new().route(
            "/dl/{name}",
            get(move |AxumPath(name): AxumPath<String>, headers: HeaderMap| {
                let s = asset_state.clone();
                async move {
                    assert!(headers.get("x-client").is_none(), "x-client leaked to asset host");
                    s.lock().unwrap().get(&name).map(|r| r.zip.clone()).unwrap_or_default()
                }
            }),
        ))
        .await;

        let s_latest = state.clone();
        let s_rel = state.clone();
        let mut router =
            Router::new()
                .route(
                    "/addons",
                    get(move || {
                        let addons = addons.clone();
                        async move { Json(addons) }
                    }),
                )
                .route(
                    "/latest_releases",
                    post(move || {
                        let s = s_latest.clone();
                        async move {
                            let data: serde_json::Map<String, serde_json::Value> = s
                                .lock()
                                .unwrap()
                                .iter()
                                .map(|(name, r)| (name.clone(), r.to_json()))
                                .collect();
                            Json(serde_json::json!({ "status": true, "data": data }))
                        }
                    }),
                )
                .route(
                    "/addon/{name}/release/{version}",
                    get(move |AxumPath((name, _)): AxumPath<(String, String)>| {
                        let s = s_rel.clone();
                        async move {
                            let rel = s.lock().unwrap().get(&name).unwrap().to_json();
                            Json(serde_json::json!({ "status": true, "data": rel }))
                        }
                    }),
                )
                .route(
                    "/addon/{name}/download",
                    get(
                        move |AxumPath(name): AxumPath<String>, Query(_): Query<HashMap<String, String>>| {
                            let base = asset_base.clone();
                            async move {
                                (StatusCode::FOUND, [(header::LOCATION, format!("{base}/dl/{name}"))]).into_response()
                            }
                        },
                    ),
                );
        if let Some(extra) = extra {
            router = router.merge(extra);
        }
        let (url, api_task) = spawn_router(router).await;
        Self {
            url,
            releases: state,
            _tasks: vec![asset_task, api_task],
        }
    }

    pub fn set_release(&self, name: &str, rel: ClassicMockRelease) {
        self.releases.lock().unwrap().insert(name.into(), rel);
    }
}
