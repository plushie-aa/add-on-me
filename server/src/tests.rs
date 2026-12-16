use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use super::*;
use addon_shared::config::{parse_config, Config};
use addon_shared::{
    format_public_key, parse_public_key, verify, verify_client_release, verify_data, AddonInfo, AuthInfo,
    ClientRelease, DiscordPollRequest, DiscordPollResponse, DiscordStartRequest, DiscordStartResponse,
    AUTH_DISCORD_CALLBACK_PATH, AUTH_DISCORD_POLL_PATH, AUTH_DISCORD_START_PATH, AUTH_INFO_PATH,
    CLIENT_PUBLISHER_KEY_PATH, CLIENT_RELEASE_PATH, DATA_KEY_PATH, PUBLISHER_KEY_PATH,
};
use axum::{
    body::{Body, Bytes},
    extract::Path as UrlPath,
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use axum_server::Handle;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tower::ServiceExt;

async fn send_raw(app: &Router, req: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Bytes) {
    let res = send_raw(app, req).await;
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

async fn get_res(app: &Router, uri: &str) -> axum::response::Response {
    send_raw(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Bytes) {
    send(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

async fn get_authed(app: &Router, uri: &str, token: &str) -> (StatusCode, Bytes) {
    send(
        app,
        Request::get(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn send_json<T: serde::Serialize>(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: &T,
) -> (StatusCode, Bytes) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    send(app, b.body(Body::from(serde_json::to_vec(body).unwrap())).unwrap()).await
}

async fn get_json<T: serde::de::DeserializeOwned>(app: &Router, uri: &str, token: Option<&str>) -> T {
    let (st, body) = match token {
        Some(tok) => get_authed(app, uri, tok).await,
        None => get(app, uri).await,
    };
    assert_eq!(st, StatusCode::OK, "GET {uri}");
    serde_json::from_slice(&body).unwrap()
}

async fn list(app: &Router) -> Vec<AddonInfo> {
    get_json(app, "/api/addons", None).await
}

fn write_file(path: &Path, data: impl AsRef<[u8]>) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, data).unwrap();
}

fn make_zip_with(entries: &[(&str, &[u8])], method: zip::CompressionMethod) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default().compression_method(method);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            std::io::Write::write_all(&mut w, data).unwrap();
        }
        w.finish().unwrap();
    }
    buf.into_inner()
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    make_zip_with(entries, zip::CompressionMethod::Deflated)
}

async fn spawn_mock(app: Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, task)
}

async fn spawn_server(
    dir: PathBuf,
    transport: Transport,
    limits: Limits,
) -> (
    SocketAddr,
    Handle<SocketAddr>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = Handle::new();
    let task = tokio::spawn(serve_with(listener, dir, transport, limits, handle.clone()));
    (addr, handle, task)
}

fn test_discord_config(base_url: &str, customize: impl FnOnce(&mut DiscordAuthConfig)) -> DiscordAuthConfig {
    let mut cfg = DiscordAuthConfig {
        guild_id: "111111111111111111".into(),
        required_roles: vec![],
        require_auth_all: false,
        auth_client_updates: false,
        client_id: "cid".into(),
        client_secret: "csec".into(),
        bot_token: "bot".into(),
        session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
        public_url: "http://127.0.0.1:3000".into(),
        role_cache_ttl: Duration::from_secs(60),
        outage_grace_ttl: Duration::from_secs(60),
        session_ttl: Duration::from_secs(3600),
        discord_api_base: base_url.into(),
        discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
    };
    customize(&mut cfg);
    cfg
}

fn member(id: &str, name: &str, roles: &[&str]) -> VerifiedMember {
    VerifiedMember {
        user: addon_shared::AuthUser {
            id: id.into(),
            username: name.into(),
        },
        roles: roles.iter().map(|r| (*r).into()).collect(),
    }
}

fn test_publish_config(
    state_dir: PathBuf,
    key_byte: u8,
    reviewer_roles: &[&str],
    allowed_roles: &[&str],
) -> PublishConfig {
    PublishConfig {
        signing_key: SigningKey::from_bytes(&[key_byte; 32]),
        data_signing_key: None,
        reviewer_roles: reviewer_roles.iter().map(|r| (*r).into()).collect(),
        allowed_roles: allowed_roles.iter().map(|r| (*r).into()).collect(),
        review_updates: false,
        state_dir,
    }
}

fn submit_req(
    id: &str,
    name: &str,
    version: &str,
    path: &str,
    author: &str,
) -> addon_shared::publish::PublishSubmitRequest {
    addon_shared::publish::PublishSubmitRequest {
        id: id.into(),
        name: name.into(),
        version: version.into(),
        description: String::new(),
        long_description: String::new(),
        path: path.into(),
        tags: vec![],
        author: author.into(),
        repo: String::new(),
        branch: String::new(),
        dependencies: vec![],
        keywords: vec![],
        library: false,
        kofi: None,
        notes: String::new(),
        zip_base64: String::new(),
        icon_base64: None,
        icon_ext: None,
        sync_files: Vec::new(),
        timestamp: 0,
        signature: String::new(),
    }
}

struct TestPublishHarness {
    _tmp: tempfile::TempDir,
    catalog_dir: PathBuf,
    publish_dir: PathBuf,
    svc: Arc<PublishService>,
    app_state: crate::catalog::AppState,
}

impl TestPublishHarness {
    fn from_parts(tmp: tempfile::TempDir, catalog_dir: PathBuf, publish_dir: PathBuf, svc: PublishService) -> Self {
        let svc = Arc::new(svc);
        let app_state = crate::catalog::AppState::with_options(catalog_dir.clone(), None, Some(Arc::clone(&svc)));
        Self {
            _tmp: tmp,
            catalog_dir,
            publish_dir,
            svc,
            app_state,
        }
    }

    fn build(
        key_byte: u8,
        reviewer_roles: &[&str],
        allowed_roles: &[&str],
        configure: impl FnOnce(PublishService) -> PublishService,
    ) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let catalog_dir = tmp.path().join("catalog");
        let publish_dir = catalog_dir.join(".publish");
        std::fs::create_dir_all(&catalog_dir).unwrap();
        let svc = configure(
            PublishService::new(test_publish_config(
                publish_dir.clone(),
                key_byte,
                reviewer_roles,
                allowed_roles,
            ))
            .unwrap(),
        );
        Self::from_parts(tmp, catalog_dir, publish_dir, svc)
    }

    async fn register_key(
        &self,
        m: &VerifiedMember,
        key: &SigningKey,
        replace: bool,
    ) -> addon_shared::publish::RegisterKeyResponse {
        let ch = self.svc.issue_key_challenge(m).unwrap();
        let sig = addon_shared::publish::sign_key_registration(&m.user.id, &ch.nonce, key);
        self.svc
            .register_key(
                m,
                addon_shared::publish::RegisterKeyRequest {
                    challenge_id: ch.challenge_id,
                    public_key: format_public_key(&key.verifying_key()),
                    signature: sig,
                    replace,
                    old_key_signature: None,
                },
            )
            .await
            .unwrap()
    }

    async fn submit_signed(
        &self,
        m: &VerifiedMember,
        key: &SigningKey,
        mut req: addon_shared::publish::PublishSubmitRequest,
        zip_bytes: &[u8],
        ts: i64,
    ) -> Result<addon_shared::publish::PublishSubmitResponse, crate::publish::PublishError> {
        let sha = hex::encode(Sha256::digest(zip_bytes));
        req.zip_base64 = B64.encode(zip_bytes);
        req.timestamp = ts;
        req.signature = addon_shared::publish::sign_submit(&m.user.id, &req.id, &req.version, &req.path, &sha, ts, key);
        self.svc.submit(&self.app_state, m, req).await
    }
}

#[tokio::test]
async fn lists_and_serves_zips() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("zeta.zip"), b"zeta bytes");
    write_file(&dir.path().join("alpha.zip"), b"alpha bytes");
    write_file(
        &dir.path().join("alpha.kdl"),
        "name \"Alpha Addon\"\nversion \"1.2.0\"\ndescription \"First.\"\n",
    );
    write_file(&dir.path().join("notes.txt"), b"ignored");
    write_file(&dir.path().join("bad name.zip"), b"ignored");
    let app = router(dir.path().to_path_buf());

    let list = list(&app).await;
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].id, "alpha");
    assert_eq!(list[0].name, "Alpha Addon");
    assert_eq!(list[0].version, "1.2.0");
    assert_eq!(list[0].description, "First.");
    assert_eq!(list[0].size, 11);
    assert_eq!(list[0].sha256, hex::encode(Sha256::digest(b"alpha bytes")));
    assert_eq!(
        (list[0].alias.as_str(), list[0].release, list[0].path.as_str()),
        ("", None, "alpha")
    );
    assert!(list[0].tags.is_empty() && list[0].signature.is_none());
    assert_eq!((list[1].id.as_str(), list[1].name.as_str()), ("zeta", "zeta"));
    assert_eq!(list[1].version, &list[1].sha256[..8]);

    let one: AddonInfo = get_json(&app, "/api/addons/alpha", None).await;
    assert_eq!(one, list[0]);

    let (status, body) = get(&app, "/api/addons/alpha/download").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"alpha bytes");

    #[cfg(unix)]
    {
        let alpha_path = dir.path().join("alpha.zip");
        let mtime = std::fs::metadata(&alpha_path).unwrap().modified().unwrap();
        std::fs::write(&alpha_path, b"ALPHA BYTES").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&alpha_path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let alpha: AddonInfo = get_json(&app, "/api/addons/alpha", None).await;
        assert_eq!(alpha.sha256, hex::encode(Sha256::digest(b"ALPHA BYTES")));
    }

    std::fs::write(dir.path().join("zeta.zip"), b"zeta bytes, version two").unwrap();
    let zeta: AddonInfo = get_json(&app, "/api/addons/zeta", None).await;
    assert_eq!(zeta.sha256, hex::encode(Sha256::digest(b"zeta bytes, version two")));
}

#[tokio::test]
async fn serves_synced_files_listed_in_the_config() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("cool.zip"), b"zip");
    write_file(
        &dir.path().join("cool.kdl"),
        "name \"Cool\"\npath \"Cool\"\nsync {\n  file \"Cool/news.txt\"\n  file \"prices.json\" to=\"Cool/data/prices.json\"\n}\n",
    );
    write_file(&dir.path().join("cool/Cool/news.txt"), b"news");
    write_file(&dir.path().join("cool/prices.json"), b"{}");
    write_file(&dir.path().join("cool/secret.txt"), b"not listed");
    let app = router(dir.path().to_path_buf());

    let info: AddonInfo = get_json(&app, "/api/addons/cool", None).await;
    assert_eq!((info.path.as_str(), info.sync.len()), ("Cool", 2));
    assert_eq!(
        (info.sync[0].path.as_str(), info.sync[0].target.as_str()),
        ("Cool/news.txt", "Cool/news.txt")
    );
    assert_eq!(info.sync[0].sha256, hex::encode(Sha256::digest(b"news")));
    assert_eq!(info.sync[1].target, "Cool/data/prices.json");

    let (status, body) = get(&app, "/api/addons/cool/files/Cool/news.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"news");
    for uri in [
        "/api/addons/cool/files/secret.txt",
        "/api/addons/cool/files/..%2Fcool.kdl",
        "/api/addons/cool/files/Cool/../secret.txt",
    ] {
        assert_eq!(get(&app, uri).await.0, StatusCode::NOT_FOUND, "{uri}");
    }

    std::fs::remove_file(dir.path().join("cool/prices.json")).unwrap();
    assert!(list(&app).await.is_empty());
}

#[test]
fn config_reads_all_fields() {
    let config = parse_config(
        r#"
            id "cool"
            name "Cool Addon"
            alias "CA"
            version "1.2.0"
            release 3
            description "Makes things cooler."
            path "./Cool//Addon"
            tags " UI " "combat" "ui" "Quest_Log-2"
            tags "extra"
            author "Dev Name"
            repo "dev/CoolAddon"
            branch "release/v1"
            icon "https://example.org/cool.png"
            dependencies "CoreLib" "UiLib" "CoreLib"
            keywords "Auction House" "dps" "dps"
            warning "Needs CoreLib 2.0"
            library #true
            kofi "devname"
            added-at "2026-09-21T10:00:00Z"
            published-at "2026-10-01T12:00:00Z"
            commit "A1B2C3D4"
            downloads 4200
            like-percentage 95
            votes 88
            sync {
                file "news.txt" to="Cool/Addon/news.txt"
                file "Cool/Addon/data/prices.json"
            }
            "#,
        "cool",
    )
    .unwrap();
    assert_eq!(
        config,
        Config {
            name: Some("Cool Addon".into()),
            alias: Some("CA".into()),
            version: Some("1.2.0".into()),
            release: Some(3),
            description: Some("Makes things cooler.".into()),
            path: "Cool/Addon".into(),
            tags: vec!["combat".into(), "extra".into(), "quest_log-2".into(), "ui".into()],
            author: Some("Dev Name".into()),
            repo: Some("dev/CoolAddon".into()),
            branch: Some("release/v1".into()),
            icon: Some("https://example.org/cool.png".into()),
            dependencies: vec!["CoreLib".into(), "UiLib".into()],
            keywords: vec!["auction house".into(), "dps".into()],
            warning: Some("Needs CoreLib 2.0".into()),
            library: true,
            kofi: Some("devname".into()),
            added_at: Some("2026-09-21T10:00:00Z".into()),
            published_at: Some("2026-10-01T12:00:00Z".into()),
            commit: Some("a1b2c3d4".into()),
            downloads: Some(4200),
            like_percentage: Some(95),
            votes: Some(88),
            sync: vec![
                addon_shared::config::SyncConfigEntry {
                    path: "news.txt".into(),
                    target: "Cool/Addon/news.txt".into(),
                    live: false,
                },
                addon_shared::config::SyncConfigEntry {
                    path: "Cool/Addon/data/prices.json".into(),
                    target: "Cool/Addon/data/prices.json".into(),
                    live: false,
                },
            ],
            ..Config::default()
        }
    );
    assert_eq!(parse_config("version 2", "x").unwrap().version.as_deref(), Some("2"));
    assert_eq!(
        parse_config("icon \"./assets//icon.png\"", "x")
            .unwrap()
            .icon
            .as_deref(),
        Some("assets/icon.png")
    );
}

#[test]
fn config_defaults() {
    assert_eq!(
        parse_config("", "hello-world").unwrap(),
        Config {
            path: "hello-world".into(),
            ..Config::default()
        }
    );
    assert!(parse_config("sync { file \"hello-world/a.txt\"; }", "hello-world").is_ok());
    assert!(parse_config("sync { file \"a.txt\"; }", "hello-world").is_err());
}

#[test]
fn config_rejects_bad_metadata() {
    for (bad, why) in [
        ("id \"other\"", "id mismatch"),
        ("id 7", "id mismatch"),
        ("release \"3\"", "release as a string"),
        ("release -1", "negative release"),
        ("release 1.5", "fractional release"),
        ("release", "release without a value"),
        ("name", "name without a value"),
        ("name #true", "name that isn't text"),
        ("path \"../Other\"", "path outside the addon folder"),
        ("path \"/abs\"", "absolute path"),
        ("tags \"\"", "empty tag"),
        ("tags \"   \"", "blank tag"),
        ("tags \"two words\"", "tag with a space"),
        ("tags \"a/b\"", "tag with a slash"),
        ("tags \"hÃ©llo\"", "tag with a non-ASCII letter"),
        ("tags 5", "tag that isn't text"),
        ("tags key=\"ui\"", "tag given as a property"),
        (&*format!("tags \"{}\"", "a".repeat(33)), "tag over 32 characters"),
        (
            "path \"Cool\"\nsync { file \"a.txt\" to=\"Other/a.txt\"; }",
            "sync target outside path",
        ),
        (
            "path \"Cool\"\nsync { file \"Cool2/a.txt\"; }",
            "sync target in a folder that only starts like path",
        ),
        (
            "path \"Cool/Sub\"\nsync { file \"Cool/a.txt\"; }",
            "sync target above path",
        ),
        (
            "path \"Cool\"\nsync { file \"a.txt\" to=\"Cool\"; }",
            "sync target equal to path",
        ),
        ("repo \"just-one-part\"", "repo without owner/name"),
        ("repo \"a/b/c\"", "repo with extra slash"),
        ("branch \"../bad\"", "branch with dot-dot"),
        ("icon \"../escape.png\"", "icon escaping directory"),
        ("icon \"ftp://example.org/a.png\"", "icon with ftp scheme"),
        ("dependencies \"../Evil\"", "dependency path traversal"),
        ("dependencies \"a/b\"", "dependency with slash"),
        ("keywords \"\"", "empty keyword"),
        ("library \"yes\"", "non-bool library"),
        ("kofi \"two words\"", "kofi with space"),
        ("commit \"nothex\"", "non-hex commit"),
        ("commit \"abc\"", "commit too short"),
        ("downloads -1", "negative downloads"),
        ("like-percentage 101", "like-percentage over 100"),
        ("like-percentage -5", "negative like-percentage"),
        ("votes -1", "negative votes"),
        ("not kdl \"", "broken KDL"),
    ] {
        assert!(parse_config(bad, "cool").is_err(), "accepted {why}: {bad}");
    }
    let long_tag = "a".repeat(32);
    assert_eq!(
        parse_config(&format!("tags \"{long_tag}\""), "cool").unwrap().tags,
        [long_tag]
    );
    assert!(parse_config("id \"cool\"", "cool").is_ok());
}

#[test]
fn config_rejects_unsafe_sync_paths() {
    for bad in [
        "sync { file \"../x\"; }",
        "sync { file \"/etc/passwd\"; }",
        "sync { file \"a\" to=\"../../x\"; }",
        "sync { file \"a\" to=\"d/a\"; file \"b\" to=\"d/a\"; }",
        "sync { file \"a\" to=\"d/e\"; file \"b\" to=\"d/e/f\"; }",
        "sync { dir \"a\"; }",
    ] {
        assert!(parse_config(bad, "d").is_err(), "{bad}");
    }
    assert!(parse_config("sync { file \"a\" to=\"d/a\"; file \"b\" to=\"d/b\"; }", "d").is_ok());
}

#[tokio::test]
async fn a_bad_config_keeps_only_that_addon_out() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("good.zip"), b"good");
    write_file(&dir.path().join("bad.zip"), b"bad");
    write_file(&dir.path().join("bad.kdl"), "id \"good\"\n");
    let app = router(dir.path().to_path_buf());
    let listed: Vec<String> = list(&app).await.into_iter().map(|a| a.id).collect();
    assert_eq!(listed, ["good"]);
    let read = read_addons(dir.path()).await.unwrap();
    assert_eq!(read.len(), 2);
    assert!(read[1].1.as_ref().unwrap_err().to_string().contains("bad.kdl"));
}

fn write_signable(dir: &Path) {
    write_file(&dir.join("hello.zip"), b"hello zip");
    write_file(
        &dir.join("hello.kdl"),
        "name \"Hello\"\nalias \"HW\"\nrelease 2\npath \"Hello\"\ntags \"chat\" \"example\"\nsync { file \"Hello/motd.txt\"; }\n",
    );
    write_file(&dir.join("hello/Hello/motd.txt"), b"hi");
}

#[tokio::test]
async fn sign_list_and_verify_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    write_signable(dir.path());
    let app = router(dir.path().to_path_buf());
    assert_eq!(get(&app, "/api/publisher-key").await.0, StatusCode::NOT_FOUND);
    assert_eq!(list(&app).await[0].signature, None);

    let key = SigningKey::from_bytes(&[1u8; 32]);
    let signed = sign_addons(dir.path(), &key, &[], false).await.unwrap();
    assert_eq!(signed.len(), 1);
    assert!(dir.path().join("hello.sig").is_file());

    let (status, body) = get(&app, "/api/publisher-key").await;
    assert_eq!(status, StatusCode::OK);
    let published = parse_public_key(std::str::from_utf8(&body).unwrap()).unwrap();
    assert_eq!(published, key.verifying_key());
    let listed = list(&app).await;
    assert_eq!(listed, signed);
    assert_eq!(verify(&listed[0], &published), Ok(()));
    let one: AddonInfo = get_json(&app, "/api/addons/hello", None).await;
    assert_eq!(verify(&one, &published), Ok(()));

    std::fs::write(dir.path().join("hello/Hello/motd.txt"), b"changed").unwrap();
    let listed = list(&app).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        verify(&listed[0], &published),
        Err(addon_shared::SignatureProblem::Invalid)
    );

    sign_addons(dir.path(), &key, &["hello".to_string()], false)
        .await
        .unwrap();
    assert_eq!(verify(&list(&app).await[0], &published), Ok(()));

    let other = SigningKey::from_bytes(&[2u8; 32]);
    let err = sign_addons(dir.path(), &other, &[], false).await.unwrap_err();
    assert!(err.to_string().contains("--replace-key"), "{err:#}");
    assert_eq!(verify(&list(&app).await[0], &published), Ok(()));
    sign_addons(dir.path(), &other, &[], true).await.unwrap();
    let (_, body) = get(&app, "/api/publisher-key").await;
    assert_eq!(
        std::str::from_utf8(&body).unwrap().trim(),
        format_public_key(&other.verifying_key())
    );
    assert_eq!(verify(&list(&app).await[0], &other.verifying_key()), Ok(()));
}

#[tokio::test]
async fn signing_refuses_addons_without_a_release() {
    let dir = tempfile::tempdir().unwrap();
    write_signable(dir.path());
    write_file(&dir.path().join("norelease.zip"), b"x");
    let key = SigningKey::from_bytes(&[1u8; 32]);
    let err = format!("{:#}", sign_addons(dir.path(), &key, &[], false).await.unwrap_err());
    assert!(err.contains("norelease") && err.contains("release number"), "{err}");
    assert!(!dir.path().join("hello.sig").exists() && !dir.path().join(PUBLISHER_KEY_FILE).exists());
    let err = format!(
        "{:#}",
        sign_addons(dir.path(), &key, &["missing".to_string()], false)
            .await
            .unwrap_err()
    );
    assert!(err.contains("missing.zip"), "{err}");
    assert_eq!(
        sign_addons(dir.path(), &key, &["hello".to_string()], false)
            .await
            .unwrap()[0]
            .id,
        "hello"
    );
}

#[tokio::test]
async fn unknown_and_unsafe_ids_are_not_found() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("real.zip"), b"x");
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let app = router(sub);
    for uri in [
        "/api/addons/missing",
        "/api/addons/missing/download",
        "/api/addons/..%2Freal/download",
        "/api/addons/.real/download",
    ] {
        assert_eq!(get(&app, uri).await.0, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn serves_https_with_the_given_certificate() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("addons/a.zip"), b"zip");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    write_file(&dir.path().join("cert.pem"), &cert_pem);
    write_file(&dir.path().join("key.pem"), cert.signing_key.serialize_pem());
    let tls = load_tls(&dir.path().join("cert.pem"), &dir.path().join("key.pem")).unwrap();

    let (addr, handle, server) =
        spawn_server(dir.path().join("addons"), Transport::Https(tls), Limits::default()).await;

    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap()])
        .resolve("localhost", addr)
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/api/addons", addr.port());
    let res = client.get(&url).send().await.unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::OK);
    let list: Vec<AddonInfo> = serde_json::from_slice(&res.bytes().await.unwrap()).unwrap();
    assert_eq!(list[0].id, "a");

    let untrusting = reqwest::Client::builder()
        .tls_certs_only([])
        .resolve("localhost", addr)
        .build()
        .unwrap();
    assert!(untrusting.get(&url).send().await.is_err());
    let plain = reqwest::get(format!("http://{addr}/api/addons")).await;
    assert!(plain.map(|r| !r.status().is_success()).unwrap_or(true));

    handle.shutdown();
    server.await.unwrap().unwrap();
}

#[test]
fn load_tls_explains_bad_files() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let other = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    write_file(&dir.path().join("cert.pem"), cert.cert.pem());
    write_file(&dir.path().join("other-key.pem"), other.signing_key.serialize_pem());
    write_file(&dir.path().join("empty.pem"), "");
    for (c, k) in [
        ("missing.pem", "other-key.pem"),
        ("empty.pem", "other-key.pem"),
        ("cert.pem", "empty.pem"),
        ("cert.pem", "other-key.pem"),
    ] {
        assert!(load_tls(&dir.path().join(c), &dir.path().join(k)).is_err(), "{c}/{k}");
    }
}

#[tokio::test]
async fn connections_per_ip_are_capped() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_connections: 10,
        max_connections_per_ip: 1,
        ..Limits::default()
    };
    let (addr, handle, server) = spawn_server(dir.path().to_path_buf(), Transport::DevHttp, limits).await;
    let connect_from = |ip: [u8; 4]| async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((ip, 0).into()).unwrap();
        socket.connect(addr).await.unwrap()
    };
    let closed = |mut stream: TcpStream| async move {
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut buf)).await;
        matches!(n, Ok(Ok(0)) | Ok(Err(_)))
    };
    // Synchronize on a real keep-alive request so `_first` is guaranteed accepted before opening #2.
    let mut first = connect_from([127, 0, 0, 1]).await;
    first
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut resp_buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), first.read(&mut resp_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp_buf[..n]).starts_with("HTTP/1.1 200"));

    assert!(
        closed(connect_from([127, 0, 0, 1]).await).await,
        "second connection from one IP stayed open"
    );
    // Prove a second IP succeeds immediately with a real request instead of waiting for a timeout.
    let mut second_ip = connect_from([127, 0, 0, 2]).await;
    second_ip
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), second_ip.read(&mut resp_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp_buf[..n2]).starts_with("HTTP/1.1 200"),
        "connection from another IP was closed"
    );
    drop(first);

    handle.shutdown();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn idle_connections_are_closed_and_capped() {
    let dir = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_connections: 1,
        header_read_timeout: Duration::from_millis(80),
        ..Limits::default()
    };
    let (addr, handle, server) = spawn_server(dir.path().to_path_buf(), Transport::DevHttp, limits).await;
    let mut buf = [0u8; 64];

    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /api/addons HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut extra = TcpStream::connect(addr).await.unwrap();
    let n = tokio::time::timeout(Duration::from_millis(250), extra.read(&mut buf)).await;
    assert!(
        matches!(n, Ok(Ok(0)) | Ok(Err(_))),
        "extra connection was not closed: {n:?}"
    );
    let n = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf)).await;
    assert!(
        matches!(n, Ok(Ok(0)) | Ok(Err(_))),
        "stalled connection was not closed: {n:?}"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut ok = TcpStream::connect(addr).await.unwrap();
    ok.write_all(b"GET /api/addons HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match ok.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => response.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    assert!(closed.is_ok(), "idle kept-alive connection was not closed");
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 200") && response.ends_with("[]"),
        "{response}"
    );

    handle.shutdown();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn signs_and_serves_client_releases() {
    let dir = tempfile::tempdir().unwrap();
    let app = router(dir.path().to_path_buf());
    assert_eq!(get(&app, CLIENT_RELEASE_PATH).await.0, StatusCode::NOT_FOUND);

    let client_dir = dir.path().join(CLIENT_DIR);
    write_file(&client_dir.join("addon-manager-linux"), b"ELF-new");
    write_file(&client_dir.join("addon-manager.exe"), b"MZ-new");
    write_file(
        &client_dir.join(CLIENT_RELEASE_FILE),
        "version \"0.2.0\"\nrelease 2\nnotes \"Self-update!\"\ntarget \"linux-x86_64\" \"addon-manager-linux\"\ntarget \"windows-x86_64\" \"addon-manager.exe\"\n",
    );

    let key = SigningKey::from_bytes(&[42u8; 32]);
    let signed = sign_client_release(dir.path(), &key, false).await.unwrap();
    assert_eq!((signed.version.as_str(), signed.release), ("0.2.0", 2));
    assert_eq!(verify_client_release(&signed, &key.verifying_key()), Ok(()));

    let served: ClientRelease = get_json(&app, CLIENT_RELEASE_PATH, None).await;
    assert_eq!(served, signed);
    assert_eq!(served.targets.len(), 2);

    let (status, bytes) = get(&app, "/api/client/download/windows-x86_64").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes.as_ref(), b"MZ-new");
    for uri in ["/api/client/download/macos-aarch64", "/api/client/download/../secret"] {
        assert_eq!(get(&app, uri).await.0, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn loads_optional_addon_readme_into_long_description() {
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("with-readme.zip"), b"zip");
    write_file(&dir.path().join("with-readme/README.md"), "# Hello\n\nDetails here.\n");
    let addons = list(&router(dir.path().to_path_buf())).await;
    assert_eq!(addons.len(), 1);
    assert_eq!(addons[0].long_description, "# Hello\n\nDetails here.\n");
}

#[tokio::test]
async fn sign_bump_only_changed_version_and_verify_dir() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[77u8; 32]);

    write_file(&dir.path().join("alpha.zip"), b"alpha-v1");
    write_file(
        &dir.path().join("alpha.kdl"),
        "// Top comment\nname \"Alpha\"\nversion \"1.0.0\" // keep comment\npath \"Alpha\"\n",
    );
    write_file(&dir.path().join("beta.zip"), b"beta-v1");

    let opts = SignOptions {
        bump: true,
        ..SignOptions::default()
    };
    let r1 = sign_addons_with_options(dir.path(), &key, &[], &opts).await.unwrap();
    assert_eq!(r1.signed.len(), 2);
    assert!(r1.skipped.is_empty());
    assert_eq!((r1.signed[0].release, r1.signed[1].release), (Some(1), Some(1)));
    let alpha_kdl = std::fs::read_to_string(dir.path().join("alpha.kdl")).unwrap();
    assert!(
        alpha_kdl.contains("// Top comment")
            && alpha_kdl.contains("// keep comment")
            && alpha_kdl.contains("release 1")
    );

    let report = verify_dir(dir.path()).await.unwrap();
    assert!(report.all_ok(), "{report:?}");

    let r2 = sign_addons_with_options(dir.path(), &key, &[], &opts).await.unwrap();
    assert!(r2.signed.is_empty() && r2.skipped == ["alpha", "beta"]);

    std::fs::write(dir.path().join("alpha.zip"), b"alpha-v2").unwrap();
    let bad = verify_dir(dir.path()).await.unwrap();
    assert!(!bad.all_ok());
    assert!(matches!(bad.addons[0].status, VerifyStatus::Invalid(_)));
    assert_eq!(bad.addons[1].status, VerifyStatus::Ok);

    let r3 = sign_addons_with_options(dir.path(), &key, &[], &opts).await.unwrap();
    assert_eq!(
        (r3.signed.len(), r3.signed[0].id.as_str(), r3.signed[0].release),
        (1, "alpha", Some(2))
    );
    assert_eq!(r3.skipped, vec!["beta"]);

    let v_opts = SignOptions {
        bump: true,
        version: Some("1.2.0".into()),
        ..SignOptions::default()
    };
    let r4 = sign_addons_with_options(dir.path(), &key, &["alpha".into()], &v_opts)
        .await
        .unwrap();
    assert_eq!(
        (r4.signed[0].version.as_str(), r4.signed[0].release),
        ("1.2.0", Some(3))
    );
    assert!(verify_dir(dir.path()).await.unwrap().all_ok());
}

#[tokio::test]
async fn healthz_listing_cache_symlink_rejection_and_pack_addon() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("served");
    let src_dir = tmp.path().join("MyCoolAddon");
    write_file(
        &src_dir.join("main.lua"),
        r#"return { name = "My Cool Addon", author = "PackTester", version = "0.9.1", desc = "Packed cleanly via addon-server pack." }"#,
    );
    write_file(&src_dir.join(".data/user.cfg"), "secret");
    write_file(&src_dir.join(".git/HEAD"), "ref: refs/heads/main");

    let key = SigningKey::from_bytes(&[88u8; 32]);
    let report = pack_addon(
        &PackOptions {
            addon_dir: src_dir.clone(),
            out_dir: out_dir.clone(),
            id: Some("my-cool".into()),
            bump: true,
            ..PackOptions::default()
        },
        Some(&key),
    )
    .await
    .unwrap();
    assert_eq!((report.id.as_str(), report.path.as_str()), ("my-cool", "MyCoolAddon"));
    assert_eq!(report.file_count, 1, ".data and .git must be excluded");
    assert_eq!(report.version.as_deref(), Some("0.9.1"));
    assert!(report.signed.is_some() && verify_dir(&out_dir).await.unwrap().all_ok());

    let kdl_path = out_dir.join("my-cool.kdl");
    let mut kdl = std::fs::read_to_string(&kdl_path).unwrap();
    kdl.push_str("tags \"ui\" \"qol\"\n");
    std::fs::write(&kdl_path, kdl).unwrap();

    let report2 = pack_addon(
        &PackOptions {
            addon_dir: src_dir.clone(),
            out_dir: out_dir.clone(),
            id: Some("my-cool".into()),
            version: Some("1.0.0".into()),
            bump: true,
            ..PackOptions::default()
        },
        Some(&key),
    )
    .await
    .unwrap();
    let signed2 = report2.signed.unwrap();
    assert_eq!(
        (signed2.version.as_str(), signed2.release, signed2.author.as_str()),
        ("1.0.0", Some(2), "PackTester")
    );
    assert_eq!(signed2.tags, vec!["qol", "ui"]);

    let bad_dir = tmp.path().join("BadAddon");
    write_file(&bad_dir.join("main.lua"), "print('no return')");
    let bad_helper_dir = tmp.path().join("BadHelperAddon");
    write_file(
        &bad_helper_dir.join("main.lua"),
        "return { name = 'Ok', OnLoad = function() end }",
    );
    write_file(&bad_helper_dir.join("helper.lua"), "local x = 1 + * 2");
    for (addon_dir, dest) in [
        (bad_dir, out_dir.clone()),
        (bad_helper_dir, out_dir.clone()),
        (src_dir.clone(), src_dir.join("dist")),
    ] {
        assert!(pack_addon(
            &PackOptions {
                addon_dir,
                out_dir: dest,
                ..PackOptions::default()
            },
            None
        )
        .await
        .is_err());
    }

    let app = router(out_dir.clone());
    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"ok\n");

    let first = list(&app).await;
    assert_eq!((first.len(), first[0].version.as_str()), (1, "1.0.0"));
    assert_eq!(list(&app).await, first);

    #[cfg(unix)]
    {
        let secret = tmp.path().join("secret.txt");
        write_file(&secret, "top-secret");
        std::fs::create_dir_all(out_dir.join("sym")).unwrap();
        std::os::unix::fs::symlink(&secret, out_dir.join("sym/leak.txt")).unwrap();
        write_file(&out_dir.join("sym.zip"), b"zip");
        write_file(
            &out_dir.join("sym.kdl"),
            "path \"Sym\"\nsync {\n  file \"leak.txt\" to=\"Sym/leak.txt\"\n}\n",
        );
        assert!(
            list(&app).await.iter().all(|a| a.id != "sym"),
            "symlinked synced file must be skipped"
        );
        assert_eq!(
            get(&app, "/api/addons/sym/files/leak.txt").await.0,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn dedicated_client_signing_key_and_expires_at() {
    let dir = tempfile::tempdir().unwrap();
    let addon_key = SigningKey::from_bytes(&[101u8; 32]);
    let client_key = SigningKey::from_bytes(&[102u8; 32]);

    write_file(&dir.path().join("a.zip"), b"zip");
    sign_addons_with_options(
        dir.path(),
        &addon_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();

    let client_dir = dir.path().join(CLIENT_DIR);
    write_file(&client_dir.join("bin"), b"binary");
    write_file(
        &client_dir.join(CLIENT_RELEASE_FILE),
        "version \"1.0.0\"\nrelease 1\ntarget \"linux-x86_64\" \"bin\"\n",
    );

    let rel = sign_client_release_with_options(
        dir.path(),
        &client_key,
        &SignOptions {
            dedicated_client_key: true,
            expires_at: Some("2099-06-01T00:00:00Z".into()),
            ..SignOptions::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rel.expires_at.as_deref(), Some("2099-06-01T00:00:00Z"));
    assert!(client_dir.join(CLIENT_PUBLISHER_KEY_FILE).is_file() && verify_dir(dir.path()).await.unwrap().all_ok());

    let app = router(dir.path().to_path_buf());
    let (st1, pub1) = get(&app, PUBLISHER_KEY_PATH).await;
    let (st2, pub2) = get(&app, CLIENT_PUBLISHER_KEY_PATH).await;
    assert_eq!((st1, st2), (StatusCode::OK, StatusCode::OK));
    assert_eq!(
        String::from_utf8_lossy(&pub1).trim(),
        format_public_key(&addon_key.verifying_key())
    );
    assert_eq!(
        String::from_utf8_lossy(&pub2).trim(),
        format_public_key(&client_key.verifying_key())
    );

    let client_only = tempfile::tempdir().unwrap();
    let co_client = client_only.path().join(CLIENT_DIR);
    write_file(&co_client.join("bin"), b"binary");
    write_file(
        &co_client.join(CLIENT_RELEASE_FILE),
        "version \"1.0.0\"\nrelease 1\ntarget \"linux-x86_64\" \"bin\"\n",
    );
    sign_client_release_with_options(
        client_only.path(),
        &client_key,
        &SignOptions {
            dedicated_client_key: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(!client_only.path().join(PUBLISHER_KEY_FILE).exists());
    assert!(verify_dir(client_only.path()).await.unwrap().all_ok());
}

#[tokio::test]
async fn security_headers_symlink_zips_and_proxy_per_ip_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    write_file(&served.join("ok.zip"), b"zip-bytes");
    let app = router(served.clone());

    let meta_res = get_res(&app, "/api/addons").await;
    assert_eq!(meta_res.status(), StatusCode::OK);
    assert_eq!(
        meta_res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(meta_res.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");

    let dl_res = get_res(&app, "/api/addons/ok/download").await;
    assert_eq!(dl_res.status(), StatusCode::OK);
    assert_eq!(dl_res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");

    #[cfg(unix)]
    {
        let secret = tmp.path().join("outside.txt");
        write_file(&secret, "do-not-serve");
        std::os::unix::fs::symlink(&secret, served.join("evil.zip")).unwrap();
        assert!(
            list(&app).await.iter().all(|a| a.id != "evil"),
            "symlinked zip must not be listed"
        );
        assert_eq!(get(&app, "/api/addons/evil/download").await.0, StatusCode::NOT_FOUND);

        let client_dir = served.join(CLIENT_DIR);
        let real_kdl = tmp.path().join("rel.kdl");
        write_file(
            &real_kdl,
            "version \"1.0.0\"\nrelease 1\ntarget \"linux-x86_64\" \"bin\"\n",
        );
        write_file(&client_dir.join("bin"), b"bin");
        std::os::unix::fs::symlink(&real_kdl, client_dir.join(CLIENT_RELEASE_FILE)).unwrap();
        assert_eq!(
            get(&app, "/api/client/download/linux-x86_64").await.0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    let limits = Limits {
        max_connections: 3,
        max_connections_per_ip: 0,
        ..Limits::default()
    };
    let (addr, handle, task) = spawn_server(served, Transport::DevHttp, limits).await;

    let mut streams = Vec::new();
    for _ in 0..3 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().starts_with("HTTP/1.1 200"));
        streams.push(s);
    }
    if let Ok(mut extra) = TcpStream::connect(addr).await {
        let _ = extra
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        let mut buf = [0u8; 64];
        assert_eq!(
            extra.read(&mut buf).await.unwrap_or(0),
            0,
            "4th connection should be dropped by max_connections=3"
        );
    }
    drop(streams);
    handle.shutdown();
    let _ = task.await;
}

#[tokio::test]
async fn live_data_signing_and_verify_dir() {
    let dir = tempfile::tempdir().unwrap();
    let main_key = SigningKey::from_bytes(&[111u8; 32]);
    let data_key = SigningKey::from_bytes(&[112u8; 32]);

    write_file(&dir.path().join("market.zip"), b"zip-v1");
    write_file(&dir.path().join("market/prices.json"), r#"{"gold":100}"#);
    write_file(
        &dir.path().join("market.kdl"),
        "name \"Market\"\nversion \"1.0\"\npath \"Market\"\nsync {\n  file \"prices.json\" to=\"Market/prices.json\" live=#true\n}\n",
    );

    let bump = SignOptions {
        bump: true,
        ..SignOptions::default()
    };
    assert!(sign_addons_with_options(dir.path(), &main_key, &[], &bump)
        .await
        .is_err());

    let d1 = sign_data_addons(dir.path(), &data_key, &[], false, false)
        .await
        .unwrap();
    assert_eq!(d1.signed, vec![("market".into(), 1)]);
    sign_addons_with_options(dir.path(), &main_key, &[], &bump)
        .await
        .unwrap();
    assert!(verify_dir(dir.path()).await.unwrap().all_ok());

    std::fs::write(dir.path().join("market/prices.json"), r#"{"gold":250}"#).unwrap();
    let info_mid = read_addon(dir.path(), "market").await.unwrap().unwrap();
    assert_eq!(verify(&info_mid, &main_key.verifying_key()), Ok(()));
    assert!(verify_data(&info_mid, &data_key.verifying_key()).is_err());
    assert!(!verify_dir(dir.path()).await.unwrap().all_ok());

    let d2 = sign_data_addons(dir.path(), &data_key, &[], false, false)
        .await
        .unwrap();
    assert_eq!(d2.signed, vec![("market".into(), 2)]);
    assert!(verify_dir(dir.path()).await.unwrap().all_ok());

    let d3 = sign_data_addons(dir.path(), &data_key, &[], false, false)
        .await
        .unwrap();
    assert!(d3.signed.is_empty() && d3.skipped == ["market"]);

    let (st, body) = get(&router(dir.path().to_path_buf()), DATA_KEY_PATH).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        String::from_utf8_lossy(&body).trim(),
        format_public_key(&data_key.verifying_key())
    );
}

#[tokio::test]
async fn discord_auth_pkce_bot_roles_and_outage_grace() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::atomic::{AtomicBool, Ordering};

    let guild_id = "111111111111111111";
    let member_role = "222222222222222222";
    let officer_role = "333333333333333333";
    let member_uid = "444444444444444444";
    let officer_uid = "555555555555555555";

    let discord_down = Arc::new(AtomicBool::new(false));
    let member_kicked = Arc::new(AtomicBool::new(false));
    let (d_down, m_kicked) = (discord_down.clone(), member_kicked.clone());
    let mock_discord = Router::new()
        .route(
            "/oauth2/token",
            post(|body: String| async move {
                if body.contains("code=officer-code") {
                    Json(serde_json::json!({ "access_token": "tok-officer" })).into_response()
                } else if body.contains("code=member-code") {
                    Json(serde_json::json!({ "access_token": "tok-member" })).into_response()
                } else {
                    StatusCode::BAD_REQUEST.into_response()
                }
            }),
        )
        .route(
            "/users/@me",
            axum::routing::get(move |headers: HeaderMap| async move {
                match headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                {
                    "Bearer tok-officer" => {
                        Json(serde_json::json!({ "id": officer_uid, "username": "boss" })).into_response()
                    }
                    "Bearer tok-member" => {
                        Json(serde_json::json!({ "id": member_uid, "username": "raider" })).into_response()
                    }
                    _ => StatusCode::UNAUTHORIZED.into_response(),
                }
            }),
        )
        .route(
            "/guilds/{gid}/members/{uid}",
            axum::routing::get(
                move |UrlPath((gid, uid)): UrlPath<(String, String)>, headers: HeaderMap| {
                    let (d_down, m_kicked) = (d_down.clone(), m_kicked.clone());
                    async move {
                        if d_down.load(Ordering::SeqCst) {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bot secret-bot-token" || gid != guild_id {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if uid == officer_uid {
                            Json(serde_json::json!({ "roles": [member_role, officer_role] })).into_response()
                        } else if uid == member_uid && !m_kicked.load(Ordering::SeqCst) {
                            Json(serde_json::json!({ "roles": [member_role] })).into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                },
            ),
        );
    let (mock_addr, _mock_task) = spawn_mock(mock_discord).await;

    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("pub-addon.zip"), b"pub");
    write_file(&dir.path().join("member-addon.zip"), b"mem");
    write_file(
        &dir.path().join("member-addon.kdl"),
        format!("require-roles \"{member_role}\"\n"),
    );
    write_file(&dir.path().join("officer-addon.zip"), b"off");
    write_file(
        &dir.path().join("officer-addon.kdl"),
        format!("require-roles \"{officer_role}\"\n"),
    );

    let auth = Arc::new(
        DiscordAuth::new(test_discord_config(&format!("http://{mock_addr}"), |c| {
            c.client_id = "cid-123".into();
            c.client_secret = "csec-123".into();
            c.bot_token = "secret-bot-token".into();
            c.public_url = "https://addons.example.com".into();
            c.role_cache_ttl = Duration::from_secs(5);
        }))
        .unwrap(),
    );
    let app = router_with_auth(dir.path().to_path_buf(), Some(Arc::clone(&auth)));

    assert_eq!(
        list(&app).await.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        vec!["pub-addon"]
    );
    assert_eq!(
        get(&app, "/api/addons/member-addon/download").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&app, "/api/addons/officer-addon/download").await.0,
        StatusCode::UNAUTHORIZED
    );

    async fn login_as(app: &Router, oauth_code: &str, verifier: &str) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let (st, body) = send_json(
            app,
            Method::POST,
            AUTH_DISCORD_START_PATH,
            None,
            &DiscordStartRequest {
                code_challenge: challenge,
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let start: DiscordStartResponse = serde_json::from_slice(&body).unwrap();
        let state = start.auth_url.split("state=").nth(1).unwrap().to_string();

        let (st, _) = send_json(
            app,
            Method::POST,
            AUTH_DISCORD_POLL_PATH,
            None,
            &DiscordPollRequest {
                login_id: start.login_id.clone(),
                code_verifier: "x".repeat(50),
            },
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        assert_eq!(
            get(
                app,
                &format!("{AUTH_DISCORD_CALLBACK_PATH}?code={oauth_code}&state={state}")
            )
            .await
            .0,
            StatusCode::OK
        );

        let (st, body) = send_json(
            app,
            Method::POST,
            AUTH_DISCORD_POLL_PATH,
            None,
            &DiscordPollRequest {
                login_id: start.login_id,
                code_verifier: verifier.into(),
            },
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let poll: DiscordPollResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(poll.status, "ok");
        poll.token.unwrap()
    }

    let member_tok = login_as(&app, "member-code", &"m".repeat(48)).await;
    let mem_addons: Vec<AddonInfo> = get_json(&app, "/api/addons", Some(&member_tok)).await;
    assert_eq!(
        mem_addons.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        vec!["member-addon", "pub-addon"]
    );
    assert!(mem_addons.iter().find(|a| a.id == "member-addon").unwrap().restricted);
    assert!(!mem_addons.iter().find(|a| a.id == "pub-addon").unwrap().restricted);

    let dl_res = send_raw(
        &app,
        Request::get("/api/addons/member-addon/download")
            .header(header::AUTHORIZATION, format!("Bearer {member_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(dl_res.status(), StatusCode::OK);
    assert_eq!(
        dl_res
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store"),
        "auth-gated downloads must not be cached by shared proxies"
    );
    assert_eq!(
        get_authed(&app, "/api/addons/officer-addon/download", &member_tok)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    let ai: AuthInfo = get_json(&app, AUTH_INFO_PATH, Some(&member_tok)).await;
    assert_eq!(ai.status.as_deref(), Some("ok"));
    assert!(ai.user.is_some());

    let bad_ai: AuthInfo = get_json(&app, AUTH_INFO_PATH, Some("aom1.invalid.token")).await;
    assert_eq!(bad_ai.status.as_deref(), Some("unauthorized"));
    assert!(bad_ai.user.is_none());

    let officer_tok = login_as(&app, "officer-code", &"o".repeat(48)).await;
    let off_addons: Vec<AddonInfo> = get_json(&app, "/api/addons", Some(&officer_tok)).await;
    assert_eq!(off_addons.len(), 3);
    assert!(off_addons.iter().find(|a| a.id == "officer-addon").unwrap().restricted);
    assert_eq!(
        get_authed(&app, "/api/addons/officer-addon/download", &officer_tok)
            .await
            .0,
        StatusCode::OK
    );

    auth.expire_role_cache_for_test(false);
    discord_down.store(true, Ordering::SeqCst);
    assert_eq!(
        get_authed(&app, "/api/addons/officer-addon/download", &officer_tok)
            .await
            .0,
        StatusCode::OK
    );

    discord_down.store(false, Ordering::SeqCst);
    member_kicked.store(true, Ordering::SeqCst);
    auth.expire_role_cache_for_test(false);
    assert_eq!(
        get_authed(&app, "/api/addons/member-addon/download", &member_tok)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    let kicked_ai: AuthInfo = get_json(&app, AUTH_INFO_PATH, Some(&member_tok)).await;
    assert_eq!(kicked_ai.status.as_deref(), Some("forbidden"));
    assert!(kicked_ai.user.is_some());
    let fallback_addons: Vec<AddonInfo> = get_json(&app, "/api/addons", Some(&member_tok)).await;
    assert_eq!(
        fallback_addons.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        vec!["pub-addon"]
    );
    assert_eq!(
        get_authed(&app, "/api/addons/pub-addon/download", &member_tok).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn discord_role_lookup_coalescing_and_429_backoff() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let rate_limited = Arc::new(AtomicBool::new(false));
    let release_gate = Arc::new(tokio::sync::Notify::new());
    let first_entered = Arc::new(tokio::sync::Notify::new());
    let mock = Router::new().route(
        "/guilds/111111111111111111/members/{uid}",
        axum::routing::get({
            let (hits, rl, release_gate, first_entered) = (
                hits.clone(),
                rate_limited.clone(),
                release_gate.clone(),
                first_entered.clone(),
            );
            move || {
                let (hits, rl, release_gate, first_entered) =
                    (hits.clone(), rl.clone(), release_gate.clone(), first_entered.clone());
                async move {
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        first_entered.notify_one();
                        release_gate.notified().await;
                    }
                    if rl.load(Ordering::SeqCst) {
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(header::RETRY_AFTER, "5")],
                            "rate limited",
                        )
                            .into_response()
                    } else {
                        Json(serde_json::json!({ "roles": ["222222222222222222"] })).into_response()
                    }
                }
            }
        }),
    );
    let (addr, _mock) = spawn_mock(mock).await;

    let auth = Arc::new(
        DiscordAuth::new(test_discord_config(&format!("http://{addr}"), |c| {
            c.role_cache_ttl = Duration::from_secs(5);
            c.outage_grace_ttl = Duration::from_secs(5);
            c.discord_authorize_base = format!("http://{addr}/oauth2/authorize");
        }))
        .unwrap(),
    );
    let token = auth.sign_session_token(&addon_shared::AuthUser {
        id: "999999999999999999".into(),
        username: "alice".into(),
    });
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );

    let mut set = tokio::task::JoinSet::new();
    set.spawn({
        let (a, h) = (auth.clone(), headers.clone());
        async move { a.auth_info(&h).await }
    });
    // Wait until the first request holds the per-user lookup lock, then spawn 5 concurrent contenders.
    first_entered.notified().await;
    for _ in 0..5 {
        let (a, h) = (auth.clone(), headers.clone());
        set.spawn(async move { a.auth_info(&h).await });
    }
    tokio::task::yield_now().await;
    release_gate.notify_one();
    while let Some(res) = set.join_next().await {
        assert_eq!(res.unwrap().status.as_deref(), Some("ok"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "concurrent lookups should coalesce");

    auth.expire_role_cache_for_test(true);
    rate_limited.store(true, Ordering::SeqCst);
    let info1 = auth.auth_info(&headers).await;
    assert_eq!(info1.status.as_deref(), Some("unavailable"));
    assert_eq!(info1.user.as_ref().map(|u| u.username.as_str()), Some("alice"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let info2 = auth.auth_info(&headers).await;
    assert_eq!(info2.status.as_deref(), Some("unavailable"));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "429 Retry-After backoff should prevent hammering Discord"
    );
}

#[tokio::test]
async fn serves_standardized_addon_icons_and_packs_root_icon() {
    let dir = tempfile::tempdir().unwrap();
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-body";
    let webp_bytes = b"RIFF\x00\x00\x00\x00WEBPfake-webp";

    write_file(&dir.path().join("flat.zip"), b"zip1");
    write_file(&dir.path().join("flat.png"), png_bytes);
    write_file(&dir.path().join("nested.zip"), b"zip2");
    write_file(&dir.path().join("nested/icon.webp"), webp_bytes);
    write_file(&dir.path().join("nested.png"), png_bytes);
    write_file(&dir.path().join("custom.zip"), b"zip3");
    write_file(&dir.path().join("custom.kdl"), "icon \"assets/logo.png\"\nrelease 1\n");
    write_file(&dir.path().join("custom/assets/logo.png"), png_bytes);
    write_file(&dir.path().join("plain.zip"), b"zip4");

    let src_dir = tempfile::tempdir().unwrap();
    let packed_src = src_dir.path().join("PackedHud");
    write_file(
        &packed_src.join("main.lua"),
        "return { name = \"Packed HUD\", version = \"1.0.0\" }\n",
    );
    write_file(&packed_src.join("icon.png"), png_bytes);

    let key = SigningKey::from_bytes(&[17u8; 32]);
    let report = pack_addon(
        &PackOptions {
            addon_dir: packed_src,
            out_dir: dir.path().to_path_buf(),
            id: Some("packed".into()),
            bump: true,
            ..PackOptions::default()
        },
        Some(&key),
    )
    .await
    .unwrap();
    assert!(dir.path().join("packed.png").is_file());
    let signed = report.signed.expect("packed addon should be signed");
    assert_eq!(signed.icon.as_deref(), Some("/api/addons/packed/icon"));
    assert!(verify(&signed, &key.verifying_key()).is_ok());

    let app = router(dir.path().to_path_buf());
    let addons = list(&app).await;
    let by_id = |id: &str| addons.iter().find(|a| a.id == id).unwrap().clone();
    for (id, expected) in [
        ("flat", Some("/api/addons/flat/icon")),
        ("nested", Some("/api/addons/nested/icon")),
        ("custom", Some("/api/addons/custom/icon")),
        ("plain", None),
        ("packed", Some("/api/addons/packed/icon")),
    ] {
        assert_eq!(by_id(id).icon.as_deref(), expected, "{id}");
    }
    assert!(verify(&by_id("packed"), &key.verifying_key()).is_ok());

    for (uri, ct, expected) in [
        ("/api/addons/flat/icon", "image/png", png_bytes.as_slice()),
        ("/api/addons/nested/icon", "image/webp", webp_bytes.as_slice()),
    ] {
        let res = get_res(&app, uri).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), ct);
        assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), expected);
    }

    let (st, icon_body) = get(&app, "/api/addons/custom/icon").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(icon_body.as_ref(), png_bytes);
    assert_eq!(get(&app, "/api/addons/plain/icon").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_hardening_public_url_per_ip_limits_and_headers() {
    let base_cfg = |public_url: &str| {
        test_discord_config("https://discord.com/api/v10", |c| {
            c.public_url = public_url.into();
        })
    };
    for bad in [
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.com",
        "https://user:pass@addons.example.com",
    ] {
        assert!(DiscordAuth::new(base_cfg(bad)).is_err(), "{bad}");
    }
    assert!(DiscordAuth::new(base_cfg("http://127.0.0.1:3000")).is_ok());
    let auth = Arc::new(DiscordAuth::new(base_cfg("https://addons.example.com")).unwrap());

    let ip_a: std::net::IpAddr = "198.51.100.10".parse().unwrap();
    let ip_b: std::net::IpAddr = "198.51.100.20".parse().unwrap();
    let challenge = "a".repeat(43);
    for _ in 0..8 {
        auth.start_login_for_ip(
            DiscordStartRequest {
                code_challenge: challenge.clone(),
            },
            Some(ip_a),
        )
        .unwrap();
    }
    assert_eq!(
        auth.start_login_for_ip(
            DiscordStartRequest {
                code_challenge: challenge.clone()
            },
            Some(ip_a)
        )
        .unwrap_err()
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(auth
        .start_login_for_ip(
            DiscordStartRequest {
                code_challenge: challenge
            },
            Some(ip_b)
        )
        .is_ok());

    for i in 0..60 {
        assert!(auth
            .check_poll_rate_limit_for_ip(&format!("{i:064x}"), Some(ip_a))
            .is_ok());
    }
    let next_fake = format!("{:064x}", 999);
    assert_eq!(
        auth.check_poll_rate_limit_for_ip(&next_fake, Some(ip_a)),
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(auth.check_poll_rate_limit_for_ip(&next_fake, Some(ip_b)).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let app = router_with_auth(dir.path().to_path_buf(), Some(auth));
    assert_eq!(
        get_res(&app, "/healthz")
            .await
            .headers()
            .get(header::REFERRER_POLICY)
            .unwrap(),
        "no-referrer"
    );

    let huge_json = format!("{{\"code_challenge\":\"{}\"}}", "a".repeat(5 * 1024));
    let res = send_raw(
        &app,
        Request::post(AUTH_DISCORD_START_PATH)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(huge_json))
            .unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let pub_dir = tempfile::tempdir().unwrap();
    write_file(&pub_dir.path().join("cool.zip"), b"zip");
    write_file(
        &pub_dir.path().join("cool.kdl"),
        "name \"Cool\"\nversion \"1.0\"\npath \"Cool\"\n",
    );
    let pub_app = router(pub_dir.path().to_path_buf());
    let first = get_res(&pub_app, "/api/addons").await;
    assert_eq!(first.status(), StatusCode::OK);
    let etag = first
        .headers()
        .get(header::ETAG)
        .expect("expected ETag header")
        .to_str()
        .unwrap()
        .to_string();
    let second = send_raw(
        &pub_app,
        Request::get("/api/addons")
            .header(header::IF_NONE_MATCH, &etag)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(second.headers().get(header::ETAG).unwrap(), etag.as_str());
}

#[tokio::test]
async fn sqlite_wal_ttl_sweeper_quotas_metrics_and_verify_consistency() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    let publish_dir = catalog_dir.join(".publish");
    std::fs::create_dir_all(publish_dir.join("staged")).unwrap();

    let server_key = SigningKey::from_bytes(&[71u8; 32]);
    let author_key = SigningKey::from_bytes(&[72u8; 32]);
    let author_pub = format_public_key(&author_key.verifying_key());
    let alice_id = "222222222222222222";

    // Build a valid addon zip and sign it in the catalog so live disk matches SQLite state.
    let zip_bytes = make_zip(&[(
        "SampleAddon/main.lua",
        b"return { name = 'Sample Addon', version = '1.0.0', OnLoad = function() end }",
    )]);
    let zip_sha = hex::encode(Sha256::digest(&zip_bytes));
    write_file(&catalog_dir.join("sample-addon.zip"), &zip_bytes);
    write_file(
        &catalog_dir.join("sample-addon.kdl"),
        "name \"Sample Addon\"\nversion \"1.0.0\"\nrelease 1\npath \"SampleAddon\"\n",
    );
    sign_addons(&catalog_dir, &server_key, &[], false).await.unwrap();

    // Seed publish.db directly with a linked key, one live addon, and one already-stale pending submission.
    let old_sub_id = "abcdef0123456789abcdef01";
    write_file(
        &publish_dir.join("staged").join(format!("{old_sub_id}.zip")),
        &zip_bytes,
    );
    {
        let db = crate::publish_db::PublishDb::open(&publish_dir).unwrap();
        db.write_tx(|tx| {
            tx.upsert_key(
                alice_id,
                &crate::publish::RegisteredAuthorKey {
                    public_key: author_pub.clone(),
                    username: "alice".into(),
                    registered_at: "2026-01-01T00:00:00Z".into(),
                    force_review_next: false,
                },
            )?;
            tx.upsert_addon(&crate::publish::PublishedAddonRecord {
                id: "sample-addon".into(),
                name: "Sample Addon".into(),
                version: "1.0.0".into(),
                release: 1,
                path: "SampleAddon".into(),
                meta: addon_shared::publish::AddonPublishMeta::default(),
                owner_id: alice_id.into(),
                owner_name: "alice".into(),
                collaborators: vec![],
            })?;
            tx.upsert_submission(&crate::publish::StoredSubmission {
                submission_id: old_sub_id.into(),
                addon_id: "stale-addon".into(),
                name: "Stale Addon".into(),
                version: "0.1.0".into(),
                path: "StaleAddon".into(),
                meta: addon_shared::publish::AddonPublishMeta::default(),
                notes: String::new(),
                submitter_id: alice_id.into(),
                submitter_name: "alice".into(),
                submitter_key: author_pub,
                is_update: false,
                status: "pending".into(),
                zip_size: zip_bytes.len() as u64,
                zip_sha256: zip_sha.clone(),
                icon_ext: None,
                lua_warnings: vec![],
                sync_files: vec![],
                created_at: "2020-01-01T00:00:00Z".into(),
                review_note: String::new(),
            })
        })
        .unwrap();
    }

    // Opening PublishService loads persisted state directly from SQLite WAL.
    let svc = PublishService::new(test_publish_config(
        publish_dir.clone(),
        71,
        &["999999999999999999"],
        &[],
    ))
    .unwrap()
    .with_quotas(PublishQuotas {
        max_addons_per_user: 1,
        max_total_addons: 10,
        max_user_storage_bytes: 10 * 1024 * 1024,
        max_total_storage_bytes: 50 * 1024 * 1024,
        pending_ttl: Duration::from_secs(60),
    });
    let h = TestPublishHarness::from_parts(tmp, catalog_dir, publish_dir, svc);
    assert!(h.publish_dir.join("publish.db").is_file());

    // Healthy verify_dir_with_publish checks signatures + SQLite integrity + live/staged consistency.
    let report = verify_dir_with_publish(&h.catalog_dir, Some(&h.publish_dir))
        .await
        .unwrap();
    assert!(
        report.publish_checked && report.all_ok(),
        "expected clean verify report: {report:?}"
    );

    // TTL sweeper must expire the 2020 pending submission, remove its staged zip, and write SQLite audit_log only.
    assert_eq!(h.svc.sweep_expired_submissions().await, 1);
    assert!(!h.publish_dir.join("staged").join(format!("{old_sub_id}.zip")).exists());
    let snap = h.svc.metrics_snapshot().await;
    assert_eq!(
        (
            snap.addons_total,
            snap.author_keys_total,
            snap.pending_submissions,
            snap.expired_submissions_total
        ),
        (1, 1, 0, 1)
    );
    let actions = read_audit_actions(&h.publish_dir).unwrap();
    assert!(actions.iter().any(|a| a == "submission_expired"), "{actions:?}");
    assert!(!h.publish_dir.join("audit.jsonl").exists());

    // Re-opening PublishService reads persisted state directly from SQLite WAL.
    let alice = member(alice_id, "alice", &[]);
    let status = h.svc.status(&alice).await.unwrap();
    assert_eq!(
        (status.my_addons.len(), status.my_addons[0].id.as_str()),
        (1, "sample-addon")
    );

    // Per-user addon count quota (max_addons_per_user = 1) rejects a second new addon.
    let zip2_bytes = make_zip(&[(
        "SecondAddon/main.lua",
        b"return { name = 'Second Addon', version = '1.0.0', OnLoad = function() end }",
    )]);
    let quota_err = h
        .submit_signed(
            &alice,
            &author_key,
            submit_req("second-addon", "Second Addon", "1.0.0", "SecondAddon", "alice"),
            &zip2_bytes,
            addon_shared::now_unix_secs(),
        )
        .await
        .expect_err("quota must reject second addon");
    assert_eq!(quota_err.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(quota_err.message.contains("per-account limit"), "{}", quota_err.message);

    // Prometheus /metrics endpoint: loopback open by default, Bearer-protected when token configured.
    let app_token = router_with_metrics(
        h.catalog_dir.clone(),
        None,
        Some(Arc::clone(&h.svc)),
        Arc::new(ServerMetrics::default()),
        Some(Arc::new("secret-metrics-token".into())),
    );
    assert_eq!(get(&app_token, "/metrics").await.0, StatusCode::UNAUTHORIZED);
    let (st_ok, body_ok) = get_authed(&app_token, "/metrics", "secret-metrics-token").await;
    assert_eq!(st_ok, StatusCode::OK);
    let metrics_text = std::str::from_utf8(&body_ok).unwrap();
    for needle in [
        "addon_server_catalog_addons 1",
        "addon_server_publish_addons 1",
        "addon_server_publish_expired_submissions_total 1",
        "addon_server_http_requests_total{class=\"4xx\"} 1",
    ] {
        assert!(metrics_text.contains(needle), "missing {needle:?} in {metrics_text}");
    }

    // Verify catches release drift and orphaned staged files.
    write_file(
        &h.catalog_dir.join("sample-addon.kdl"),
        "name \"Sample Addon\"\nversion \"1.0.0\"\nrelease 99\npath \"SampleAddon\"\n",
    );
    write_file(&h.publish_dir.join("staged/orphan.zip"), b"junk");
    let bad_report = verify_dir_with_publish(&h.catalog_dir, Some(&h.publish_dir))
        .await
        .unwrap();
    assert!(!bad_report.all_ok());
    for needle in ["release mismatch", "orphan.zip"] {
        assert!(
            bad_report.publish_issues.iter().any(|m| m.contains(needle)),
            "{:?}",
            bad_report.publish_issues
        );
    }
}

#[tokio::test]
async fn publish_security_regressions_key_recovery_timestamp_dot_data_and_metrics_proxy() {
    let h = TestPublishHarness::build(41, &["999000000000000001"], &[], |s| s);
    let alice = member("100000000000000001", "alice", &[]);
    let key1 = SigningKey::from_bytes(&[42u8; 32]);
    let key2 = SigningKey::from_bytes(&[43u8; 32]);

    // 1. Register key1, recover to key2 (sets force_review_next = true), then re-register key2 (must NOT clear it).
    h.register_key(&alice, &key1, false).await;
    let resp = h.register_key(&alice, &key2, true).await;
    assert!(resp.message.contains("recovery mode"), "{}", resp.message);
    let resp2 = h.register_key(&alice, &key2, false).await;
    assert!(
        resp2.message.contains("recovery mode"),
        "re-registering key must preserve force_review_next: {}",
        resp2.message
    );

    // 2. Extreme timestamp (i64::MIN) must return 400 Bad Request, not panic.
    let mut bad_ts = submit_req("valid-addon", "Valid", "1.0.0", "Valid", "alice");
    bad_ts.timestamp = i64::MIN;
    bad_ts.signature = "AAAA".into();
    let ts_err = h
        .svc
        .submit(&h.app_state, &alice, bad_ts)
        .await
        .expect_err("i64::MIN timestamp must be rejected without panicking");
    assert_eq!(ts_err.status, StatusCode::BAD_REQUEST);

    // 3. Proxied /metrics without a configured token must be rejected with 403 Forbidden.
    let app_open = router_with_metrics(
        h.catalog_dir.clone(),
        None,
        Some(Arc::clone(&h.svc)),
        Arc::new(ServerMetrics::default()),
        None,
    );
    let proxied_res = send_raw(
        &app_open,
        Request::get("/metrics")
            .header("x-forwarded-for", "203.0.113.5")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(proxied_res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn compression_and_publish_webhook_validation_and_delivery() {
    use tokio::sync::Mutex as TokioMutex;

    // 1. Gzip compression compresses JSON catalog listings while skipping already-compressed zips.
    let dir = tempfile::tempdir().unwrap();
    write_file(&dir.path().join("alpha.zip"), vec![b'P'; 256]);
    write_file(
        &dir.path().join("alpha.kdl"),
        "name \"Alpha Addon\"\nversion \"1.2.3\"\npath \"Alpha\"\ndescription \"A nice long description so compression activates cleanly.\"\n",
    );
    let app = router(dir.path().to_path_buf());
    let list_res = send_raw(
        &app,
        Request::get("/api/addons")
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(list_res.status(), StatusCode::OK);
    assert_eq!(
        list_res
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let zip_res = send_raw(
        &app,
        Request::get("/api/addons/alpha/download")
            .header(header::ACCEPT_ENCODING, "gzip")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(zip_res.status(), StatusCode::OK);
    assert!(
        zip_res.headers().get(header::CONTENT_ENCODING).is_none(),
        "zip archives must not be double-compressed"
    );

    // 2. Webhook URL validation rules.
    use crate::publish::validate_publish_webhook_url;
    for (url, dev_http, ok) in [
        (
            "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz012345",
            false,
            true,
        ),
        (
            "https://evil.example/api/webhooks/123456789012345678/abcdef0123456789",
            false,
            false,
        ),
        ("http://127.0.0.1:9999/hook", false, false),
        ("http://127.0.0.1:9999/hook", true, true),
        (
            "https://user:pass@discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz",
            false,
            false,
        ),
    ] {
        assert_eq!(validate_publish_webhook_url(url, dev_http).is_ok(), ok, "{url}");
    }

    // 3. End-to-end webhook delivery on submission with safe `allowed_mentions: { parse: [] }`.
    let received: Arc<TokioMutex<Vec<serde_json::Value>>> = Arc::new(TokioMutex::new(Vec::new()));
    let rec_clone = Arc::clone(&received);
    let mock_app = Router::new().route(
        "/hook",
        post(move |Json(body): Json<serde_json::Value>| {
            let rec = Arc::clone(&rec_clone);
            async move {
                rec.lock().await.push(body);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let (hook_addr, mock_task) = spawn_mock(mock_app).await;

    let author_key = SigningKey::from_bytes(&[82u8; 32]);
    let h = TestPublishHarness::build(81, &["111111111111111111"], &[], |s| {
        s.with_webhook_url(&format!("http://{hook_addr}/hook"), true).unwrap()
    });
    let alice = member("222222222222222222", "alice", &[]);
    h.register_key(&alice, &author_key, false).await;

    let zip_bytes = make_zip(&[("HookMod/main.lua", b"return { name = 'HookMod', version = '1.0.0' }")]);
    let mut req = submit_req("hook-mod", "@everyone HookMod", "1.0.0", "HookMod", "alice");
    req.description = "test".into();
    h.submit_signed(&alice, &author_key, req, &zip_bytes, addon_shared::now_unix_secs())
        .await
        .unwrap();

    for _ in 0..40 {
        if !received.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    mock_task.abort();
    let hooks = received.lock().await;
    assert_eq!(hooks.len(), 1, "expected 1 Discord webhook notification");
    assert_eq!(hooks[0]["allowed_mentions"]["parse"], serde_json::json!([]));
    assert_eq!(hooks[0]["embeds"][0]["title"], "New addon submission pending review");
}

#[tokio::test]
async fn reviewer_access_policy_and_disk_only_addon_management() {
    use addon_shared::publish::{
        AddonHistoryResponse, PublishStatus, TransferOwnerRequest, UnpublishAddonRequest, UpdateAddonPolicyRequest,
        PUBLISH_POLICY_PATH, PUBLISH_STATUS_PATH, PUBLISH_TRANSFER_PATH, PUBLISH_UNPUBLISH_PATH,
    };

    let guild_id = "111111111111111111";
    let reviewer_role = "222222222222222222";
    let officer_role = "333333333333333333";
    let raider_role = "444444444444444444";
    let (mod_id, officer_id, member_id) = ("900000000000000001", "900000000000000002", "900000000000000003");

    let mock_discord = Router::new()
        .route(
            "/guilds/111111111111111111/members/{uid}",
            axum::routing::get(move |UrlPath(uid): UrlPath<String>| async move {
                let roles: Vec<&str> = match uid.as_str() {
                    "900000000000000001" => vec![reviewer_role, officer_role],
                    "900000000000000002" => vec![officer_role],
                    "900000000000000003" => vec![raider_role],
                    _ => return StatusCode::NOT_FOUND.into_response(),
                };
                Json(serde_json::json!({ "roles": roles })).into_response()
            }),
        )
        .route(
            "/guilds/111111111111111111/roles",
            axum::routing::get(move || async move {
                Json(serde_json::json!([
                    { "id": guild_id, "name": "@everyone", "position": 0 },
                    { "id": raider_role, "name": "Raider", "position": 5 },
                    { "id": officer_role, "name": "Officer", "position": 10 },
                    { "id": reviewer_role, "name": "Reviewer", "position": 20 }
                ]))
            }),
        );
    let (mock_addr, mock_task) = spawn_mock(mock_discord).await;

    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    for (id, name, folder) in [
        ("disk-addon", "Disk Addon", "DiskAddon"),
        ("drop-addon", "Drop Addon", "DropAddon"),
    ] {
        let entry = format!("{folder}/main.lua");
        write_file(
            &catalog_dir.join(format!("{id}.zip")),
            make_zip(&[(&entry, b"return { name = 'Disk', version = '1.0.0' }")]),
        );
        write_file(
            &catalog_dir.join(format!("{id}.kdl")),
            format!("name \"{name}\"\nversion \"1.0.0\"\nrelease 1\npath \"{folder}\"\n"),
        );
    }

    let server_key = SigningKey::from_bytes(&[91u8; 32]);
    sign_addons(&catalog_dir, &server_key, &[], false).await.unwrap();

    let auth = Arc::new(
        DiscordAuth::new(test_discord_config(&format!("http://{mock_addr}"), |c| {
            c.discord_authorize_base = format!("http://{mock_addr}/oauth2/authorize");
        }))
        .unwrap(),
    );
    let tok = |id: &str, name: &str| {
        auth.sign_session_token(&addon_shared::AuthUser {
            id: id.into(),
            username: name.into(),
        })
    };
    let (mod_tok, officer_tok, member_tok) = (tok(mod_id, "mod"), tok(officer_id, "officer"), tok(member_id, "member"));
    let publish = Arc::new(
        PublishService::new(test_publish_config(
            tmp.path().join("publish"),
            91,
            &[reviewer_role],
            &[],
        ))
        .unwrap(),
    );
    let app = router_with_options(catalog_dir.clone(), Some(auth), Some(publish));

    // 1. Reviewer sees disk-only addons + sorted guild roles (skipping @everyone).
    let status: PublishStatus = get_json(&app, PUBLISH_STATUS_PATH, Some(&mod_tok)).await;
    assert!(status.is_reviewer);
    assert_eq!(
        status.guild_roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(),
        vec!["Reviewer", "Officer", "Raider"]
    );
    let disk_entry = status
        .my_addons
        .iter()
        .find(|a| a.id == "disk-addon")
        .expect("reviewer should see disk-only addon");
    assert!(disk_entry.owner_id.is_empty() && !disk_entry.require_auth && disk_entry.require_roles.is_empty());

    // 2. Non-reviewer cannot update addon policy.
    let (st, _) = send_json(
        &app,
        Method::POST,
        PUBLISH_POLICY_PATH,
        Some(&member_tok),
        &UpdateAddonPolicyRequest {
            addon_id: "disk-addon".into(),
            require_auth: true,
            require_roles: vec![officer_role.into()],
            warning: "Nope".into(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Reviewer gates disk-addon to Officer role and sets a warning banner.
    let (st, _) = send_json(
        &app,
        Method::POST,
        PUBLISH_POLICY_PATH,
        Some(&mod_tok),
        &UpdateAddonPolicyRequest {
            addon_id: "disk-addon".into(),
            require_auth: true,
            require_roles: vec![officer_role.into()],
            warning: "Officers only".into(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Unauthenticated and non-Officer guild member cannot see or download disk-addon.
    assert!(!list(&app).await.iter().any(|a| a.id == "disk-addon"));
    assert_eq!(
        get(&app, "/api/addons/disk-addon/download").await.0,
        StatusCode::UNAUTHORIZED
    );
    let member_list: Vec<AddonInfo> = get_json(&app, "/api/addons", Some(&member_tok)).await;
    assert!(!member_list.iter().any(|a| a.id == "disk-addon"));
    assert_eq!(
        get_authed(&app, "/api/addons/disk-addon/download", &member_tok).await.0,
        StatusCode::FORBIDDEN
    );

    // Officer sees disk-addon with the updated warning AND a valid re-signed Ed25519 signature.
    let officer_list: Vec<AddonInfo> = get_json(&app, "/api/addons", Some(&officer_tok)).await;
    let gated = officer_list
        .iter()
        .find(|a| a.id == "disk-addon")
        .expect("officer must see officer-gated addon");
    assert_eq!(gated.warning.as_deref(), Some("Officers only"));
    verify(gated, &server_key.verifying_key()).expect("warning update must re-sign .sig cleanly");
    assert_eq!(
        get_authed(&app, "/api/addons/disk-addon/download", &officer_tok)
            .await
            .0,
        StatusCode::OK
    );

    // 4. Reviewer can inspect history of a disk-only addon without 404.
    let hist: AddonHistoryResponse = get_json(&app, "/api/publish/addon/disk-addon/history", Some(&mod_tok)).await;
    assert!(hist.history.is_empty());

    // 5. Reviewer adopts disk-addon by assigning an owner, keeping its policy intact.
    let (st, body) = send_json(
        &app,
        Method::POST,
        PUBLISH_TRANSFER_PATH,
        Some(&mod_tok),
        &TransferOwnerRequest {
            addon_id: "disk-addon".into(),
            new_owner_id: officer_id.into(),
            timestamp: 0,
            signature: String::new(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["status"],
        "adopted"
    );

    let status_after: PublishStatus = get_json(&app, PUBLISH_STATUS_PATH, Some(&mod_tok)).await;
    let adopted = status_after.my_addons.iter().find(|a| a.id == "disk-addon").unwrap();
    assert_eq!(
        (adopted.owner_id.as_str(), adopted.warning.as_str()),
        (officer_id, "Officers only")
    );
    assert!(adopted.require_auth);
    assert_eq!(adopted.require_roles, vec![officer_role.to_string()]);

    // 6. Reviewer can unpublish a still-untracked disk-only addon directly.
    let (st, body) = send_json(
        &app,
        Method::POST,
        PUBLISH_UNPUBLISH_PATH,
        Some(&mod_tok),
        &UnpublishAddonRequest {
            addon_id: "drop-addon".into(),
            reason: "retired".into(),
            timestamp: 0,
            signature: String::new(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap()["status"],
        "unpublished"
    );
    for ext in ["zip", "kdl", "sig"] {
        assert!(!catalog_dir.join(format!("drop-addon.{ext}")).exists());
    }

    mock_task.abort();
}

#[tokio::test]
async fn serves_optional_server_icon_from_dir_or_explicit_path_and_rejects_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let png_bytes = b"\x89PNG\r\n\x1a\nserver-icon-png";
    let webp_bytes = b"RIFF\x00\x00\x00\x00WEBPserver-icon-webp";
    let icon_app = |icon: PathBuf| {
        router_with_server_icon(
            dir.path().to_path_buf(),
            None,
            None,
            Arc::new(ServerMetrics::default()),
            None,
            Some(icon),
        )
    };

    // 1. No icon configured and no <dir>/icon.* present -> 404 and server_icon=None.
    let app = router(dir.path().to_path_buf());
    assert_eq!(get_json::<AuthInfo>(&app, AUTH_INFO_PATH, None).await.server_icon, None);
    assert_eq!(get(&app, addon_shared::SERVER_ICON_PATH).await.0, StatusCode::NOT_FOUND);

    // 2. Dropping <dir>/icon.png auto-detects and advertises /api/icon?v=<hash>.
    write_file(&dir.path().join("icon.png"), png_bytes);
    let auto_url = get_json::<AuthInfo>(&app, AUTH_INFO_PATH, None)
        .await
        .server_icon
        .expect("auto-detected icon.png must be advertised");
    assert!(auto_url.starts_with("/api/icon?v="), "unexpected url: {auto_url}");

    let res = get_res(&app, &auto_url).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert!(res
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("max-age=300"));
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), png_bytes);

    // 3. Explicit --icon / icon path overrides <dir>/icon.png and updates the cache-busting query.
    let custom_dir = tempfile::tempdir().unwrap();
    let custom_icon = custom_dir.path().join("guild-logo.webp");
    write_file(&custom_icon, webp_bytes);
    let app_custom = icon_app(custom_icon);
    let custom_url = get_json::<AuthInfo>(&app_custom, AUTH_INFO_PATH, None)
        .await
        .server_icon
        .expect("explicit server icon must be advertised");
    assert!(custom_url.starts_with("/api/icon?v=") && custom_url != auto_url);

    let res = get_res(&app_custom, addon_shared::SERVER_ICON_PATH).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), "image/webp");
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), webp_bytes);

    // 4. Symlinked server icons are rejected (never followed).
    #[cfg(unix)]
    {
        let link_path = custom_dir.path().join("symlink.png");
        std::os::unix::fs::symlink(dir.path().join("icon.png"), &link_path).unwrap();
        let app_link = icon_app(link_path);
        assert_eq!(
            get_json::<AuthInfo>(&app_link, AUTH_INFO_PATH, None).await.server_icon,
            None
        );
        assert_eq!(
            get(&app_link, addon_shared::SERVER_ICON_PATH).await.0,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn security_and_icon_hardening_regressions() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Spoofed icon.png (HTML bytes instead of PNG magic) is rejected and 404 gets Cache-Control: no-store.
    write_file(&dir.path().join("icon.png"), b"<html>not a png</html>");
    let app = router(dir.path().to_path_buf());
    assert_eq!(get_json::<AuthInfo>(&app, AUTH_INFO_PATH, None).await.server_icon, None);

    let res = get_res(&app, addon_shared::SERVER_ICON_PATH).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        res.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(validate_server_icon_path(&dir.path().join("icon.png")).is_err());

    // 2. pack_addon refuses reserved addon ID "icon".
    let addon_src = tempfile::tempdir().unwrap();
    write_file(
        &addon_src.path().join("main.lua"),
        b"return { name = 'Icon', version = '1.0', OnLoad = function() end }\n",
    );
    let pack_err = pack_addon(
        &PackOptions {
            addon_dir: addon_src.path().to_path_buf(),
            out_dir: dir.path().to_path_buf(),
            id: Some("icon".into()),
            ..PackOptions::default()
        },
        None,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(pack_err.contains("reserved"), "{pack_err}");

    // 3. Invalid local KDL icon falls back to None rather than emitting a broken relative path.
    write_file(&dir.path().join("myaddon.zip"), b"myaddon zip bytes");
    write_file(&dir.path().join("myaddon.kdl"), "name \"My\"\nicon \"missing.png\"\n");
    assert_eq!(read_addon(dir.path(), "myaddon").await.unwrap().unwrap().icon, None);

    // 4. Limits Debug output redacts metrics_token.
    let limits = Limits {
        metrics_token: Some("super-secret-metrics-token".into()),
        ..Limits::default()
    };
    let dbg = format!("{limits:?}");
    assert!(
        !dbg.contains("super-secret-metrics-token") && dbg.contains("<redacted>"),
        "{dbg}"
    );

    // 5. resolve_client_ip fails closed when X-Forwarded-For contains an unparseable token.
    let auth = DiscordAuth::new(test_discord_config("http://127.0.0.1:1", |c| {
        c.guild_id = "123456789012345678".into();
        c.session_secret = [7u8; 32].to_vec();
    }))
    .unwrap()
    .with_trusted_proxies(["10.0.0.1".parse::<TrustedProxyNet>().unwrap()]);
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.2.3.4, not-an-ip, 10.0.0.1"),
    );
    let peer: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    assert_eq!(auth.resolve_client_ip(Some(peer), &headers), Some(peer));

    // 6. Public catalog files written by pack_addon have Unix mode 0o644 (not 0o600).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out_dir = tempfile::tempdir().unwrap();
        let src_dir = tempfile::tempdir().unwrap();
        write_file(
            &src_dir.path().join("Main.lua"),
            b"return { name = 'PermTest', version = '1.0', OnLoad = function() end }\n",
        );
        pack_addon(
            &PackOptions {
                addon_dir: src_dir.path().to_path_buf(),
                out_dir: out_dir.path().to_path_buf(),
                id: Some("permtest".into()),
                ..PackOptions::default()
            },
            None,
        )
        .await
        .unwrap();
        for name in ["permtest.zip", "permtest.kdl"] {
            let mode = std::fs::metadata(out_dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & 0o044, 0o044, "{name} must be group/world readable: {mode:#o}");
        }
    }
}

#[tokio::test]
async fn pack_addon_optional_api_check_uses_bundled_and_custom_specs() {
    let tmp = tempfile::tempdir().unwrap();
    let (src_dir, out_dir) = (tmp.path().join("ApiPack"), tmp.path().join("out"));
    std::fs::create_dir_all(&out_dir).unwrap();
    write_file(
        &src_dir.join("main.lua"),
        r#"
local api = require("api")
local addon = { name = "ApiPack", version = "1.0.0", author = "Dev" }
function addon.OnLoad()
    api.NewMod:BrandNew(1)
end
return addon
"#,
    );

    // Bundled spec records unknown NewMod as a calm advisory note (separate from pack warnings) without failing pack.
    let rep_bundled = pack_addon(
        &PackOptions {
            addon_dir: src_dir.clone(),
            out_dir: out_dir.clone(),
            check_api: true,
            ..PackOptions::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(rep_bundled.warnings.is_empty(), "{:?}", rep_bundled.warnings);
    assert!(
        rep_bundled.api_notes.iter().any(|n| n.contains("api.NewMod")),
        "{:?}",
        rep_bundled.api_notes
    );

    // Custom updated api.lua defining NewMod:BrandNew clears the advisory note.
    let custom_api = tmp.path().join("custom_api.lua");
    write_file(
        &custom_api,
        "ADDON_API = { NewMod = {} }\nfunction ADDON_API.NewMod:BrandNew(x) end\nreturn ADDON_API\n",
    );
    let rep_custom = pack_addon(
        &PackOptions {
            addon_dir: src_dir,
            out_dir,
            check_api: true,
            api_spec: Some(custom_api),
            ..PackOptions::default()
        },
        None,
    )
    .await
    .unwrap();
    assert!(rep_custom.warnings.is_empty() && rep_custom.api_notes.is_empty());

    // Invalid/directory `data.pub` must NOT break catalog scanning for non-live addons.
    let parent = rep_custom.zip_path.parent().unwrap();
    std::fs::create_dir_all(parent.join("data.pub")).unwrap();
    let scanned = read_addons(parent).await.unwrap();
    assert_eq!(scanned.len(), 1);
    assert!(
        scanned[0].1.is_ok(),
        "non-live addon should still load: {:?}",
        scanned[0].1
    );
}

#[tokio::test]
async fn mixed_case_root_entries_and_parallel_catalog_scan() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[73u8; 32]);
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-icon";

    // Create 18 addons (>= 16 triggers the parallel thread-scoped scan in `scan_with_policies_sync`),
    // including a mixed-case addon with auth policy, readme, icon, and signature.
    for i in 0..17 {
        let id = format!("addon_{i:02}");
        write_file(&dir.path().join(format!("{id}.zip")), format!("zip-{i}"));
        write_file(
            &dir.path().join(format!("{id}.kdl")),
            format!("name \"Addon {i}\"\nrelease 1\npath \"Addon{i}\"\n"),
        );
    }
    write_file(&dir.path().join("MyMixedAddon.zip"), b"mixed-zip");
    write_file(
        &dir.path().join("MyMixedAddon.kdl"),
        "name \"My Mixed Addon\"\nrelease 1\npath \"MyMixedAddon\"\nrequire-auth #true\n",
    );
    write_file(&dir.path().join("MyMixedAddon.md"), "# Mixed README\n");
    write_file(&dir.path().join("MyMixedAddon/icon.png"), png_bytes);

    // Sign all 18 addons (also exercises parallel signing >= 16 workers and deduplicated IDs).
    assert_eq!(sign_addons(dir.path(), &key, &[], false).await.unwrap().len(), 18);

    let state = crate::catalog::AppState::new(dir.path().to_path_buf());
    let scanned = crate::catalog::scan_with_policies(&state).await.unwrap();
    assert_eq!(scanned.len(), 18);
    let mixed = scanned
        .iter()
        .find_map(|(_, res)| res.as_ref().ok().filter(|(info, _)| info.id == "MyMixedAddon"))
        .expect("mixed-case addon present");
    assert!(mixed.1.require_auth && mixed.0.signature.is_some() && mixed.0.long_description.contains("Mixed README"));
    assert_eq!(mixed.0.icon.as_deref(), Some("/api/addons/MyMixedAddon/icon"));

    // Duplicate IDs passed to `sign_addons` must be deduplicated without racing or duplicating output.
    let dup = sign_addons(dir.path(), &key, &["MyMixedAddon".into(), "MyMixedAddon".into()], false)
        .await
        .unwrap();
    assert_eq!(dup.len(), 1);
}

#[tokio::test]
async fn cached_server_icon_and_small_file_freshness_rotation_and_symlink_swap() {
    let dir = tempfile::tempdir().unwrap();
    let icon_path = dir.path().join("icon.png");
    let pub_path = dir.path().join(PUBLISHER_KEY_FILE);
    let png_v1 = b"\x89PNG\r\n\x1a\nicon-version-1";
    let png_v2 = b"\x89PNG\r\n\x1a\nicon-version-2-longer";
    let k1 = format!(
        "{}\n",
        format_public_key(&SigningKey::from_bytes(&[81u8; 32]).verifying_key())
    );
    let k2 = format!(
        "{}\n",
        format_public_key(&SigningKey::from_bytes(&[82u8; 32]).verifying_key())
    );
    write_file(&icon_path, png_v1);
    write_file(&pub_path, &k1);
    let read_pub = |s: &crate::catalog::AppState| {
        let p = pub_path.clone();
        let s = s.clone();
        async move { crate::catalog::read_cached_small_file(&s, p, 4096, "publisher key").await }
    };

    // Non-zero freshness window caches icon + publisher key; explicit invalidation exposes rotated values.
    let state = crate::catalog::AppState::new(dir.path().to_path_buf()).with_listing_freshness(Duration::from_secs(30));
    let e1 = crate::catalog::cached_server_icon(&state).await.expect("icon v1");
    assert_eq!(e1.bytes.as_deref(), Some(png_v1.as_slice()));
    assert_eq!(read_pub(&state).await.ok().flatten().unwrap().as_ref(), k1.as_bytes());

    // Replace both files on disk: within the 30s freshness window the cache serves v1 without re-stating.
    std::fs::write(&icon_path, png_v2).unwrap();
    std::fs::write(&pub_path, &k2).unwrap();
    assert_eq!(
        crate::catalog::cached_server_icon(&state)
            .await
            .unwrap()
            .bytes
            .as_deref(),
        Some(png_v1.as_slice())
    );
    assert_eq!(read_pub(&state).await.ok().flatten().unwrap().as_ref(), k1.as_bytes());

    // Invalidating caches exposes the rotated icon + rotated key.
    state.clear_listing_cache();
    let e2 = crate::catalog::cached_server_icon(&state).await.expect("icon v2");
    assert_eq!(e2.bytes.as_deref(), Some(png_v2.as_slice()));
    assert_ne!(e1.url_path, e2.url_path);
    assert_eq!(read_pub(&state).await.ok().flatten().unwrap().as_ref(), k2.as_bytes());

    // Zero freshness re-stats on every read and immediately catches rotation + symlink swaps.
    let state_zero = crate::catalog::AppState::new(dir.path().to_path_buf());
    assert_eq!(
        crate::catalog::cached_server_icon(&state_zero)
            .await
            .unwrap()
            .bytes
            .as_deref(),
        Some(png_v2.as_slice())
    );
    assert_eq!(
        read_pub(&state_zero).await.ok().flatten().unwrap().as_ref(),
        k2.as_bytes()
    );

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let (target_png, target_key) = (outside.path().join("outside.png"), outside.path().join("outside.pub"));
        write_file(&target_png, png_v1);
        write_file(&target_key, &k1);
        std::fs::remove_file(&icon_path).unwrap();
        std::fs::remove_file(&pub_path).unwrap();
        std::os::unix::fs::symlink(&target_png, &icon_path).unwrap();
        std::os::unix::fs::symlink(&target_key, &pub_path).unwrap();
        assert!(crate::catalog::cached_server_icon(&state_zero).await.is_none());
        assert!(read_pub(&state_zero).await.is_err());
        state.clear_listing_cache();
        assert!(crate::catalog::cached_server_icon(&state).await.is_none());
        assert!(read_pub(&state).await.is_err());
    }
}

#[tokio::test]
async fn rollback_revoked_role_submission_rejection_and_storage_quotas() {
    use addon_shared::publish::{CollaboratorActionRequest, ReviewDecisionRequest, RollbackAddonRequest};

    let author_key = SigningKey::from_bytes(&[92u8; 32]);
    let (allowed_role, reviewer_role) = ("555555555555555555", "999999999999999999");
    let h = TestPublishHarness::build(91, &[reviewer_role], &[allowed_role], |s| {
        s.with_quotas(PublishQuotas {
            max_addons_per_user: 5,
            max_total_addons: 10,
            max_user_storage_bytes: 2048,
            max_total_storage_bytes: 4096,
            pending_ttl: Duration::from_secs(3600),
        })
    });
    let alice_allowed = member("111111111111111111", "alice", &[allowed_role]);
    let alice_revoked = member("111111111111111111", "alice", &[]);
    let mod_member = member("222222222222222222", "mod", &[reviewer_role]);
    h.register_key(&alice_allowed, &author_key, false).await;

    let make_addon_zip = |ver: &str| {
        let lua = format!("return {{ name = \"My Mod\", version = \"{ver}\", OnLoad = function() end }}\n");
        make_zip(&[("MyMod/main.lua", lua.as_bytes())])
    };
    let my_mod_req = |ver: &str| {
        let mut r = submit_req("my-mod", "My Mod", ver, "MyMod", "alice");
        r.description = "Desc".into();
        r
    };

    // 1. Submit + reject -> staged zip is cleaned up and status becomes rejected.
    let now = addon_shared::now_unix_secs();
    let z1 = make_addon_zip("1.0.0");
    let sub1_id = h
        .submit_signed(&alice_allowed, &author_key, my_mod_req("1.0.0"), &z1, now)
        .await
        .unwrap()
        .submission_id
        .unwrap();
    assert!(h.publish_dir.join("staged").join(format!("{sub1_id}.zip")).is_file());
    let dec = h
        .svc
        .review_submission(
            &h.app_state,
            &mod_member,
            ReviewDecisionRequest {
                id: sub1_id.clone(),
                approve: false,
                note: "needs work".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(dec.status, "rejected");
    assert!(!h.publish_dir.join("staged").join(format!("{sub1_id}.zip")).exists());

    // 2. Resubmit -> approve v1 -> direct update v2 (archives r1).
    let sub2_id = h
        .submit_signed(&alice_allowed, &author_key, my_mod_req("1.0.0"), &z1, now + 1)
        .await
        .unwrap()
        .submission_id
        .unwrap();
    h.svc
        .review_submission(
            &h.app_state,
            &mod_member,
            ReviewDecisionRequest {
                id: sub2_id,
                approve: true,
                note: "ok".into(),
            },
        )
        .await
        .unwrap();
    let z2 = make_addon_zip("2.0.0");
    let up = h
        .submit_signed(&alice_allowed, &author_key, my_mod_req("2.0.0"), &z2, now + 2)
        .await
        .unwrap();
    assert_eq!(up.release, Some(2));

    // 3. Revoked author must be rejected with 403 Forbidden on rollback; active owner succeeds.
    let rb_req = |m: &VerifiedMember, reason: &str, ts: i64| RollbackAddonRequest {
        addon_id: "my-mod".into(),
        target_release: 1,
        reason: reason.into(),
        timestamp: ts,
        signature: addon_shared::publish::sign_addon_manage_action(
            "rollback",
            &m.user.id,
            "my-mod",
            "1",
            ts,
            &author_key,
        ),
    };
    let rb_err = h
        .svc
        .rollback_addon(&h.app_state, &alice_revoked, rb_req(&alice_revoked, "oops", now + 3))
        .await
        .expect_err("revoked author must not be allowed to roll back");
    assert_eq!(rb_err.status, StatusCode::FORBIDDEN);

    let rb_ok = h
        .svc
        .rollback_addon(
            &h.app_state,
            &alice_allowed,
            rb_req(&alice_allowed, "revert regression", now + 4),
        )
        .await
        .unwrap();
    assert_eq!(rb_ok.release, Some(3));

    // 5. Collaborator request rejected cleanly.
    let collab_sig = addon_shared::publish::sign_collaborator_action(
        "request",
        &alice_allowed.user.id,
        "my-mod",
        "333333333333333333",
        now + 5,
        &author_key,
    );
    let collab_req_id = h
        .svc
        .request_collaborator(
            None,
            &alice_allowed,
            CollaboratorActionRequest {
                addon_id: "my-mod".into(),
                collaborator_id: "333333333333333333".into(),
                collaborator_name: "bob".into(),
                timestamp: now + 5,
                signature: collab_sig,
            },
        )
        .await
        .unwrap()
        .request_id
        .expect("collab request id");
    let collab_dec = h
        .svc
        .review_collaborator(
            &mod_member,
            ReviewDecisionRequest {
                id: collab_req_id,
                approve: false,
                note: "not approved".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(collab_dec.status, "rejected");

    // 6. Per-user storage byte quota rejects oversized submission.
    let big_bytes = make_zip_with(
        &[
            (
                "BigMod/main.lua",
                b"return { name = \"Big\", OnLoad = function() end }\n".as_slice(),
            ),
            ("BigMod/blob.bin", [0xAB; 2500].as_slice()),
        ],
        zip::CompressionMethod::Stored,
    );
    let quota_err = h
        .submit_signed(
            &alice_allowed,
            &author_key,
            submit_req("big-mod", "Big", "1.0.0", "BigMod", "alice"),
            &big_bytes,
            now + 6,
        )
        .await
        .expect_err("per-user byte quota must reject oversized submission");
    assert_eq!(quota_err.status, StatusCode::TOO_MANY_REQUESTS);

    // 7. Graceful shutdown checkpoints and truncates the SQLite WAL cleanly and rejects new mutations.
    let (busy, _, _) = h.svc.shutdown().await.unwrap();
    assert_eq!(busy, 0, "WAL checkpoint should not be busy after shutdown");
    assert_eq!(
        h.svc.begin_mutation().err().map(|e| e.status),
        Some(StatusCode::SERVICE_UNAVAILABLE),
        "new mutations must be rejected once shutdown has started"
    );
    let wal_path = h.publish_dir.join("publish.db-wal");
    assert!(
        std::fs::metadata(&wal_path).map_or(true, |m| m.len() == 0),
        "WAL file should be truncated after shutdown"
    );
}

#[tokio::test]
async fn reserved_ids_rejected_in_unpublish_and_rollback() {
    use addon_shared::publish::{RollbackAddonRequest, UnpublishAddonRequest};

    let reviewer_role = "999999999999999999";
    let h = TestPublishHarness::build(95, &[reviewer_role], &[], |s| s);
    let mod_member = member("222222222222222222", "mod", &[reviewer_role]);

    for reserved in ["client", "publisher", "data", "icon", "foo.data"] {
        let unpub_err = h
            .svc
            .unpublish_addon(
                &h.app_state,
                &mod_member,
                UnpublishAddonRequest {
                    addon_id: reserved.into(),
                    reason: "test".into(),
                    timestamp: 0,
                    signature: String::new(),
                },
            )
            .await
            .expect_err("reserved ID must be rejected by unpublish_addon");
        assert_eq!(unpub_err.status, StatusCode::BAD_REQUEST, "unpublish {reserved}");

        let rb_err = h
            .svc
            .rollback_addon(
                &h.app_state,
                &mod_member,
                RollbackAddonRequest {
                    addon_id: reserved.into(),
                    target_release: 1,
                    reason: "test".into(),
                    timestamp: 0,
                    signature: String::new(),
                },
            )
            .await
            .expect_err("reserved ID must be rejected by rollback_addon");
        assert_eq!(rb_err.status, StatusCode::BAD_REQUEST, "rollback {reserved}");
    }
}

#[tokio::test]
async fn sign_addons_rejects_zero_release_without_bump() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[96u8; 32]);
    write_file(&dir.path().join("zero.zip"), b"zip-bytes");
    write_file(
        &dir.path().join("zero.kdl"),
        "name \"Zero\"\nrelease 0\npath \"Zero\"\n",
    );

    let err = sign_addons_with_options(dir.path(), &key, &[], &SignOptions::default())
        .await
        .expect_err("release 0 must be rejected when --bump is not set");
    assert!(
        format!("{err:#}").contains("no release number"),
        "unexpected error: {err:#}"
    );
    assert!(!dir.path().join("zero.sig").exists());

    let bumped = sign_addons_with_options(
        dir.path(),
        &key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(bumped.signed.len(), 1);
    assert_eq!(bumped.signed[0].release, Some(1));
    assert_eq!(verify(&bumped.signed[0], &key.verifying_key()), Ok(()));
}

#[tokio::test]
async fn transfer_owner_checks_path_collision_and_cancels_pending_updates() {
    use addon_shared::publish::{ReviewDecisionRequest, TransferOwnerRequest};

    let author_key = SigningKey::from_bytes(&[97u8; 32]);
    let reviewer_role = "999999999999999999";
    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    let publish_dir = catalog_dir.join(".publish");
    std::fs::create_dir_all(&catalog_dir).unwrap();
    let mut cfg = test_publish_config(publish_dir.clone(), 98, &[reviewer_role], &[]);
    cfg.review_updates = true;
    let svc = PublishService::new(cfg).unwrap();
    let h = TestPublishHarness::from_parts(tmp, catalog_dir, publish_dir, svc);

    let alice = member("111111111111111111", "alice", &[]);
    let mod_member = member("222222222222222222", "mod", &[reviewer_role]);
    let bob_id = "333333333333333333";
    h.register_key(&alice, &author_key, false).await;

    let now = addon_shared::now_unix_secs();
    let z1 = make_zip(&[(
        "MyMod/main.lua",
        b"return { name = \"My Mod\", OnLoad = function() end }\n",
    )]);
    let mut r1 = submit_req("my-mod", "My Mod", "1.0.0", "MyMod", "alice");
    r1.description = "Desc".into();
    let sub1_id = h
        .submit_signed(&alice, &author_key, r1, &z1, now)
        .await
        .unwrap()
        .submission_id
        .unwrap();
    h.svc
        .review_submission(
            &h.app_state,
            &mod_member,
            ReviewDecisionRequest {
                id: sub1_id,
                approve: true,
                note: "ok".into(),
            },
        )
        .await
        .unwrap();

    // 1. Adopting a disk-only addon whose folder collides case-insensitively with `MyMod` must fail with 409.
    let disk_zip = make_zip(&[(
        "mymod/main.lua",
        b"return { name = \"Disk\", OnLoad = function() end }\n",
    )]);
    write_file(&h.catalog_dir.join("disk-only.zip"), &disk_zip);
    write_file(
        &h.catalog_dir.join("disk-only.kdl"),
        "name \"Disk Only\"\nversion \"1.0.0\"\nrelease 1\npath \"mymod\"\n",
    );
    let adopt_err = h
        .svc
        .transfer_owner(
            &h.app_state,
            &mod_member,
            TransferOwnerRequest {
                addon_id: "disk-only".into(),
                new_owner_id: bob_id.into(),
                timestamp: 0,
                signature: String::new(),
            },
        )
        .await
        .expect_err("disk-only adoption with colliding path must fail");
    assert_eq!(adopt_err.status, StatusCode::CONFLICT);

    // 2. Queue a pending update from Alice, then transfer ownership to Bob:
    //    Alice's pending update must be cancelled and its staged zip deleted.
    let z2 = make_zip(&[(
        "MyMod/main.lua",
        b"return { name = \"My Mod\", version = \"2.0.0\", OnLoad = function() end }\n",
    )]);
    let mut r2 = submit_req("my-mod", "My Mod", "2.0.0", "MyMod", "alice");
    r2.description = "Desc".into();
    let pending_sub_id = h
        .submit_signed(&alice, &author_key, r2, &z2, now + 1)
        .await
        .unwrap()
        .submission_id
        .expect("update should be queued when review_updates=true");
    let staged_zip = h.publish_dir.join("staged").join(format!("{pending_sub_id}.zip"));
    assert!(staged_zip.is_file());

    let transfer_res = h
        .svc
        .transfer_owner(
            &h.app_state,
            &mod_member,
            TransferOwnerRequest {
                addon_id: "my-mod".into(),
                new_owner_id: bob_id.into(),
                timestamp: 0,
                signature: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(transfer_res.status, "transferred");
    assert!(
        !staged_zip.exists(),
        "staged zip of previous owner's pending update should be removed"
    );

    let st = h.svc.status(&alice).await.unwrap();
    let cancelled = st
        .my_submissions
        .iter()
        .find(|s| s.submission_id == pending_sub_id)
        .expect("previous owner submission present");
    assert_eq!(cancelled.status, "cancelled");
    assert!(cancelled.review_note.contains("transferred"));
}

#[tokio::test]
async fn publish_db_checkpoint_truncate_and_commit_tx_cancel_safety() {
    let h = TestPublishHarness::build(99, &[], &[], |s| s);
    let alice = member("111111111111111111", "alice", &[]);
    let key = SigningKey::from_bytes(&[100u8; 32]);
    let pub_key = format_public_key(&key.verifying_key());

    // 1. Dropping a `commit_tx` future mid-transaction must not diverge SQLite from in-memory state.
    let mut st = h.svc.snapshot_state().await;
    let rec = crate::publish::RegisteredAuthorKey {
        public_key: pub_key.clone(),
        username: alice.user.username.clone(),
        registered_at: addon_shared::format_utc_timestamp_secs(addon_shared::now_unix_secs()),
        force_review_next: false,
    };
    st.keys.insert(alice.user.id.clone(), rec.clone());

    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let uid = alice.user.id.clone();
    {
        let mut commit_fut = Box::pin(h.svc.commit_tx(st, move |tx| {
            let _ = started_tx.send(());
            let _ = release_rx.recv();
            tx.upsert_key(&uid, &rec)
        }));
        tokio::select! {
            res = &mut commit_fut => panic!("commit_tx finished before release: {res:?}"),
            _ = started_rx => {}
        }
        // `commit_fut` is dropped here while SQLite `write_tx` is still executing.
    }
    release_tx.send(()).unwrap();

    // `status` waits on the write guard held by the detached commit task and must see the key.
    let status = h.svc.status(&alice).await.unwrap();
    assert_eq!(status.registered_key.as_deref(), Some(pub_key.as_str()));

    // SQLite must also contain the exact same committed key.
    let db = crate::publish_db::PublishDb::open_readonly(&h.publish_dir)
        .unwrap()
        .expect("publish.db exists");
    let persisted = db.load_all().unwrap();
    assert_eq!(
        persisted.keys.get(&alice.user.id).map(|k| k.public_key.as_str()),
        Some(pub_key.as_str())
    );
    drop(db);

    // 2. `PublishDb::checkpoint_truncate` checkpoints and truncates the WAL cleanly.
    let db_dir = tempfile::tempdir().unwrap();
    let rw_db = crate::publish_db::PublishDb::open(db_dir.path()).unwrap();
    let key_for_db = crate::publish::RegisteredAuthorKey {
        public_key: pub_key,
        username: "alice".into(),
        registered_at: "2026-01-01T00:00:00Z".into(),
        force_review_next: false,
    };
    rw_db
        .write_tx(|tx| tx.upsert_key("111111111111111111", &key_for_db))
        .unwrap();
    let (busy, _, _) = rw_db.checkpoint_truncate().unwrap();
    assert_eq!(busy, 0);
    let wal_path = db_dir.path().join("publish.db-wal");
    assert!(std::fs::metadata(&wal_path).map_or(true, |m| m.len() == 0));
}
