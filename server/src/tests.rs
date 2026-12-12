use std::{path::Path, sync::Arc, time::Duration};

use super::*;
use addon_shared::config::{parse_config, Config};
use addon_shared::{
    format_public_key, parse_public_key, verify, verify_client_release, verify_data, AddonInfo, AuthInfo,
    ClientRelease, DiscordPollRequest, DiscordPollResponse, DiscordStartRequest, DiscordStartResponse,
    AUTH_DISCORD_CALLBACK_PATH, AUTH_DISCORD_POLL_PATH, AUTH_DISCORD_START_PATH, AUTH_INFO_PATH,
    CLIENT_PUBLISHER_KEY_PATH, CLIENT_RELEASE_PATH, DATA_KEY_PATH, PUBLISHER_KEY_PATH,
};
use axum::{
    body::Body,
    extract::Path as UrlPath,
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use axum_server::Handle;
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tower::ServiceExt;

async fn get(app: &Router, uri: &str) -> (StatusCode, Vec<u8>) {
    let res = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, body)
}

async fn list(app: &Router) -> Vec<AddonInfo> {
    let (status, body) = get(app, "/api/addons").await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn lists_and_serves_zips() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("zeta.zip"), b"zeta bytes").unwrap();
    std::fs::write(dir.path().join("alpha.zip"), b"alpha bytes").unwrap();
    std::fs::write(
        dir.path().join("alpha.kdl"),
        "name \"Alpha Addon\"\nversion \"1.2.0\"\ndescription \"First.\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.txt"), b"ignored").unwrap();
    std::fs::write(dir.path().join("bad name.zip"), b"ignored").unwrap();
    let app = router(dir.path().to_path_buf());

    let list = list(&app).await;
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].id, "alpha");
    assert_eq!(list[0].name, "Alpha Addon");
    assert_eq!(list[0].version, "1.2.0");
    assert_eq!(list[0].description, "First.");
    assert_eq!(list[0].size, 11);
    assert_eq!(list[0].sha256, hex::encode(Sha256::digest(b"alpha bytes")));
    assert_eq!(list[0].alias, "");
    assert_eq!(list[0].release, None);
    assert_eq!(list[0].path, "alpha");
    assert!(list[0].tags.is_empty());
    assert_eq!(list[0].signature, None);
    assert_eq!(list[1].id, "zeta");
    assert_eq!(list[1].name, "zeta");
    assert_eq!(list[1].version, &list[1].sha256[..8]);

    let (status, body) = get(&app, "/api/addons/alpha").await;
    assert_eq!(status, StatusCode::OK);
    let one: AddonInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(one, list[0]);

    let (status, body) = get(&app, "/api/addons/alpha/download").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"alpha bytes");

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
        let (_, body) = get(&app, "/api/addons/alpha").await;
        let alpha: AddonInfo = serde_json::from_slice(&body).unwrap();
        assert_eq!(alpha.sha256, hex::encode(Sha256::digest(b"ALPHA BYTES")));
    }

    std::fs::write(dir.path().join("zeta.zip"), b"zeta bytes, version two").unwrap();
    let (_, body) = get(&app, "/api/addons/zeta").await;
    let zeta: AddonInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(zeta.sha256, hex::encode(Sha256::digest(b"zeta bytes, version two")));
}

#[tokio::test]
async fn serves_synced_files_listed_in_the_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("cool.zip"), b"zip").unwrap();
    std::fs::write(
            dir.path().join("cool.kdl"),
            "name \"Cool\"\npath \"Cool\"\nsync {\n  file \"Cool/news.txt\"\n  file \"prices.json\" to=\"Cool/data/prices.json\"\n}\n",
        )
        .unwrap();
    std::fs::create_dir_all(dir.path().join("cool/Cool")).unwrap();
    std::fs::write(dir.path().join("cool/Cool/news.txt"), b"news").unwrap();
    std::fs::write(dir.path().join("cool/prices.json"), b"{}").unwrap();
    std::fs::write(dir.path().join("cool/secret.txt"), b"not listed").unwrap();
    let app = router(dir.path().to_path_buf());

    let (_, body) = get(&app, "/api/addons/cool").await;
    let info: AddonInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(info.path, "Cool");
    assert_eq!(info.sync.len(), 2);
    assert_eq!(info.sync[0].path, "Cool/news.txt");
    assert_eq!(info.sync[0].target, "Cool/news.txt");
    assert_eq!(info.sync[0].sha256, hex::encode(Sha256::digest(b"news")));
    assert_eq!(info.sync[1].target, "Cool/data/prices.json");

    let (status, body) = get(&app, "/api/addons/cool/files/Cool/news.txt").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"news");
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
            long_description: None,
            release_notes: None,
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
            data_key: None,
            min_data_release: None,
            require_auth: false,
            require_roles: vec![],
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
    let config = parse_config("", "hello-world").unwrap();
    assert_eq!(
        config,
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
    std::fs::write(dir.path().join("good.zip"), b"good").unwrap();
    std::fs::write(dir.path().join("bad.zip"), b"bad").unwrap();
    std::fs::write(dir.path().join("bad.kdl"), "id \"good\"\n").unwrap();
    let app = router(dir.path().to_path_buf());
    let listed: Vec<String> = list(&app).await.into_iter().map(|a| a.id).collect();
    assert_eq!(listed, ["good"]);
    let read = read_addons(dir.path()).await.unwrap();
    assert_eq!(read.len(), 2);
    assert!(read[1].1.as_ref().unwrap_err().to_string().contains("bad.kdl"));
}

fn write_signable(dir: &Path) {
    std::fs::write(dir.join("hello.zip"), b"hello zip").unwrap();
    std::fs::write(
            dir.join("hello.kdl"),
            "name \"Hello\"\nalias \"HW\"\nrelease 2\npath \"Hello\"\ntags \"chat\" \"example\"\nsync { file \"Hello/motd.txt\"; }\n",
        )
        .unwrap();
    std::fs::create_dir_all(dir.join("hello/Hello")).unwrap();
    std::fs::write(dir.join("hello/Hello/motd.txt"), b"hi").unwrap();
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
    let (_, body) = get(&app, "/api/addons/hello").await;
    let one: AddonInfo = serde_json::from_slice(&body).unwrap();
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
    std::fs::write(dir.path().join("norelease.zip"), b"x").unwrap();
    let key = SigningKey::from_bytes(&[1u8; 32]);
    let err = sign_addons(dir.path(), &key, &[], false).await.unwrap_err();
    assert!(format!("{err:#}").contains("norelease"), "{err:#}");
    assert!(format!("{err:#}").contains("release number"), "{err:#}");
    assert!(!dir.path().join("hello.sig").exists());
    assert!(!dir.path().join(PUBLISHER_KEY_FILE).exists());
    let err = sign_addons(dir.path(), &key, &["missing".to_string()], false)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("missing.zip"), "{err:#}");
    let signed = sign_addons(dir.path(), &key, &["hello".to_string()], false)
        .await
        .unwrap();
    assert_eq!(signed[0].id, "hello");
}

#[tokio::test]
async fn unknown_and_unsafe_ids_are_not_found() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("real.zip"), b"x").unwrap();
    let app = router(dir.path().join("sub"));
    std::fs::create_dir(dir.path().join("sub")).unwrap();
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
    std::fs::create_dir(dir.path().join("addons")).unwrap();
    std::fs::write(dir.path().join("addons/a.zip"), b"zip").unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    std::fs::write(dir.path().join("cert.pem"), &cert_pem).unwrap();
    std::fs::write(dir.path().join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    let tls = load_tls(&dir.path().join("cert.pem"), &dir.path().join("key.pem")).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = Handle::new();
    let server = tokio::spawn(serve_with(
        listener,
        dir.path().join("addons"),
        Transport::Https(tls),
        Limits::default(),
        handle.clone(),
    ));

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
    std::fs::write(dir.path().join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("other-key.pem"), other.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.path().join("empty.pem"), "").unwrap();
    let p = |name: &str| dir.path().join(name);
    assert!(load_tls(&p("missing.pem"), &p("other-key.pem")).is_err());
    assert!(load_tls(&p("empty.pem"), &p("other-key.pem")).is_err());
    assert!(load_tls(&p("cert.pem"), &p("empty.pem")).is_err());
    assert!(load_tls(&p("cert.pem"), &p("other-key.pem")).is_err());
}

#[tokio::test]
async fn connections_per_ip_are_capped() {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = Limits {
        max_connections: 10,
        max_connections_per_ip: 1,
        ..Limits::default()
    };
    let handle = Handle::new();
    let server = tokio::spawn(serve_with(
        listener,
        dir.path().to_path_buf(),
        Transport::DevHttp,
        limits,
        handle.clone(),
    ));
    let connect_from = |ip: [u8; 4]| async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((ip, 0).into()).unwrap();
        socket.connect(addr).await.unwrap()
    };
    let closed = |mut stream: tokio::net::TcpStream| async move {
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = Limits {
        max_connections: 1,
        header_read_timeout: Duration::from_millis(80),
        ..Limits::default()
    };
    let handle = Handle::new();
    let server = tokio::spawn(serve_with(
        listener,
        dir.path().to_path_buf(),
        Transport::DevHttp,
        limits,
        handle.clone(),
    ));
    let mut buf = [0u8; 64];

    let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /api/addons HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut extra = tokio::net::TcpStream::connect(addr).await.unwrap();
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

    let mut ok = tokio::net::TcpStream::connect(addr).await.unwrap();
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
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("[]"), "{response}");

    handle.shutdown();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn signs_and_serves_client_releases() {
    let dir = tempfile::tempdir().unwrap();
    let app = router(dir.path().to_path_buf());
    let (status, _) = get(&app, CLIENT_RELEASE_PATH).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let client_dir = dir.path().join(CLIENT_DIR);
    std::fs::create_dir_all(&client_dir).unwrap();
    std::fs::write(client_dir.join("addon-manager-linux"), b"ELF-new").unwrap();
    std::fs::write(client_dir.join("addon-manager.exe"), b"MZ-new").unwrap();
    std::fs::write(
            client_dir.join(CLIENT_RELEASE_FILE),
            "version \"0.2.0\"\nrelease 2\nnotes \"Self-update!\"\ntarget \"linux-x86_64\" \"addon-manager-linux\"\ntarget \"windows-x86_64\" \"addon-manager.exe\"\n",
        )
        .unwrap();

    let key = SigningKey::from_bytes(&[42u8; 32]);
    let signed = sign_client_release(dir.path(), &key, false).await.unwrap();
    assert_eq!(signed.version, "0.2.0");
    assert_eq!(signed.release, 2);
    assert_eq!(verify_client_release(&signed, &key.verifying_key()), Ok(()));

    let (status, body) = get(&app, CLIENT_RELEASE_PATH).await;
    assert_eq!(status, StatusCode::OK);
    let served: ClientRelease = serde_json::from_slice(&body).unwrap();
    assert_eq!(served, signed);
    assert_eq!(served.targets.len(), 2);

    let (status, bytes) = get(&app, "/api/client/download/windows-x86_64").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"MZ-new");

    let (status, _) = get(&app, "/api/client/download/macos-aarch64").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(&app, "/api/client/download/../secret").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn loads_optional_addon_readme_into_long_description() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("with-readme.zip"), b"zip").unwrap();
    std::fs::create_dir_all(dir.path().join("with-readme")).unwrap();
    std::fs::write(dir.path().join("with-readme/README.md"), "# Hello\n\nDetails here.\n").unwrap();
    let app = router(dir.path().to_path_buf());
    let addons = list(&app).await;
    assert_eq!(addons.len(), 1);
    assert_eq!(addons[0].long_description, "# Hello\n\nDetails here.\n");
}

#[tokio::test]
async fn sign_bump_only_changed_version_and_verify_dir() {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[77u8; 32]);

    std::fs::write(dir.path().join("alpha.zip"), b"alpha-v1").unwrap();
    std::fs::write(
        dir.path().join("alpha.kdl"),
        "// Top comment\nname \"Alpha\"\nversion \"1.0.0\" // keep comment\npath \"Alpha\"\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("beta.zip"), b"beta-v1").unwrap();

    let opts = SignOptions {
        bump: true,
        ..SignOptions::default()
    };
    let r1 = sign_addons_with_options(dir.path(), &key, &[], &opts).await.unwrap();
    assert_eq!(r1.signed.len(), 2);
    assert!(r1.skipped.is_empty());
    assert_eq!(r1.signed[0].release, Some(1));
    assert_eq!(r1.signed[1].release, Some(1));
    let alpha_kdl = std::fs::read_to_string(dir.path().join("alpha.kdl")).unwrap();
    assert!(alpha_kdl.contains("// Top comment"));
    assert!(alpha_kdl.contains("// keep comment"));
    assert!(alpha_kdl.contains("release 1"));

    let report = verify_dir(dir.path()).await.unwrap();
    assert!(report.all_ok(), "{report:?}");

    let r2 = sign_addons_with_options(dir.path(), &key, &[], &opts).await.unwrap();
    assert!(r2.signed.is_empty());
    assert_eq!(r2.skipped, vec!["alpha", "beta"]);

    std::fs::write(dir.path().join("alpha.zip"), b"alpha-v2").unwrap();
    let bad = verify_dir(dir.path()).await.unwrap();
    assert!(!bad.all_ok());
    assert!(matches!(bad.addons[0].status, VerifyStatus::Invalid(_)));
    assert_eq!(bad.addons[1].status, VerifyStatus::Ok);

    let r3 = sign_addons_with_options(dir.path(), &key, &[], &opts).await.unwrap();
    assert_eq!(r3.signed.len(), 1);
    assert_eq!(r3.signed[0].id, "alpha");
    assert_eq!(r3.signed[0].release, Some(2));
    assert_eq!(r3.skipped, vec!["beta"]);

    let v_opts = SignOptions {
        bump: true,
        version: Some("1.2.0".into()),
        ..SignOptions::default()
    };
    let r4 = sign_addons_with_options(dir.path(), &key, &["alpha".into()], &v_opts)
        .await
        .unwrap();
    assert_eq!(r4.signed[0].version, "1.2.0");
    assert_eq!(r4.signed[0].release, Some(3));
    assert!(verify_dir(dir.path()).await.unwrap().all_ok());
}

#[tokio::test]
async fn healthz_listing_cache_symlink_rejection_and_pack_addon() {
    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("served");
    let src_dir = tmp.path().join("MyCoolAddon");
    std::fs::create_dir_all(src_dir.join(".data")).unwrap();
    std::fs::create_dir_all(src_dir.join(".git")).unwrap();
    std::fs::write(
        src_dir.join("main.lua"),
        r#"
            return {
                name = "My Cool Addon",
                author = "PackTester",
                version = "0.9.1",
                desc = "Packed cleanly via addon-server pack.",
            }
            "#,
    )
    .unwrap();
    std::fs::write(src_dir.join(".data/user.cfg"), "secret").unwrap();
    std::fs::write(src_dir.join(".git/HEAD"), "ref: refs/heads/main").unwrap();

    let key = SigningKey::from_bytes(&[88u8; 32]);
    let report = pack_addon(
        &PackOptions {
            addon_dir: src_dir.clone(),
            out_dir: out_dir.clone(),
            id: Some("my-cool".into()),
            path: None,
            version: None,
            bump: true,
            replace_key: false,
            ..PackOptions::default()
        },
        Some(&key),
    )
    .await
    .unwrap();
    assert_eq!(report.id, "my-cool");
    assert_eq!(report.path, "MyCoolAddon");
    assert_eq!(report.file_count, 1, ".data and .git must be excluded");
    assert_eq!(report.version.as_deref(), Some("0.9.1"));
    assert!(report.signed.is_some());
    assert!(verify_dir(&out_dir).await.unwrap().all_ok());

    let kdl_path = out_dir.join("my-cool.kdl");
    let mut kdl = std::fs::read_to_string(&kdl_path).unwrap();
    kdl.push_str("tags \"ui\" \"qol\"\n");
    std::fs::write(&kdl_path, kdl).unwrap();

    let report2 = pack_addon(
        &PackOptions {
            addon_dir: src_dir.clone(),
            out_dir: out_dir.clone(),
            id: Some("my-cool".into()),
            path: None,
            version: Some("1.0.0".into()),
            bump: true,
            replace_key: false,
            ..PackOptions::default()
        },
        Some(&key),
    )
    .await
    .unwrap();
    let signed2 = report2.signed.unwrap();
    assert_eq!(signed2.version, "1.0.0");
    assert_eq!(signed2.release, Some(2));
    assert_eq!(signed2.tags, vec!["qol", "ui"]);
    assert_eq!(signed2.author, "PackTester");

    let bad_dir = tmp.path().join("BadAddon");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::write(bad_dir.join("main.lua"), "print('no return')").unwrap();
    assert!(pack_addon(
        &PackOptions {
            addon_dir: bad_dir,
            out_dir: out_dir.clone(),
            id: None,
            path: None,
            version: None,
            bump: false,
            replace_key: false,
            ..PackOptions::default()
        },
        None
    )
    .await
    .is_err());

    let bad_helper_dir = tmp.path().join("BadHelperAddon");
    std::fs::create_dir_all(&bad_helper_dir).unwrap();
    std::fs::write(
        bad_helper_dir.join("main.lua"),
        "return { name = 'Ok', OnLoad = function() end }",
    )
    .unwrap();
    std::fs::write(bad_helper_dir.join("helper.lua"), "local x = 1 + * 2").unwrap();
    assert!(pack_addon(
        &PackOptions {
            addon_dir: bad_helper_dir,
            out_dir: out_dir.clone(),
            id: None,
            path: None,
            version: None,
            bump: false,
            replace_key: false,
            ..PackOptions::default()
        },
        None
    )
    .await
    .is_err());

    assert!(pack_addon(
        &PackOptions {
            addon_dir: src_dir.clone(),
            out_dir: src_dir.join("dist"),
            id: None,
            path: None,
            version: None,
            bump: false,
            replace_key: false,
            ..PackOptions::default()
        },
        None
    )
    .await
    .is_err());

    let app = router(out_dir.clone());
    let (status, body) = get(&app, "/healthz").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok\n");

    let first = list(&app).await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].version, "1.0.0");
    assert_eq!(list(&app).await, first);

    #[cfg(unix)]
    {
        let secret = tmp.path().join("secret.txt");
        std::fs::write(&secret, "top-secret").unwrap();
        std::fs::create_dir_all(out_dir.join("sym")).unwrap();
        std::os::unix::fs::symlink(&secret, out_dir.join("sym/leak.txt")).unwrap();
        std::fs::write(out_dir.join("sym.zip"), b"zip").unwrap();
        std::fs::write(
            out_dir.join("sym.kdl"),
            "path \"Sym\"\nsync {\n  file \"leak.txt\" to=\"Sym/leak.txt\"\n}\n",
        )
        .unwrap();
        let addons = list(&app).await;
        assert!(
            addons.iter().all(|a| a.id != "sym"),
            "symlinked synced file must be skipped"
        );
        let (st, _) = get(&app, "/api/addons/sym/files/leak.txt").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn dedicated_client_signing_key_and_expires_at() {
    let dir = tempfile::tempdir().unwrap();
    let addon_key = SigningKey::from_bytes(&[101u8; 32]);
    let client_key = SigningKey::from_bytes(&[102u8; 32]);

    std::fs::write(dir.path().join("a.zip"), b"zip").unwrap();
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
    std::fs::create_dir_all(&client_dir).unwrap();
    std::fs::write(client_dir.join("bin"), b"binary").unwrap();
    std::fs::write(
        client_dir.join(CLIENT_RELEASE_FILE),
        "version \"1.0.0\"\nrelease 1\ntarget \"linux-x86_64\" \"bin\"\n",
    )
    .unwrap();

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
    assert!(client_dir.join(CLIENT_PUBLISHER_KEY_FILE).is_file());
    assert!(verify_dir(dir.path()).await.unwrap().all_ok());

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
    std::fs::create_dir_all(&co_client).unwrap();
    std::fs::write(co_client.join("bin"), b"binary").unwrap();
    std::fs::write(
        co_client.join(CLIENT_RELEASE_FILE),
        "version \"1.0.0\"\nrelease 1\ntarget \"linux-x86_64\" \"bin\"\n",
    )
    .unwrap();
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
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(served.join("ok.zip"), b"zip-bytes").unwrap();
    let app = router(served.clone());

    let meta_res = app
        .clone()
        .oneshot(Request::get("/api/addons").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(meta_res.status(), StatusCode::OK);
    assert_eq!(
        meta_res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(meta_res.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");

    let dl_res = app
        .clone()
        .oneshot(Request::get("/api/addons/ok/download").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(dl_res.status(), StatusCode::OK);
    assert_eq!(dl_res.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");

    #[cfg(unix)]
    {
        let secret = tmp.path().join("outside.txt");
        std::fs::write(&secret, "do-not-serve").unwrap();
        std::os::unix::fs::symlink(&secret, served.join("evil.zip")).unwrap();
        let addons = list(&app).await;
        assert!(
            addons.iter().all(|a| a.id != "evil"),
            "symlinked zip must not be listed"
        );
        let (st, _) = get(&app, "/api/addons/evil/download").await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let client_dir = served.join(CLIENT_DIR);
        std::fs::create_dir_all(&client_dir).unwrap();
        let real_kdl = tmp.path().join("rel.kdl");
        std::fs::write(
            &real_kdl,
            "version \"1.0.0\"\nrelease 1\ntarget \"linux-x86_64\" \"bin\"\n",
        )
        .unwrap();
        std::fs::write(client_dir.join("bin"), b"bin").unwrap();
        std::os::unix::fs::symlink(&real_kdl, client_dir.join(CLIENT_RELEASE_FILE)).unwrap();
        let (st, _) = get(&app, "/api/client/download/linux-x86_64").await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = Handle::new();
    let h2 = handle.clone();
    let limits = Limits {
        max_connections: 3,
        max_connections_per_ip: 0,
        ..Limits::default()
    };
    let task = tokio::spawn(async move {
        let _ = serve_with(listener, served, Transport::DevHttp, limits, h2).await;
    });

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
        let n = extra.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "4th connection should be dropped by max_connections=3");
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

    std::fs::create_dir_all(dir.path().join("market")).unwrap();
    std::fs::write(dir.path().join("market.zip"), b"zip-v1").unwrap();
    std::fs::write(dir.path().join("market/prices.json"), r#"{"gold":100}"#).unwrap();
    std::fs::write(
            dir.path().join("market.kdl"),
            "name \"Market\"\nversion \"1.0\"\npath \"Market\"\nsync {\n  file \"prices.json\" to=\"Market/prices.json\" live=#true\n}\n",
        )
        .unwrap();

    assert!(sign_addons_with_options(
        dir.path(),
        &main_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        }
    )
    .await
    .is_err());

    let d1 = sign_data_addons(dir.path(), &data_key, &[], false, false)
        .await
        .unwrap();
    assert_eq!(d1.signed, vec![("market".into(), 1)]);
    sign_addons_with_options(
        dir.path(),
        &main_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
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
    assert!(d3.signed.is_empty());
    assert_eq!(d3.skipped, vec!["market"]);

    let app = router(dir.path().to_path_buf());
    let (st, body) = get(&app, DATA_KEY_PATH).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        String::from_utf8_lossy(&body).trim(),
        format_public_key(&data_key.verifying_key())
    );
}

#[tokio::test]
async fn discord_auth_pkce_bot_roles_and_outage_grace() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use std::sync::atomic::{AtomicBool, Ordering};

    let guild_id = "111111111111111111";
    let member_role = "222222222222222222";
    let officer_role = "333333333333333333";
    let member_uid = "444444444444444444";
    let officer_uid = "555555555555555555";

    let discord_down = Arc::new(AtomicBool::new(false));
    let member_kicked = Arc::new(AtomicBool::new(false));

    let d_down = discord_down.clone();
    let m_kicked = member_kicked.clone();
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
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == "Bearer tok-officer" {
                    Json(serde_json::json!({ "id": officer_uid, "username": "boss" })).into_response()
                } else if auth == "Bearer tok-member" {
                    Json(serde_json::json!({ "id": member_uid, "username": "raider" })).into_response()
                } else {
                    StatusCode::UNAUTHORIZED.into_response()
                }
            }),
        )
        .route(
            "/guilds/{gid}/members/{uid}",
            axum::routing::get({
                let d_down = d_down.clone();
                let m_kicked = m_kicked.clone();
                move |UrlPath((gid, uid)): UrlPath<(String, String)>, headers: HeaderMap| {
                    let d_down = d_down.clone();
                    let m_kicked = m_kicked.clone();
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
                        } else if uid == member_uid {
                            if m_kicked.load(Ordering::SeqCst) {
                                StatusCode::NOT_FOUND.into_response()
                            } else {
                                Json(serde_json::json!({ "roles": [member_role] })).into_response()
                            }
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_discord).await;
    });

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("pub-addon.zip"), b"pub").unwrap();
    std::fs::write(dir.path().join("member-addon.zip"), b"mem").unwrap();
    std::fs::write(
        dir.path().join("member-addon.kdl"),
        format!("require-roles \"{member_role}\"\n"),
    )
    .unwrap();
    std::fs::write(dir.path().join("officer-addon.zip"), b"off").unwrap();
    std::fs::write(
        dir.path().join("officer-addon.kdl"),
        format!("require-roles \"{officer_role}\"\n"),
    )
    .unwrap();

    let auth = Arc::new(
        DiscordAuth::new(DiscordAuthConfig {
            guild_id: guild_id.into(),
            required_roles: vec![],
            require_auth_all: false,
            auth_client_updates: false,
            client_id: "cid-123".into(),
            client_secret: "csec-123".into(),
            bot_token: "secret-bot-token".into(),
            session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
            public_url: "https://addons.example.com".into(),
            role_cache_ttl: Duration::from_secs(5),
            outage_grace_ttl: Duration::from_secs(60),
            session_ttl: Duration::from_secs(3600),
            discord_api_base: format!("http://{mock_addr}"),
            discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
        })
        .unwrap(),
    );
    let app = router_with_auth(dir.path().to_path_buf(), Some(Arc::clone(&auth)));

    let anon_list = list(&app).await;
    assert_eq!(
        anon_list.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        vec!["pub-addon"]
    );
    let (st, _) = get(&app, "/api/addons/member-addon/download").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = get(&app, "/api/addons/officer-addon/download").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    async fn login_as(app: &Router, oauth_code: &str, verifier: &str) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let start_res = app
            .clone()
            .oneshot(
                Request::post(AUTH_DISCORD_START_PATH)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&DiscordStartRequest {
                            code_challenge: challenge,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_res.status(), StatusCode::OK);
        let start: DiscordStartResponse =
            serde_json::from_slice(&start_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        let state = start.auth_url.split("state=").nth(1).unwrap().to_string();

        let bad_poll = app
            .clone()
            .oneshot(
                Request::post(AUTH_DISCORD_POLL_PATH)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&DiscordPollRequest {
                            login_id: start.login_id.clone(),
                            code_verifier: "x".repeat(50),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_poll.status(), StatusCode::UNAUTHORIZED);

        let cb_res = app
            .clone()
            .oneshot(
                Request::get(format!("{AUTH_DISCORD_CALLBACK_PATH}?code={oauth_code}&state={state}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cb_res.status(), StatusCode::OK);

        let poll_res = app
            .clone()
            .oneshot(
                Request::post(AUTH_DISCORD_POLL_PATH)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&DiscordPollRequest {
                            login_id: start.login_id,
                            code_verifier: verifier.into(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll_res.status(), StatusCode::OK);
        let poll: DiscordPollResponse =
            serde_json::from_slice(&poll_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(poll.status, "ok");
        poll.token.unwrap()
    }

    async fn get_authed(app: &Router, uri: &str, token: &str) -> (StatusCode, Vec<u8>) {
        let res = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        (st, body)
    }

    let member_tok = login_as(&app, "member-code", &"m".repeat(48)).await;
    let (st, body) = get_authed(&app, "/api/addons", &member_tok).await;
    assert_eq!(st, StatusCode::OK);
    let mem_addons: Vec<AddonInfo> = serde_json::from_slice(&body).unwrap();
    let mem_ids: Vec<&str> = mem_addons.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(mem_ids, vec!["member-addon", "pub-addon"]);
    assert!(mem_addons.iter().find(|a| a.id == "member-addon").unwrap().restricted);
    assert!(!mem_addons.iter().find(|a| a.id == "pub-addon").unwrap().restricted);
    let dl_res = app
        .clone()
        .oneshot(
            Request::get("/api/addons/member-addon/download")
                .header(header::AUTHORIZATION, format!("Bearer {member_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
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

    let (st, body) = get_authed(&app, AUTH_INFO_PATH, &member_tok).await;
    assert_eq!(st, StatusCode::OK);
    let ai: AuthInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(ai.status.as_deref(), Some("ok"));
    assert!(ai.user.is_some());

    let (st, body) = get_authed(&app, AUTH_INFO_PATH, "aom1.invalid.token").await;
    assert_eq!(st, StatusCode::OK);
    let bad_ai: AuthInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(bad_ai.status.as_deref(), Some("unauthorized"));
    assert!(bad_ai.user.is_none());

    let officer_tok = login_as(&app, "officer-code", &"o".repeat(48)).await;
    let (st, body) = get_authed(&app, "/api/addons", &officer_tok).await;
    assert_eq!(st, StatusCode::OK);
    let off_addons: Vec<AddonInfo> = serde_json::from_slice(&body).unwrap();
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
    let (st, body) = get_authed(&app, AUTH_INFO_PATH, &member_tok).await;
    assert_eq!(st, StatusCode::OK);
    let kicked_ai: AuthInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(kicked_ai.status.as_deref(), Some("forbidden"));
    assert!(kicked_ai.user.is_some());
    let (st, body) = get_authed(&app, "/api/addons", &member_tok).await;
    assert_eq!(st, StatusCode::OK);
    let fallback_addons: Vec<AddonInfo> = serde_json::from_slice(&body).unwrap();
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
            let hits = hits.clone();
            let rl = rate_limited.clone();
            let release_gate = release_gate.clone();
            let first_entered = first_entered.clone();
            move || {
                let hits = hits.clone();
                let rl = rl.clone();
                let release_gate = release_gate.clone();
                let first_entered = first_entered.clone();
                async move {
                    let hit_no = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    if hit_no == 1 {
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

    let auth = Arc::new(
        DiscordAuth::new(DiscordAuthConfig {
            guild_id: "111111111111111111".into(),
            required_roles: vec![],
            require_auth_all: false,
            auth_client_updates: false,
            client_id: "cid".into(),
            client_secret: "csec".into(),
            bot_token: "bot".into(),
            session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
            public_url: "http://127.0.0.1:3000".into(),
            role_cache_ttl: Duration::from_secs(5),
            outage_grace_ttl: Duration::from_secs(5),
            session_ttl: Duration::from_secs(3600),
            discord_api_base: format!("http://{addr}"),
            discord_authorize_base: format!("http://{addr}/oauth2/authorize"),
        })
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
    {
        let a = auth.clone();
        let h = headers.clone();
        set.spawn(async move { a.auth_info(&h).await });
    }
    // Wait until the first request holds the per-user lookup lock, then spawn 5 concurrent contenders.
    first_entered.notified().await;
    for _ in 0..5 {
        let a = auth.clone();
        let h = headers.clone();
        set.spawn(async move { a.auth_info(&h).await });
    }
    tokio::task::yield_now().await;
    release_gate.notify_one();
    while let Some(res) = set.join_next().await {
        let info = res.unwrap();
        assert_eq!(info.status.as_deref(), Some("ok"));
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

    std::fs::write(dir.path().join("flat.zip"), b"zip1").unwrap();
    std::fs::write(dir.path().join("flat.png"), png_bytes).unwrap();

    std::fs::write(dir.path().join("nested.zip"), b"zip2").unwrap();
    std::fs::create_dir_all(dir.path().join("nested")).unwrap();
    std::fs::write(dir.path().join("nested/icon.webp"), webp_bytes).unwrap();
    std::fs::write(dir.path().join("nested.png"), png_bytes).unwrap();

    std::fs::write(dir.path().join("custom.zip"), b"zip3").unwrap();
    std::fs::write(dir.path().join("custom.kdl"), "icon \"assets/logo.png\"\nrelease 1\n").unwrap();
    std::fs::create_dir_all(dir.path().join("custom/assets")).unwrap();
    std::fs::write(dir.path().join("custom/assets/logo.png"), png_bytes).unwrap();

    std::fs::write(dir.path().join("plain.zip"), b"zip4").unwrap();

    let src_dir = tempfile::tempdir().unwrap();
    let packed_src = src_dir.path().join("PackedHud");
    std::fs::create_dir_all(&packed_src).unwrap();
    std::fs::write(
        packed_src.join("main.lua"),
        "return { name = \"Packed HUD\", version = \"1.0.0\" }\n",
    )
    .unwrap();
    std::fs::write(packed_src.join("icon.png"), png_bytes).unwrap();

    let key = SigningKey::from_bytes(&[17u8; 32]);
    let report = pack_addon(
        &PackOptions {
            addon_dir: packed_src,
            out_dir: dir.path().to_path_buf(),
            id: Some("packed".into()),
            path: None,
            version: None,
            bump: true,
            replace_key: false,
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
    let (st, body) = get(&app, "/api/addons").await;
    assert_eq!(st, StatusCode::OK);
    let list: Vec<AddonInfo> = serde_json::from_slice(&body).unwrap();
    let by_id = |id: &str| list.iter().find(|a| a.id == id).unwrap().clone();

    assert_eq!(by_id("flat").icon.as_deref(), Some("/api/addons/flat/icon"));
    assert_eq!(by_id("nested").icon.as_deref(), Some("/api/addons/nested/icon"));
    assert_eq!(by_id("custom").icon.as_deref(), Some("/api/addons/custom/icon"));
    assert_eq!(by_id("plain").icon, None);
    assert_eq!(by_id("packed").icon.as_deref(), Some("/api/addons/packed/icon"));
    assert!(verify(&by_id("packed"), &key.verifying_key()).is_ok());

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/addons/flat/icon")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), "image/png");
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), png_bytes);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/addons/nested/icon")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), "image/webp");
    assert_eq!(res.into_body().collect().await.unwrap().to_bytes().as_ref(), webp_bytes);

    let (st, icon_body) = get(&app, "/api/addons/custom/icon").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(icon_body, png_bytes);

    let (st, _) = get(&app, "/api/addons/plain/icon").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_hardening_public_url_per_ip_limits_and_headers() {
    let base_cfg = |public_url: &str| DiscordAuthConfig {
        guild_id: "111111111111111111".into(),
        required_roles: vec![],
        require_auth_all: false,
        auth_client_updates: false,
        client_id: "cid".into(),
        client_secret: "csec".into(),
        bot_token: "bot".into(),
        session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
        public_url: public_url.into(),
        role_cache_ttl: Duration::from_secs(60),
        outage_grace_ttl: Duration::from_secs(60),
        session_ttl: Duration::from_secs(3600),
        discord_api_base: "https://discord.com/api/v10".into(),
        discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
    };

    assert!(DiscordAuth::new(base_cfg("http://localhost.evil.com")).is_err());
    assert!(DiscordAuth::new(base_cfg("http://127.0.0.1.evil.com")).is_err());
    assert!(DiscordAuth::new(base_cfg("https://user:pass@addons.example.com")).is_err());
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
            Some(ip_a),
        )
        .unwrap_err()
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(auth
        .start_login_for_ip(
            DiscordStartRequest {
                code_challenge: challenge.clone()
            },
            Some(ip_b),
        )
        .is_ok());

    for i in 0..60 {
        let fake_id = format!("{i:064x}");
        assert!(auth.check_poll_rate_limit_for_ip(&fake_id, Some(ip_a)).is_ok());
    }
    let next_fake = format!("{:064x}", 999);
    assert_eq!(
        auth.check_poll_rate_limit_for_ip(&next_fake, Some(ip_a)),
        Err(StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(auth.check_poll_rate_limit_for_ip(&next_fake, Some(ip_b)).is_ok());

    let dir = tempfile::tempdir().unwrap();
    let app = router_with_auth(dir.path().to_path_buf(), Some(auth));
    let res = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.headers().get(header::REFERRER_POLICY).unwrap(), "no-referrer");

    let huge_json = format!("{{\"code_challenge\":\"{}\"}}", "a".repeat(5 * 1024));
    let res = app
        .oneshot(
            Request::post(AUTH_DISCORD_START_PATH)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(huge_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let pub_dir = tempfile::tempdir().unwrap();
    std::fs::write(pub_dir.path().join("cool.zip"), b"zip").unwrap();
    std::fs::write(
        pub_dir.path().join("cool.kdl"),
        "name \"Cool\"\nversion \"1.0\"\npath \"Cool\"\n",
    )
    .unwrap();
    let pub_app = router(pub_dir.path().to_path_buf());
    let first = pub_app
        .clone()
        .oneshot(Request::get("/api/addons").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let etag = first
        .headers()
        .get(header::ETAG)
        .expect("expected ETag header")
        .to_str()
        .unwrap()
        .to_string();
    let second = pub_app
        .oneshot(
            Request::get("/api/addons")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(second.headers().get(header::ETAG).unwrap(), etag.as_str());
}

#[tokio::test]
async fn sqlite_wal_migration_ttl_sweeper_quotas_metrics_and_verify_consistency() {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};

    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    let publish_dir = catalog_dir.join(".publish");
    std::fs::create_dir_all(publish_dir.join("staged")).unwrap();

    let server_key = SigningKey::from_bytes(&[71u8; 32]);
    let author_key = SigningKey::from_bytes(&[72u8; 32]);
    let author_pub = format_public_key(&author_key.verifying_key());
    let alice_id = "222222222222222222";

    // Build a valid addon zip and sign it in the catalog so live disk matches legacy state.json.
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("LegacyAddon/main.lua", opts).unwrap();
        std::io::Write::write_all(
            &mut w,
            b"return { name = 'Legacy Addon', version = '1.0.0', OnLoad = function() end }",
        )
        .unwrap();
        w.finish().unwrap();
    }
    let zip_bytes = zip_buf.into_inner();
    let zip_sha = hex::encode(Sha256::digest(&zip_bytes));
    std::fs::write(catalog_dir.join("legacy-addon.zip"), &zip_bytes).unwrap();
    std::fs::write(
        catalog_dir.join("legacy-addon.kdl"),
        "name \"Legacy Addon\"\nversion \"1.0.0\"\nrelease 1\npath \"LegacyAddon\"\n",
    )
    .unwrap();
    sign_addons(&catalog_dir, &server_key, &[], false).await.unwrap();

    // Plant a legacy state.json with a linked key, one live addon, and one already-stale pending submission.
    let old_sub_id = "abcdef0123456789abcdef01";
    std::fs::write(publish_dir.join("staged").join(format!("{old_sub_id}.zip")), &zip_bytes).unwrap();
    let legacy_json = serde_json::json!({
        "keys": {
            alice_id: {
                "public_key": author_pub,
                "username": "alice",
                "registered_at": "2026-01-01T00:00:00Z",
                "force_review_next": false
            }
        },
        "addons": {
            "legacy-addon": {
                "id": "legacy-addon",
                "name": "Legacy Addon",
                "version": "1.0.0",
                "release": 1,
                "path": "LegacyAddon",
                "owner_id": alice_id,
                "owner_name": "alice"
            }
        },
        "submissions": [{
            "submission_id": old_sub_id,
            "addon_id": "stale-addon",
            "name": "Stale Addon",
            "version": "0.1.0",
            "path": "StaleAddon",
            "submitter_id": alice_id,
            "submitter_name": "alice",
            "is_update": false,
            "status": "pending",
            "zip_size": zip_bytes.len(),
            "zip_sha256": zip_sha,
            "created_at": "2020-01-01T00:00:00Z"
        }],
        "collaborator_requests": [],
        "recent_sigs": {}
    });
    std::fs::write(
        publish_dir.join("state.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    // Opening PublishService must auto-migrate state.json -> publish.db (WAL) and rename state.json.
    let svc = Arc::new(
        PublishService::new(PublishConfig {
            signing_key: server_key.clone(),
            data_signing_key: None,
            reviewer_roles: vec!["999999999999999999".into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: publish_dir.clone(),
        })
        .unwrap()
        .with_quotas(PublishQuotas {
            max_addons_per_user: 1,
            max_total_addons: 10,
            max_user_storage_bytes: 10 * 1024 * 1024,
            max_total_storage_bytes: 50 * 1024 * 1024,
            pending_ttl: Duration::from_secs(60),
        }),
    );
    assert!(publish_dir.join("publish.db").is_file());
    assert!(publish_dir.join("state.json.migrated").is_file());
    assert!(!publish_dir.join("state.json").exists());

    // Healthy verify_dir_with_publish checks signatures + SQLite integrity + live/staged consistency.
    let report = verify_dir_with_publish(&catalog_dir, Some(&publish_dir)).await.unwrap();
    assert!(report.publish_checked);
    assert!(report.all_ok(), "expected clean verify report: {report:?}");

    // TTL sweeper must expire the 2020 pending submission, remove its staged zip, and write audit log.
    let expired = svc.sweep_expired_submissions().await;
    assert_eq!(expired, 1);
    assert!(!publish_dir.join("staged").join(format!("{old_sub_id}.zip")).exists());
    let snap = svc.metrics_snapshot().await;
    assert_eq!(snap.addons_total, 1);
    assert_eq!(snap.author_keys_total, 1);
    assert_eq!(snap.pending_submissions, 0);
    assert_eq!(snap.expired_submissions_total, 1);
    let audit = std::fs::read_to_string(publish_dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("\"submission_expired\""), "{audit}");

    // Re-opening PublishService reads persisted state directly from SQLite WAL.
    let alice = VerifiedMember {
        user: addon_shared::AuthUser {
            id: alice_id.into(),
            username: "alice".into(),
        },
        roles: vec![],
    };
    let status = svc.status(&alice).await.unwrap();
    assert_eq!(status.my_addons.len(), 1);
    assert_eq!(status.my_addons[0].id, "legacy-addon");

    // Per-user addon count quota (max_addons_per_user = 1) rejects a second new addon.
    let mut zip2_buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut zip2_buf);
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("SecondAddon/main.lua", opts).unwrap();
        std::io::Write::write_all(
            &mut w,
            b"return { name = 'Second Addon', version = '1.0.0', OnLoad = function() end }",
        )
        .unwrap();
        w.finish().unwrap();
    }
    let zip2_bytes = zip2_buf.into_inner();
    let zip2_sha = hex::encode(Sha256::digest(&zip2_bytes));
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sig = addon_shared::publish::sign_submit(
        alice_id,
        "second-addon",
        "1.0.0",
        "SecondAddon",
        &zip2_sha,
        ts,
        &author_key,
    );
    let app_state = crate::catalog::AppState::with_options(catalog_dir.clone(), None, Some(Arc::clone(&svc)));
    let quota_err = svc
        .submit(
            &app_state,
            &alice,
            addon_shared::publish::PublishSubmitRequest {
                id: "second-addon".into(),
                name: "Second Addon".into(),
                version: "1.0.0".into(),
                description: String::new(),
                long_description: String::new(),
                path: "SecondAddon".into(),
                tags: vec![],
                author: "alice".into(),
                repo: String::new(),
                branch: String::new(),
                dependencies: vec![],
                keywords: vec![],
                library: false,
                kofi: None,
                notes: String::new(),
                zip_base64: B64.encode(&zip2_bytes),
                icon_base64: None,
                icon_ext: None,
                sync_files: Vec::new(),
                timestamp: ts,
                signature: sig,
            },
        )
        .await
        .expect_err("quota must reject second addon");
    assert_eq!(quota_err.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(quota_err.message.contains("per-account limit"), "{}", quota_err.message);

    // Prometheus /metrics endpoint: loopback open by default, Bearer-protected when token configured.
    let metrics = Arc::new(ServerMetrics::default());
    let app_token = router_with_metrics(
        catalog_dir.clone(),
        None,
        Some(Arc::clone(&svc)),
        Arc::clone(&metrics),
        Some(Arc::new("secret-metrics-token".into())),
    );
    let (st_no_tok, _) = get(&app_token, "/metrics").await;
    assert_eq!(st_no_tok, StatusCode::UNAUTHORIZED);
    let res_ok = app_token
        .oneshot(
            Request::get("/metrics")
                .header(header::AUTHORIZATION, "Bearer secret-metrics-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ok.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(res_ok.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(metrics_text.contains("addon_server_catalog_addons 1"), "{metrics_text}");
    assert!(metrics_text.contains("addon_server_publish_addons 1"), "{metrics_text}");
    assert!(
        metrics_text.contains("addon_server_publish_expired_submissions_total 1"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("addon_server_http_requests_total{class=\"4xx\"} 1"),
        "{metrics_text}"
    );

    // Verify catches release drift and orphaned staged files.
    std::fs::write(
        catalog_dir.join("legacy-addon.kdl"),
        "name \"Legacy Addon\"\nversion \"1.0.0\"\nrelease 99\npath \"LegacyAddon\"\n",
    )
    .unwrap();
    std::fs::write(publish_dir.join("staged").join("orphan.zip"), b"junk").unwrap();
    let bad_report = verify_dir_with_publish(&catalog_dir, Some(&publish_dir)).await.unwrap();
    assert!(!bad_report.all_ok());
    assert!(
        bad_report.publish_issues.iter().any(|m| m.contains("release mismatch")),
        "{:?}",
        bad_report.publish_issues
    );
    assert!(
        bad_report.publish_issues.iter().any(|m| m.contains("orphan.zip")),
        "{:?}",
        bad_report.publish_issues
    );
}

#[tokio::test]
async fn publish_security_regressions_key_recovery_timestamp_dot_data_and_metrics_proxy() {
    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    let publish_dir = catalog_dir.join(".publish");
    std::fs::create_dir_all(&catalog_dir).unwrap();
    let server_key = SigningKey::from_bytes(&[41u8; 32]);
    let svc = Arc::new(
        PublishService::new(PublishConfig {
            state_dir: publish_dir.clone(),
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec!["999000000000000001".into()],
            allowed_roles: vec![],
            review_updates: false,
        })
        .unwrap(),
    );
    let alice = VerifiedMember {
        user: addon_shared::AuthUser {
            id: "100000000000000001".into(),
            username: "alice".into(),
        },
        roles: vec![],
    };
    let key1 = SigningKey::from_bytes(&[42u8; 32]);
    let key2 = SigningKey::from_bytes(&[43u8; 32]);
    let pub1 = addon_shared::format_public_key(&key1.verifying_key());
    let pub2 = addon_shared::format_public_key(&key2.verifying_key());

    // 1. Register key1, then recover to key2 (sets force_review_next = true).
    let ch1 = svc.issue_key_challenge(&alice).unwrap();
    let sig1 = addon_shared::publish::sign_key_registration(&alice.user.id, &ch1.nonce, &key1);
    svc.register_key(
        &alice,
        addon_shared::publish::RegisterKeyRequest {
            challenge_id: ch1.challenge_id,
            public_key: pub1,
            signature: sig1,
            replace: false,
            old_key_signature: None,
        },
    )
    .await
    .unwrap();

    let ch2 = svc.issue_key_challenge(&alice).unwrap();
    let sig2 = addon_shared::publish::sign_key_registration(&alice.user.id, &ch2.nonce, &key2);
    let resp = svc
        .register_key(
            &alice,
            addon_shared::publish::RegisterKeyRequest {
                challenge_id: ch2.challenge_id,
                public_key: pub2.clone(),
                signature: sig2,
                replace: true,
                old_key_signature: None,
            },
        )
        .await
        .unwrap();
    assert!(resp.message.contains("recovery mode"), "{}", resp.message);

    // Re-registering the SAME key2 must NOT clear force_review_next!
    let ch3 = svc.issue_key_challenge(&alice).unwrap();
    let sig3 = addon_shared::publish::sign_key_registration(&alice.user.id, &ch3.nonce, &key2);
    let resp2 = svc
        .register_key(
            &alice,
            addon_shared::publish::RegisterKeyRequest {
                challenge_id: ch3.challenge_id,
                public_key: pub2,
                signature: sig3,
                replace: false,
                old_key_signature: None,
            },
        )
        .await
        .unwrap();
    assert!(
        resp2.message.contains("recovery mode"),
        "re-registering key must preserve force_review_next: {}",
        resp2.message
    );

    // 2. Extreme timestamp (i64::MIN) must return 400 Bad Request, not panic.
    let app_state = crate::catalog::AppState::with_options(catalog_dir.clone(), None, Some(Arc::clone(&svc)));
    let ts_err = svc
        .submit(
            &app_state,
            &alice,
            addon_shared::publish::PublishSubmitRequest {
                id: "valid-addon".into(),
                name: "Valid".into(),
                version: "1.0.0".into(),
                description: String::new(),
                long_description: String::new(),
                path: "Valid".into(),
                tags: vec![],
                author: "alice".into(),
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
                timestamp: i64::MIN,
                signature: "AAAA".into(),
            },
        )
        .await
        .expect_err("i64::MIN timestamp must be rejected without panicking");
    assert_eq!(ts_err.status, StatusCode::BAD_REQUEST);

    // 3. Proxied /metrics without a configured token must be rejected with 403 Forbidden.
    let metrics = Arc::new(ServerMetrics::default());
    let app_open = router_with_metrics(catalog_dir, None, Some(Arc::clone(&svc)), metrics, None);
    let proxied_res = app_open
        .oneshot(
            Request::get("/metrics")
                .header("x-forwarded-for", "203.0.113.5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proxied_res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn compression_and_publish_webhook_validation_and_delivery() {
    use axum::{routing::post, Json, Router};
    use tokio::sync::Mutex as TokioMutex;

    // 1. Gzip compression compresses JSON catalog listings while skipping already-compressed zips.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("alpha.zip"), vec![b'P'; 256]).unwrap();
    std::fs::write(
            dir.path().join("alpha.kdl"),
            "name \"Alpha Addon\"\nversion \"1.2.3\"\npath \"Alpha\"\ndescription \"A nice long description so compression activates cleanly.\"\n",
        )
        .unwrap();
    let app = router(dir.path().to_path_buf());
    let list_res = app
        .clone()
        .oneshot(
            Request::get("/api/addons")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    assert_eq!(
        list_res
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip")
    );
    let zip_res = app
        .oneshot(
            Request::get("/api/addons/alpha/download")
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_res.status(), StatusCode::OK);
    assert!(
        zip_res.headers().get(header::CONTENT_ENCODING).is_none(),
        "zip archives must not be double-compressed"
    );

    // 2. Webhook URL validation rules.
    use crate::publish::validate_publish_webhook_url;
    assert!(validate_publish_webhook_url(
        "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz012345",
        false
    )
    .is_ok());
    assert!(validate_publish_webhook_url(
        "https://evil.example/api/webhooks/123456789012345678/abcdef0123456789",
        false
    )
    .is_err());
    assert!(validate_publish_webhook_url("http://127.0.0.1:9999/hook", false).is_err());
    assert!(validate_publish_webhook_url("http://127.0.0.1:9999/hook", true).is_ok());
    assert!(validate_publish_webhook_url(
        "https://user:pass@discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz",
        false
    )
    .is_err());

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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    std::fs::create_dir_all(&catalog_dir).unwrap();
    let server_key = SigningKey::from_bytes(&[81u8; 32]);
    let author_key = SigningKey::from_bytes(&[82u8; 32]);
    let svc = Arc::new(
        PublishService::new(PublishConfig {
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec!["111111111111111111".into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: tmp.path().join("publish"),
        })
        .unwrap()
        .with_webhook_url(&format!("http://{hook_addr}/hook"), true)
        .unwrap(),
    );
    let app_state = crate::catalog::AppState::with_metrics(
        catalog_dir,
        None,
        Some(Arc::clone(&svc)),
        Arc::new(ServerMetrics::default()),
        None,
    );
    let alice = crate::auth::VerifiedMember {
        user: addon_shared::AuthUser {
            id: "222222222222222222".into(),
            username: "alice".into(),
        },
        roles: vec![],
    };
    let chal = svc.issue_key_challenge(&alice).unwrap();
    let reg_sig = addon_shared::publish::sign_key_registration(&alice.user.id, &chal.nonce, &author_key);
    svc.register_key(
        &alice,
        addon_shared::publish::RegisterKeyRequest {
            challenge_id: chal.challenge_id,
            public_key: format_public_key(&author_key.verifying_key()),
            signature: reg_sig,
            replace: false,
            old_key_signature: None,
        },
    )
    .await
    .unwrap();

    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut zip_buf);
        w.start_file("HookMod/main.lua", zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut w, b"return { name = 'HookMod', version = '1.0.0' }").unwrap();
        w.finish().unwrap();
    }
    let zip_bytes = zip_buf.into_inner();
    let zip_sha = hex::encode(Sha256::digest(&zip_bytes));
    let now = addon_shared::now_unix_secs();
    let sig = addon_shared::publish::sign_submit(
        &alice.user.id,
        "hook-mod",
        "1.0.0",
        "HookMod",
        &zip_sha,
        now,
        &author_key,
    );
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    svc.submit(
        &app_state,
        &alice,
        addon_shared::publish::PublishSubmitRequest {
            id: "hook-mod".into(),
            name: "@everyone HookMod".into(),
            version: "1.0.0".into(),
            description: "test".into(),
            long_description: String::new(),
            path: "HookMod".into(),
            tags: vec![],
            author: "alice".into(),
            repo: String::new(),
            branch: String::new(),
            dependencies: vec![],
            keywords: vec![],
            library: false,
            kofi: None,
            notes: String::new(),
            zip_base64: B64.encode(&zip_bytes),
            icon_base64: None,
            icon_ext: None,
            sync_files: Vec::new(),
            timestamp: now,
            signature: sig,
        },
    )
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

    let mod_id = "900000000000000001";
    let officer_id = "900000000000000002";
    let member_id = "900000000000000003";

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
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_discord).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let catalog_dir = tmp.path().join("catalog");
    std::fs::create_dir_all(&catalog_dir).unwrap();

    // Place two signed disk-only addons (never uploaded in-app) directly in the served folder.
    let make_zip = |folder: &str| {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            w.start_file(format!("{folder}/main.lua"), opts).unwrap();
            std::io::Write::write_all(&mut w, b"return { name = 'Disk', version = '1.0.0' }").unwrap();
            w.finish().unwrap();
        }
        buf.into_inner()
    };
    std::fs::write(catalog_dir.join("disk-addon.zip"), make_zip("DiskAddon")).unwrap();
    std::fs::write(
        catalog_dir.join("disk-addon.kdl"),
        "name \"Disk Addon\"\nversion \"1.0.0\"\nrelease 1\npath \"DiskAddon\"\n",
    )
    .unwrap();
    std::fs::write(catalog_dir.join("drop-addon.zip"), make_zip("DropAddon")).unwrap();
    std::fs::write(
        catalog_dir.join("drop-addon.kdl"),
        "name \"Drop Addon\"\nversion \"1.0.0\"\nrelease 1\npath \"DropAddon\"\n",
    )
    .unwrap();

    let server_key = SigningKey::from_bytes(&[91u8; 32]);
    sign_addons(&catalog_dir, &server_key, &[], false).await.unwrap();

    let auth = Arc::new(
        DiscordAuth::new(DiscordAuthConfig {
            guild_id: guild_id.into(),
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
            discord_api_base: format!("http://{mock_addr}"),
            discord_authorize_base: format!("http://{mock_addr}/oauth2/authorize"),
        })
        .unwrap(),
    );
    let mod_tok = auth.sign_session_token(&addon_shared::AuthUser {
        id: mod_id.into(),
        username: "mod".into(),
    });
    let officer_tok = auth.sign_session_token(&addon_shared::AuthUser {
        id: officer_id.into(),
        username: "officer".into(),
    });
    let member_tok = auth.sign_session_token(&addon_shared::AuthUser {
        id: member_id.into(),
        username: "member".into(),
    });

    let publish = Arc::new(
        PublishService::new(PublishConfig {
            signing_key: server_key.clone(),
            data_signing_key: None,
            reviewer_roles: vec![reviewer_role.into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: tmp.path().join("publish"),
        })
        .unwrap(),
    );
    let app = router_with_options(catalog_dir.clone(), Some(auth), Some(publish));

    let post_json = |uri: &'static str, tok: &str, body: serde_json::Value| {
        let app = app.clone();
        let tok = tok.to_string();
        async move {
            let res = app
                .oneshot(
                    Request::post(uri)
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let st = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
            (st, bytes)
        }
    };
    let get_tok = |uri: &str, tok: &str| {
        let app = app.clone();
        let uri = uri.to_string();
        let tok = tok.to_string();
        async move {
            let res = app
                .oneshot(
                    Request::get(&uri)
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let st = res.status();
            let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
            (st, bytes)
        }
    };

    // 1. Reviewer sees disk-only addons + sorted guild roles (skipping @everyone).
    let (st, body) = get_tok(PUBLISH_STATUS_PATH, &mod_tok).await;
    assert_eq!(st, StatusCode::OK);
    let status: PublishStatus = serde_json::from_slice(&body).unwrap();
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
    assert!(disk_entry.owner_id.is_empty());
    assert!(!disk_entry.require_auth);
    assert!(disk_entry.require_roles.is_empty());

    // 2. Non-reviewer cannot update addon policy.
    let (st, _) = post_json(
        PUBLISH_POLICY_PATH,
        &member_tok,
        serde_json::to_value(UpdateAddonPolicyRequest {
            addon_id: "disk-addon".into(),
            require_auth: true,
            require_roles: vec![officer_role.into()],
            warning: "Nope".into(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Reviewer gates disk-addon to Officer role and sets a warning banner.
    let (st, _) = post_json(
        PUBLISH_POLICY_PATH,
        &mod_tok,
        serde_json::to_value(UpdateAddonPolicyRequest {
            addon_id: "disk-addon".into(),
            require_auth: true,
            require_roles: vec![officer_role.into()],
            warning: "Officers only".into(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Unauthenticated user cannot see or download disk-addon.
    let anon_list = list(&app).await;
    assert!(
        !anon_list.iter().any(|a| a.id == "disk-addon"),
        "gated addon must be hidden from unauthenticated catalog"
    );
    assert_eq!(
        get(&app, "/api/addons/disk-addon/download").await.0,
        StatusCode::UNAUTHORIZED
    );

    // Regular guild member without Officer role cannot see or download disk-addon.
    let (st, body) = get_tok("/api/addons", &member_tok).await;
    assert_eq!(st, StatusCode::OK);
    let member_list: Vec<AddonInfo> = serde_json::from_slice(&body).unwrap();
    assert!(!member_list.iter().any(|a| a.id == "disk-addon"));
    assert_eq!(
        get_tok("/api/addons/disk-addon/download", &member_tok).await.0,
        StatusCode::FORBIDDEN
    );

    // Officer sees disk-addon with the updated warning AND a valid re-signed Ed25519 signature.
    let (st, body) = get_tok("/api/addons", &officer_tok).await;
    assert_eq!(st, StatusCode::OK);
    let officer_list: Vec<AddonInfo> = serde_json::from_slice(&body).unwrap();
    let gated = officer_list
        .iter()
        .find(|a| a.id == "disk-addon")
        .expect("officer must see officer-gated addon");
    assert_eq!(gated.warning.as_deref(), Some("Officers only"));
    verify(gated, &server_key.verifying_key()).expect("warning update must re-sign .sig cleanly");
    assert_eq!(
        get_tok("/api/addons/disk-addon/download", &officer_tok).await.0,
        StatusCode::OK
    );

    // 4. Reviewer can inspect history of a disk-only addon without 404.
    let (st, body) = get_tok("/api/publish/addon/disk-addon/history", &mod_tok).await;
    assert_eq!(st, StatusCode::OK);
    let hist: AddonHistoryResponse = serde_json::from_slice(&body).unwrap();
    assert!(hist.history.is_empty());

    // 5. Reviewer adopts disk-addon by assigning an owner, keeping its policy intact.
    let (st, body) = post_json(
        PUBLISH_TRANSFER_PATH,
        &mod_tok,
        serde_json::to_value(TransferOwnerRequest {
            addon_id: "disk-addon".into(),
            new_owner_id: officer_id.into(),
            timestamp: 0,
            signature: String::new(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let xfer_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(xfer_val["status"], "adopted");

    let (st, body) = get_tok(PUBLISH_STATUS_PATH, &mod_tok).await;
    assert_eq!(st, StatusCode::OK);
    let status_after: PublishStatus = serde_json::from_slice(&body).unwrap();
    let adopted = status_after.my_addons.iter().find(|a| a.id == "disk-addon").unwrap();
    assert_eq!(adopted.owner_id, officer_id);
    assert!(adopted.require_auth);
    assert_eq!(adopted.require_roles, vec![officer_role.to_string()]);
    assert_eq!(adopted.warning, "Officers only");

    // 6. Reviewer can unpublish a still-untracked disk-only addon directly.
    let (st, body) = post_json(
        PUBLISH_UNPUBLISH_PATH,
        &mod_tok,
        serde_json::to_value(UnpublishAddonRequest {
            addon_id: "drop-addon".into(),
            reason: "retired".into(),
            timestamp: 0,
            signature: String::new(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let unpub_val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(unpub_val["status"], "unpublished");
    assert!(!catalog_dir.join("drop-addon.zip").exists());
    assert!(!catalog_dir.join("drop-addon.kdl").exists());
    assert!(!catalog_dir.join("drop-addon.sig").exists());

    mock_task.abort();
}

#[tokio::test]
async fn serves_optional_server_icon_from_dir_or_explicit_path_and_rejects_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let png_bytes = b"\x89PNG\r\n\x1a\nserver-icon-png";
    let webp_bytes = b"RIFF\x00\x00\x00\x00WEBPserver-icon-webp";

    // 1. No icon configured and no <dir>/icon.* present -> 404 and server_icon=None.
    let app = router(dir.path().to_path_buf());
    let (st, body) = get(&app, addon_shared::AUTH_INFO_PATH).await;
    assert_eq!(st, StatusCode::OK);
    let info: AuthInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(info.server_icon, None);
    let (st, _) = get(&app, addon_shared::SERVER_ICON_PATH).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 2. Dropping <dir>/icon.png auto-detects and advertises /api/icon?v=<hash>.
    std::fs::write(dir.path().join("icon.png"), png_bytes).unwrap();
    let (st, body) = get(&app, addon_shared::AUTH_INFO_PATH).await;
    assert_eq!(st, StatusCode::OK);
    let info: AuthInfo = serde_json::from_slice(&body).unwrap();
    let auto_url = info.server_icon.expect("auto-detected icon.png must be advertised");
    assert!(auto_url.starts_with("/api/icon?v="), "unexpected url: {auto_url}");

    let res = app
        .clone()
        .oneshot(Request::builder().uri(&auto_url).body(Body::empty()).unwrap())
        .await
        .unwrap();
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
    let served = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(served.as_ref(), png_bytes);

    // 3. Explicit --icon / icon path overrides <dir>/icon.png and updates the cache-busting query.
    let custom_dir = tempfile::tempdir().unwrap();
    let custom_icon = custom_dir.path().join("guild-logo.webp");
    std::fs::write(&custom_icon, webp_bytes).unwrap();
    let app_custom = router_with_server_icon(
        dir.path().to_path_buf(),
        None,
        None,
        Arc::new(ServerMetrics::default()),
        None,
        Some(custom_icon),
    );
    let (st, body) = get(&app_custom, addon_shared::AUTH_INFO_PATH).await;
    assert_eq!(st, StatusCode::OK);
    let info_custom: AuthInfo = serde_json::from_slice(&body).unwrap();
    let custom_url = info_custom
        .server_icon
        .expect("explicit server icon must be advertised");
    assert!(custom_url.starts_with("/api/icon?v="));
    assert_ne!(
        custom_url, auto_url,
        "different icon content must produce a new ?v= hash"
    );

    let res = app_custom
        .oneshot(
            Request::builder()
                .uri(addon_shared::SERVER_ICON_PATH)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get(header::CONTENT_TYPE).unwrap(), "image/webp");
    let served = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(served.as_ref(), webp_bytes);

    // 4. Symlinked server icons are rejected (never followed).
    #[cfg(unix)]
    {
        let link_path = custom_dir.path().join("symlink.png");
        std::os::unix::fs::symlink(dir.path().join("icon.png"), &link_path).unwrap();
        let app_link = router_with_server_icon(
            dir.path().to_path_buf(),
            None,
            None,
            Arc::new(ServerMetrics::default()),
            None,
            Some(link_path),
        );
        let (st, body) = get(&app_link, addon_shared::AUTH_INFO_PATH).await;
        assert_eq!(st, StatusCode::OK);
        let info_link: AuthInfo = serde_json::from_slice(&body).unwrap();
        assert_eq!(info_link.server_icon, None);
        let (st, _) = get(&app_link, addon_shared::SERVER_ICON_PATH).await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn security_and_icon_hardening_regressions() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Spoofed icon.png (HTML bytes instead of PNG magic) is rejected and 404 gets Cache-Control: no-store.
    std::fs::write(dir.path().join("icon.png"), b"<html>not a png</html>").unwrap();
    let app = router(dir.path().to_path_buf());
    let (st, body) = get(&app, addon_shared::AUTH_INFO_PATH).await;
    assert_eq!(st, StatusCode::OK);
    let info: AuthInfo = serde_json::from_slice(&body).unwrap();
    assert_eq!(info.server_icon, None);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(addon_shared::SERVER_ICON_PATH)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        res.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(validate_server_icon_path(&dir.path().join("icon.png")).is_err());

    // 2. pack_addon refuses reserved addon ID "icon".
    let addon_src = tempfile::tempdir().unwrap();
    std::fs::write(
        addon_src.path().join("main.lua"),
        b"return { name = 'Icon', version = '1.0', OnLoad = function() end }\n",
    )
    .unwrap();
    let pack_err = pack_addon(
        &PackOptions {
            addon_dir: addon_src.path().to_path_buf(),
            out_dir: dir.path().to_path_buf(),
            id: Some("icon".into()),
            path: None,
            version: None,
            bump: false,
            replace_key: false,
            ..PackOptions::default()
        },
        None,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(pack_err.contains("reserved"), "{pack_err}");

    // 3. Invalid local KDL icon falls back to None rather than emitting a broken relative path.
    std::fs::write(dir.path().join("myaddon.zip"), b"myaddon zip bytes").unwrap();
    std::fs::write(dir.path().join("myaddon.kdl"), "name \"My\"\nicon \"missing.png\"\n").unwrap();
    let loaded = read_addon(dir.path(), "myaddon").await.unwrap().unwrap();
    assert_eq!(loaded.icon, None);

    // 4. Limits Debug output redacts metrics_token.
    let limits = Limits {
        metrics_token: Some("super-secret-metrics-token".into()),
        ..Limits::default()
    };
    let dbg = format!("{limits:?}");
    assert!(!dbg.contains("super-secret-metrics-token"), "{dbg}");
    assert!(dbg.contains("<redacted>"), "{dbg}");

    // 5. resolve_client_ip fails closed when X-Forwarded-For contains an unparseable token.
    let auth = DiscordAuth::new(DiscordAuthConfig {
        guild_id: "123456789012345678".into(),
        required_roles: vec![],
        require_auth_all: false,
        auth_client_updates: false,
        client_id: "123".into(),
        client_secret: "sec".into(),
        bot_token: "bot".into(),
        session_secret: [7u8; 32].to_vec(),
        public_url: "http://127.0.0.1:3000".into(),
        role_cache_ttl: Duration::from_secs(60),
        outage_grace_ttl: Duration::from_secs(60),
        session_ttl: Duration::from_secs(3600),
        discord_api_base: "http://127.0.0.1:1".into(),
        discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
    })
    .unwrap()
    .with_trusted_proxies(["10.0.0.1".parse::<TrustedProxyNet>().unwrap()]);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        axum::http::HeaderValue::from_static("1.2.3.4, not-an-ip, 10.0.0.1"),
    );
    let peer: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    assert_eq!(auth.resolve_client_ip(Some(peer), &headers), Some(peer));

    // 6. Public catalog files written by pack_addon have Unix mode 0o644 (not 0o600).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let out_dir = tempfile::tempdir().unwrap();
        let src_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            src_dir.path().join("Main.lua"),
            b"return { name = 'PermTest', version = '1.0', OnLoad = function() end }\n",
        )
        .unwrap();
        pack_addon(
            &PackOptions {
                addon_dir: src_dir.path().to_path_buf(),
                out_dir: out_dir.path().to_path_buf(),
                id: Some("permtest".into()),
                path: None,
                version: None,
                bump: false,
                replace_key: false,
                ..PackOptions::default()
            },
            None,
        )
        .await
        .unwrap();
        let zip_mode = std::fs::metadata(out_dir.path().join("permtest.zip"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let kdl_mode = std::fs::metadata(out_dir.path().join("permtest.kdl"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            zip_mode & 0o044,
            0o044,
            "zip must be group/world readable: {zip_mode:#o}"
        );
        assert_eq!(
            kdl_mode & 0o044,
            0o044,
            "kdl must be group/world readable: {kdl_mode:#o}"
        );
    }
}

#[tokio::test]
async fn pack_addon_optional_api_check_uses_bundled_and_custom_specs() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("ApiPack");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(
        src_dir.join("main.lua"),
        r#"
local api = require("api")
local addon = { name = "ApiPack", version = "1.0.0", author = "Dev" }
function addon.OnLoad()
    api.NewMod:BrandNew(1)
end
return addon
"#,
    )
    .unwrap();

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
    assert!(
        rep_bundled.warnings.is_empty(),
        "advisory api.lua notes must stay separate from pack warnings: {:?}",
        rep_bundled.warnings
    );
    assert!(
        rep_bundled.api_notes.iter().any(|n| n.contains("api.NewMod")),
        "expected advisory api note: {:?}",
        rep_bundled.api_notes
    );

    // Custom updated api.lua defining NewMod:BrandNew clears the advisory note.
    let custom_api = tmp.path().join("custom_api.lua");
    std::fs::write(
        &custom_api,
        "ADDON_API = { NewMod = {} }\nfunction ADDON_API.NewMod:BrandNew(x) end\nreturn ADDON_API\n",
    )
    .unwrap();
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
    assert!(
        rep_custom.warnings.is_empty(),
        "expected no pack warnings: {:?}",
        rep_custom.warnings
    );
    assert!(
        rep_custom.api_notes.is_empty(),
        "custom api.lua should clear advisory note: {:?}",
        rep_custom.api_notes
    );

    // Invalid/directory `data.pub` must NOT break catalog scanning for non-live addons.
    std::fs::create_dir_all(rep_custom.zip_path.parent().unwrap().join("data.pub")).unwrap();
    let scanned = read_addons(rep_custom.zip_path.parent().unwrap()).await.unwrap();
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
        std::fs::write(dir.path().join(format!("{id}.zip")), format!("zip-{i}")).unwrap();
        std::fs::write(
            dir.path().join(format!("{id}.kdl")),
            format!("name \"Addon {i}\"\nrelease 1\npath \"Addon{i}\"\n"),
        )
        .unwrap();
    }
    std::fs::write(dir.path().join("MyMixedAddon.zip"), b"mixed-zip").unwrap();
    std::fs::write(
        dir.path().join("MyMixedAddon.kdl"),
        "name \"My Mixed Addon\"\nrelease 1\npath \"MyMixedAddon\"\nrequire-auth #true\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("MyMixedAddon.md"), "# Mixed README\n").unwrap();
    std::fs::create_dir_all(dir.path().join("MyMixedAddon")).unwrap();
    std::fs::write(dir.path().join("MyMixedAddon/icon.png"), png_bytes).unwrap();

    // Sign all 18 addons (also exercises parallel signing >= 16 workers and deduplicated IDs).
    let report = sign_addons(dir.path(), &key, &[], false).await.unwrap();
    assert_eq!(report.len(), 18);

    let state = crate::catalog::AppState::new(dir.path().to_path_buf());
    let scanned = crate::catalog::scan_with_policies(&state).await.unwrap();
    assert_eq!(scanned.len(), 18);
    let mixed = scanned
        .iter()
        .find_map(|(_, res)| res.as_ref().ok().filter(|(info, _)| info.id == "MyMixedAddon"))
        .expect("mixed-case addon present");
    assert!(mixed.1.require_auth, "require-auth must be loaded for mixed-case ID");
    assert!(
        mixed.0.signature.is_some(),
        "signature must be loaded for mixed-case ID"
    );
    assert!(mixed.0.long_description.contains("Mixed README"));
    assert_eq!(mixed.0.icon.as_deref(), Some("/api/addons/MyMixedAddon/icon"));

    // Duplicate IDs passed to `sign_addons` must be deduplicated without racing or duplicating output.
    let dup = sign_addons(
        dir.path(),
        &key,
        &["MyMixedAddon".to_string(), "MyMixedAddon".to_string()],
        false,
    )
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
    std::fs::write(&icon_path, png_v1).unwrap();
    let k1 = format_public_key(&SigningKey::from_bytes(&[81u8; 32]).verifying_key());
    let k2 = format_public_key(&SigningKey::from_bytes(&[82u8; 32]).verifying_key());
    std::fs::write(&pub_path, format!("{k1}\n")).unwrap();

    // Non-zero freshness window caches icon + publisher key; explicit invalidation exposes rotated values.
    let state = crate::catalog::AppState::new(dir.path().to_path_buf()).with_listing_freshness(Duration::from_secs(30));
    let e1 = crate::catalog::cached_server_icon(&state).await.expect("icon v1");
    assert_eq!(e1.bytes.as_deref(), Some(png_v1.as_slice()));
    let p1 = crate::catalog::read_cached_small_file(&state, pub_path.clone(), 4096, "publisher key")
        .await
        .ok()
        .flatten()
        .expect("key v1");
    assert_eq!(p1.as_ref(), format!("{k1}\n").as_bytes());

    // Replace both files on disk: within the 30s freshness window the cache serves v1 without re-stating.
    std::fs::write(&icon_path, png_v2).unwrap();
    std::fs::write(&pub_path, format!("{k2}\n")).unwrap();
    let e1_cached = crate::catalog::cached_server_icon(&state)
        .await
        .expect("cached icon v1");
    assert_eq!(e1_cached.bytes.as_deref(), Some(png_v1.as_slice()));
    let p1_cached = crate::catalog::read_cached_small_file(&state, pub_path.clone(), 4096, "publisher key")
        .await
        .ok()
        .flatten()
        .expect("cached key v1");
    assert_eq!(p1_cached.as_ref(), format!("{k1}\n").as_bytes());

    // Invalidating caches exposes the rotated icon + rotated key.
    state.clear_listing_cache();
    let e2 = crate::catalog::cached_server_icon(&state).await.expect("icon v2");
    assert_eq!(e2.bytes.as_deref(), Some(png_v2.as_slice()));
    assert_ne!(e1.url_path, e2.url_path);
    let p2 = crate::catalog::read_cached_small_file(&state, pub_path.clone(), 4096, "publisher key")
        .await
        .ok()
        .flatten()
        .expect("key v2");
    assert_eq!(p2.as_ref(), format!("{k2}\n").as_bytes());

    // Zero freshness re-stats on every read and immediately catches rotation + symlink swaps.
    let state_zero = crate::catalog::AppState::new(dir.path().to_path_buf());
    let z1 = crate::catalog::cached_server_icon(&state_zero)
        .await
        .expect("zero-freshness icon v2");
    assert_eq!(z1.bytes.as_deref(), Some(png_v2.as_slice()));
    let zp1 = crate::catalog::read_cached_small_file(&state_zero, pub_path.clone(), 4096, "publisher key")
        .await
        .ok()
        .flatten()
        .expect("zero-freshness key v2");
    assert_eq!(zp1.as_ref(), format!("{k2}\n").as_bytes());

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let target_png = outside.path().join("outside.png");
        let target_key = outside.path().join("outside.pub");
        std::fs::write(&target_png, png_v1).unwrap();
        std::fs::write(&target_key, format!("{k1}\n")).unwrap();
        std::fs::remove_file(&icon_path).unwrap();
        std::fs::remove_file(&pub_path).unwrap();
        std::os::unix::fs::symlink(&target_png, &icon_path).unwrap();
        std::os::unix::fs::symlink(&target_key, &pub_path).unwrap();
        // Zero-freshness state catches the symlink swap automatically on stat mismatch.
        assert!(crate::catalog::cached_server_icon(&state_zero).await.is_none());
        assert!(
            crate::catalog::read_cached_small_file(&state_zero, pub_path.clone(), 4096, "publisher key")
                .await
                .is_err()
        );
        // Non-zero freshness state catches it once invalidated.
        state.clear_listing_cache();
        assert!(crate::catalog::cached_server_icon(&state).await.is_none());
        assert!(
            crate::catalog::read_cached_small_file(&state, pub_path.clone(), 4096, "publisher key")
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn rollback_revoked_role_submission_rejection_and_storage_quotas() {
    use addon_shared::publish::{
        CollaboratorActionRequest, PublishSubmitRequest, RegisterKeyRequest, ReviewDecisionRequest,
        RollbackAddonRequest,
    };
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let dir = tempfile::tempdir().unwrap();
    let catalog_dir = dir.path().join("catalog");
    let publish_dir = dir.path().join("publish");
    std::fs::create_dir_all(&catalog_dir).unwrap();
    let server_key = SigningKey::from_bytes(&[91u8; 32]);
    let author_key = SigningKey::from_bytes(&[92u8; 32]);
    let author_pub = format_public_key(&author_key.verifying_key());

    let allowed_role = "555555555555555555".to_string();
    let reviewer_role = "999999999999999999".to_string();
    let svc = Arc::new(
        PublishService::new(PublishConfig {
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec![reviewer_role.clone()],
            allowed_roles: vec![allowed_role.clone()],
            review_updates: false,
            state_dir: publish_dir.clone(),
        })
        .unwrap()
        .with_quotas(PublishQuotas {
            max_addons_per_user: 5,
            max_total_addons: 10,
            max_user_storage_bytes: 2048,
            max_total_storage_bytes: 4096,
            pending_ttl: Duration::from_secs(3600),
        }),
    );
    let app_state = crate::catalog::AppState::new(catalog_dir.clone());
    let alice_allowed = VerifiedMember {
        user: addon_shared::AuthUser {
            id: "111111111111111111".into(),
            username: "alice".into(),
        },
        roles: vec![allowed_role],
    };
    let alice_revoked = VerifiedMember {
        user: alice_allowed.user.clone(),
        roles: vec![],
    };
    let mod_member = VerifiedMember {
        user: addon_shared::AuthUser {
            id: "222222222222222222".into(),
            username: "mod".into(),
        },
        roles: vec![reviewer_role],
    };

    // Register author key.
    let chal = svc.issue_key_challenge(&alice_allowed).unwrap();
    let chal_sig = addon_shared::publish::sign_key_registration(&alice_allowed.user.id, &chal.nonce, &author_key);
    svc.register_key(
        &alice_allowed,
        RegisterKeyRequest {
            challenge_id: chal.challenge_id,
            public_key: author_pub,
            signature: chal_sig,
            replace: false,
            old_key_signature: None,
        },
    )
    .await
    .unwrap();

    let make_addon_zip = |ver: &str| -> Vec<u8> {
        let mut cur = std::io::Cursor::new(Vec::new());
        let mut zw = zip::ZipWriter::new(&mut cur);
        zw.start_file("MyMod/main.lua", zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(
            &mut zw,
            format!("return {{ name = \"My Mod\", version = \"{ver}\", OnLoad = function() end }}\n").as_bytes(),
        )
        .unwrap();
        zw.finish().unwrap();
        cur.into_inner()
    };

    let submit_zip = |id: &str, ver: &str, bytes: &[u8], ts: i64| {
        let sha = hex::encode(Sha256::digest(bytes));
        let sig = addon_shared::publish::sign_submit(&alice_allowed.user.id, id, ver, "MyMod", &sha, ts, &author_key);
        PublishSubmitRequest {
            id: id.into(),
            name: "My Mod".into(),
            version: ver.into(),
            description: "Desc".into(),
            long_description: String::new(),
            path: "MyMod".into(),
            tags: vec![],
            author: "alice".into(),
            repo: String::new(),
            branch: String::new(),
            dependencies: vec![],
            keywords: vec![],
            library: false,
            kofi: None,
            notes: String::new(),
            zip_base64: B64.encode(bytes),
            icon_base64: None,
            icon_ext: None,
            sync_files: vec![],
            timestamp: ts,
            signature: sig,
        }
    };

    // 1. Submit + reject -> staged zip is cleaned up and status becomes rejected.
    let now = addon_shared::now_unix_secs();
    let z1 = make_addon_zip("1.0.0");
    let sub1 = svc
        .submit(&app_state, &alice_allowed, submit_zip("my-mod", "1.0.0", &z1, now))
        .await
        .unwrap();
    let sub1_id = sub1.submission_id.unwrap();
    assert!(publish_dir.join("staged").join(format!("{sub1_id}.zip")).is_file());
    let dec = svc
        .review_submission(
            &app_state,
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
    assert!(!publish_dir.join("staged").join(format!("{sub1_id}.zip")).exists());

    // 2. Resubmit -> approve v1 -> direct update v2 (archives r1).
    let sub2 = svc
        .submit(&app_state, &alice_allowed, submit_zip("my-mod", "1.0.0", &z1, now + 1))
        .await
        .unwrap();
    svc.review_submission(
        &app_state,
        &mod_member,
        ReviewDecisionRequest {
            id: sub2.submission_id.unwrap(),
            approve: true,
            note: "ok".into(),
        },
    )
    .await
    .unwrap();
    let z2 = make_addon_zip("2.0.0");
    let up = svc
        .submit(&app_state, &alice_allowed, submit_zip("my-mod", "2.0.0", &z2, now + 2))
        .await
        .unwrap();
    assert_eq!(up.release, Some(2));

    // 3. Revoked author must be rejected with 403 Forbidden on rollback.
    let rb_sig_revoked = addon_shared::publish::sign_addon_manage_action(
        "rollback",
        &alice_revoked.user.id,
        "my-mod",
        "1",
        now + 3,
        &author_key,
    );
    let rb_err = svc
        .rollback_addon(
            &app_state,
            &alice_revoked,
            RollbackAddonRequest {
                addon_id: "my-mod".into(),
                target_release: 1,
                reason: "oops".into(),
                timestamp: now + 3,
                signature: rb_sig_revoked,
            },
        )
        .await
        .expect_err("revoked author must not be allowed to roll back");
    assert_eq!(rb_err.status, StatusCode::FORBIDDEN);

    // 4. Active owner CAN self-rollback with a valid signature.
    let rb_sig_ok = addon_shared::publish::sign_addon_manage_action(
        "rollback",
        &alice_allowed.user.id,
        "my-mod",
        "1",
        now + 4,
        &author_key,
    );
    let rb_ok = svc
        .rollback_addon(
            &app_state,
            &alice_allowed,
            RollbackAddonRequest {
                addon_id: "my-mod".into(),
                target_release: 1,
                reason: "revert regression".into(),
                timestamp: now + 4,
                signature: rb_sig_ok,
            },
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
    let collab_res = svc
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
        .unwrap();
    let collab_req_id = collab_res.request_id.expect("collab request id");
    let collab_dec = svc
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
    let mut big_cur = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut big_cur);
        zw.start_file("BigMod/main.lua", zip::write::SimpleFileOptions::default())
            .unwrap();
        std::io::Write::write_all(&mut zw, b"return { name = \"Big\", OnLoad = function() end }\n").unwrap();
        zw.start_file(
            "BigMod/blob.bin",
            zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored),
        )
        .unwrap();
        std::io::Write::write_all(&mut zw, &[0xAB; 2500]).unwrap();
        zw.finish().unwrap();
    }
    let big_bytes = big_cur.into_inner();
    let big_sha = hex::encode(Sha256::digest(&big_bytes));
    let big_sig = addon_shared::publish::sign_submit(
        &alice_allowed.user.id,
        "big-mod",
        "1.0.0",
        "BigMod",
        &big_sha,
        now + 6,
        &author_key,
    );
    let quota_err = svc
        .submit(
            &app_state,
            &alice_allowed,
            PublishSubmitRequest {
                id: "big-mod".into(),
                name: "Big".into(),
                version: "1.0.0".into(),
                description: String::new(),
                long_description: String::new(),
                path: "BigMod".into(),
                tags: vec![],
                author: "alice".into(),
                repo: String::new(),
                branch: String::new(),
                dependencies: vec![],
                keywords: vec![],
                library: false,
                kofi: None,
                notes: String::new(),
                zip_base64: B64.encode(&big_bytes),
                icon_base64: None,
                icon_ext: None,
                sync_files: vec![],
                timestamp: now + 6,
                signature: big_sig,
            },
        )
        .await
        .expect_err("per-user byte quota must reject oversized submission");
    assert_eq!(quota_err.status, StatusCode::TOO_MANY_REQUESTS);
}
