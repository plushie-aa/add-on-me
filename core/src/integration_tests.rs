//! End-to-end client integration tests against a local `addon-server`.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use addon_server::{
    load_tls, serve, serve_with, serve_with_auth, sign_addons_with_options, sign_client_release_with_options,
    sign_data_addons, verify_dir, DiscordAuth, DiscordAuthConfig, Limits, SignOptions, Transport, CLIENT_DIR,
    CLIENT_RELEASE_FILE,
};
use ed25519_dalek::SigningKey;

use crate::{
    addons_txt,
    api::Api,
    app::{self, App, Shared},
    installer::tests::make_zip,
    RwLockExt,
};

async fn start_http_server(dir: PathBuf) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, dir));
    format!("http://{addr}")
}

fn new_signed_client(settings_path: PathBuf, addons_dir: &Path, allow_http: bool) -> Shared {
    let (mut app, msg) = App::open(settings_path);
    assert!(msg.is_none(), "{msg:?}");
    app.settings.sources.clear();
    app.settings.default_install_dir = Some(addons_dir.to_path_buf());
    app.settings.allow_http = allow_http;
    app.settings.allow_unsigned = false;
    app.cam_managed_path = None;
    app.rescan_detected();
    Arc::new(std::sync::RwLock::new(app))
}

fn write_file(path: PathBuf, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[tokio::test]
async fn example_addons_server_round_trip() {
    let from_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("example-addons");
    let repo_examples = if from_manifest.is_dir() {
        from_manifest
    } else {
        std::env::current_dir().unwrap().join("example-addons")
    };
    assert!(repo_examples.is_dir(), "expected {}", repo_examples.display());

    let report = verify_dir(&repo_examples).await.unwrap();
    assert!(report.all_ok(), "example-addons verification failed: {report:?}");
    assert_eq!(report.addons.len(), 2);

    let url = start_http_server(repo_examples).await;
    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();

    let added_msg = app::add_source(&shared, &api, "Examples", &url, "").await.unwrap();
    assert!(added_msg.contains("ed25519:"), "{added_msg}");

    let list_msg = app::refresh(&shared, &api).await.unwrap();
    assert_eq!(list_msg, "Examples offers 2 addons.");
    let rows = shared.write_or_recover().rows();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.action == "Install" && !r.unsigned));

    app::install(&shared, &api, &url, "hello-world").await.unwrap();
    app::install(&shared, &api, &url, "dark-theme").await.unwrap();

    let hello_lua = std::fs::read_to_string(addons.join("HelloWorld/main.lua")).unwrap();
    assert!(hello_lua.contains("return hello_world_addon"), "{hello_lua}");
    assert!(addons.join("HelloWorld/motd.txt").is_file(), "synced motd.txt missing");

    let dark_lua = std::fs::read_to_string(addons.join("DarkTheme/main.lua")).unwrap();
    assert!(dark_lua.contains("return dark_theme_addon"), "{dark_lua}");
    assert!(
        addons.join("DarkTheme/icons/readme.txt").is_file(),
        "nested file missing"
    );

    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["HelloWorld", "DarkTheme"]);

    app::remove(&shared, "hello-world").await.unwrap();
    app::remove(&shared, "dark-theme").await.unwrap();
    assert!(!addons.join("HelloWorld").exists());
    assert!(!addons.join("DarkTheme").exists());
    assert!(addons_txt::list(&addons).unwrap().is_empty());
}

#[tokio::test]
async fn publisher_bump_sign_update_preview_sync_data_and_tamper_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    let key = SigningKey::from_bytes(&[31u8; 32]);

    std::fs::write(
        served.join("core-lib.zip"),
        make_zip(&[("CoreLib/main.lua", "return { name='CoreLib' }")]),
    )
    .unwrap();
    write_file(
        served.join("core-lib.kdl"),
        "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.0.0\"\npath \"CoreLib\"\nlibrary #true\n",
    );
    std::fs::write(
        served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { name='MyHud', v=1 }")]),
    )
    .unwrap();
    write_file(
        served.join("my-hud.kdl"),
        "id \"my-hud\"\nname \"My HUD\"\nversion \"1.0.0\"\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/motd.txt\"\n}\n",
    );
    write_file(served.join("my-hud/MyHud/motd.txt"), "motd v1");

    let bump = SignOptions {
        bump: true,
        ..SignOptions::default()
    };
    let signed_v1 = sign_addons_with_options(&served, &key, &[], &bump).await.unwrap();
    assert_eq!(signed_v1.signed.len(), 2);
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let url = start_http_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = new_signed_client(settings_path.clone(), &addons, true);
    let api = Api::new().unwrap();

    app::add_source(&shared, &api, "Local", &url, "").await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    let install_msg = app::install(&shared, &api, &url, "my-hud").await.unwrap();
    assert!(install_msg.contains("Core Lib"), "{install_msg}");
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["CoreLib", "MyHud"]);
    assert_eq!(
        std::fs::read_to_string(addons.join("MyHud/motd.txt")).unwrap(),
        "motd v1"
    );

    write_file(addons.join("MyHud/.data/prefs.lua"), "return { scale = 1.25 }");
    app::set_enabled(&shared, "core-lib", false).await.unwrap();
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["MyHud"]);

    std::fs::write(
        served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { name='MyHud', v=2 }")]),
    )
    .unwrap();
    write_file(served.join("my-hud/MyHud/motd.txt"), "motd v2");
    let signed_v2 = sign_addons_with_options(
        &served,
        &key,
        &["my-hud".into()],
        &SignOptions {
            bump: true,
            version: Some("2.0.0".into()),
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(signed_v2.signed[0].release, Some(2));
    assert_eq!(signed_v2.signed[0].version, "2.0.0");
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let (pending, warnings) = app::preview_updates(&shared, &api).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "my-hud");
    assert_eq!(
        (pending[0].old_version.as_str(), pending[0].new_version.as_str()),
        ("1.0.0", "2.0.0")
    );
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua"))
        .unwrap()
        .contains("v=1"));

    let update_msg = app::update_all(&shared, &api).await.unwrap();
    assert!(update_msg.contains("My HUD"), "{update_msg}");
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua"))
        .unwrap()
        .contains("v=2"));
    assert_eq!(
        std::fs::read_to_string(addons.join("MyHud/motd.txt")).unwrap(),
        "motd v2"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("MyHud/.data/prefs.lua")).unwrap(),
        "return { scale = 1.25 }"
    );
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["MyHud"]);

    std::fs::write(
        served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { evil = true }")]),
    )
    .unwrap();
    assert!(!verify_dir(&served).await.unwrap().all_ok());
    let tamper_err = app::update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(tamper_err.contains("signature"), "{tamper_err}");
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua"))
        .unwrap()
        .contains("v=2"));

    write_file(
        served.join("my-hud.kdl"),
        "id \"my-hud\"\nname \"My HUD\"\nversion \"1.0.0\"\nrelease 1\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/motd.txt\"\n}\n",
    );
    sign_addons_with_options(&served, &key, &["my-hud".into()], &SignOptions::default())
        .await
        .unwrap();
    let rollback_err = app::update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(rollback_err.contains("older release"), "{rollback_err}");
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua"))
        .unwrap()
        .contains("v=2"));

    // Same release number with modified zip bytes must be flagged "Changed without a new release".
    std::fs::write(
        served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { name='My HUD', v=20 }")]),
    )
    .unwrap();
    write_file(
        served.join("my-hud.kdl"),
        "id \"my-hud\"\nname \"My HUD\"\nversion \"2.0.0\"\nrelease 2\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/motd.txt\"\n}\n",
    );
    sign_addons_with_options(&served, &key, &["my-hud".into()], &SignOptions::default())
        .await
        .unwrap();
    app::refresh(&shared, &api).await.unwrap();
    let changed_row = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "my-hud")
        .unwrap();
    assert_eq!(changed_row.status, "Changed without a new release");
    assert!(app::update_all(&shared, &api).await.is_err());

    // Re-signing with a different publisher key must be rejected as "Not trusted".
    let other_key = SigningKey::from_bytes(&[99u8; 32]);
    std::fs::remove_file(served.join("publisher.pub")).unwrap();
    write_file(
        served.join("my-hud.kdl"),
        "id \"my-hud\"\nname \"My HUD\"\nversion \"3.0.0\"\nrelease 3\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/motd.txt\"\n}\n",
    );
    sign_addons_with_options(&served, &other_key, &["my-hud".into()], &SignOptions::default())
        .await
        .unwrap();
    app::refresh(&shared, &api).await.unwrap();
    let untrusted_row = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "my-hud")
        .unwrap();
    assert_eq!(untrusted_row.status, "Not trusted");

    let (reopened, err) = App::open(settings_path);
    assert!(err.is_none(), "{err:?}");
    assert_eq!(reopened.settings.addon("my-hud").unwrap().version, "2.0.0");
    assert_eq!(reopened.settings.addon("my-hud").unwrap().release, Some(2));
    assert!(reopened.settings.addon("core-lib").unwrap().disabled);
}

#[tokio::test]
async fn https_custom_ca_addon_install_and_client_self_update() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    let certs = tmp.path().join("certs");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::create_dir_all(&certs).unwrap();

    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Addon Manager Test CA");
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem_path = certs.join("ca.pem");
    std::fs::write(&ca_pem_path, ca_cert.pem()).unwrap();

    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
    server_params.distinguished_name = rcgen::DistinguishedName::new();
    server_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "127.0.0.1");
    server_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();
    let cert_path = certs.join("server.pem");
    let key_path = certs.join("server.key");
    std::fs::write(&cert_path, server_cert.pem()).unwrap();
    std::fs::write(&key_path, server_key.serialize_pem()).unwrap();

    let pub_key = SigningKey::from_bytes(&[55u8; 32]);
    std::fs::write(
        served.join("secure.zip"),
        make_zip(&[("SecureAddon/main.lua", "return { name='Secure' }")]),
    )
    .unwrap();
    write_file(
        served.join("secure.kdl"),
        "id \"secure\"\nname \"Secure\"\nversion \"1.0.0\"\npath \"SecureAddon\"\n",
    );
    sign_addons_with_options(
        &served,
        &pub_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();

    let target = addon_shared::current_target();
    let client_dir = served.join(CLIENT_DIR);
    std::fs::create_dir_all(&client_dir).unwrap();
    let new_binary = crate::self_update::minimal_valid_binary(&target, b"NEW-HTTPS-CLIENT-BINARY");
    std::fs::write(client_dir.join("add-on-me-new"), &new_binary).unwrap();
    write_file(
        client_dir.join(CLIENT_RELEASE_FILE),
        &format!("version \"9.9.0\"\nrelease 1\nnotes \"HTTPS release\"\ntarget \"{target}\" \"add-on-me-new\"\n"),
    );
    let client_key = SigningKey::from_bytes(&[56u8; 32]);
    sign_client_release_with_options(
        &served,
        &client_key,
        &SignOptions {
            bump: true,
            dedicated_client_key: true,
            expires_at: Some("2099-01-01T00:00:00Z".into()),
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let tls = load_tls(&cert_path, &key_path).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with(
        listener,
        served,
        Transport::Https(tls),
        Limits::default(),
        handle,
    ));
    let https_url = format!("https://{addr}");

    let untrusted_api = Api::new().unwrap();
    assert!(untrusted_api.publisher_key(&https_url).await.is_err());

    let api = Api::with_certificate(Some(&ca_pem_path)).unwrap();
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, false);

    app::add_source(&shared, &api, "HTTPS Server", &https_url, "")
        .await
        .unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &https_url, "secure").await.unwrap();
    assert!(addons.join("SecureAddon/main.lua").is_file());

    app::configure_self_update(&shared, &api, &https_url, "").await.unwrap();
    let check_msg = app::check_app_update(&shared, &api).await.unwrap();
    assert!(check_msg.contains("9.9.0"), "{check_msg}");

    let fake_exe = tmp.path().join("bin/add-on-me");
    write_file(fake_exe.clone(), "OLD-BINARY");
    let (replaced, expected_sha, apply_msg) = app::apply_app_update(&shared, &api, fake_exe.clone()).await.unwrap();
    assert!(apply_msg.contains("9.9.0"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_binary);
    crate::self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.write_or_recover().settings.self_update.min_release, 2);

    stop.shutdown();
}

#[tokio::test]
async fn discord_role_gated_server_and_client_lifecycle() {
    use axum::{
        extract::Path as UrlPath,
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };

    let guild_id = "111111111111111111";
    let member_role = "222222222222222222";
    let officer_role = "333333333333333333";
    let user_id = "444444444444444444";

    let roles_state = Arc::new(Mutex::new(vec![member_role.to_string()]));
    let roles_for_mock = roles_state.clone();
    let mock_discord = Router::new()
        .route(
            "/oauth2/token",
            post(|body: String| async move {
                if body.contains("code=test-auth-code") {
                    Json(serde_json::json!({ "access_token": "discord-access-tok" })).into_response()
                } else {
                    StatusCode::BAD_REQUEST.into_response()
                }
            }),
        )
        .route(
            "/users/@me",
            get(move |headers: HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == "Bearer discord-access-tok" {
                    Json(serde_json::json!({ "id": user_id, "username": "raider" })).into_response()
                } else {
                    StatusCode::UNAUTHORIZED.into_response()
                }
            }),
        )
        .route(
            "/guilds/{gid}/members/{uid}",
            get(
                move |UrlPath((gid, uid)): UrlPath<(String, String)>, headers: HeaderMap| {
                    let roles_for_mock = roles_for_mock.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bot secret-bot-tok" || gid != guild_id || uid != user_id {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let roles = roles_for_mock.lock().unwrap().clone();
                        Json(serde_json::json!({ "roles": roles })).into_response()
                    }
                },
            ),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_discord).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    let key = SigningKey::from_bytes(&[71u8; 32]);

    std::fs::write(
        served.join("pub-addon.zip"),
        make_zip(&[("PubAddon/main.lua", "return { name = 'Pub' }")]),
    )
    .unwrap();
    write_file(served.join("pub-addon.kdl"), "name \"Public\"\npath \"PubAddon\"\n");

    std::fs::write(
        served.join("member-addon.zip"),
        make_zip(&[("MemberAddon/main.lua", "return { name = 'Member' }")]),
    )
    .unwrap();
    write_file(
        served.join("member-addon.kdl"),
        &format!("name \"Members\"\npath \"MemberAddon\"\nrequire-roles \"{member_role}\"\n"),
    );

    std::fs::write(
        served.join("officer-addon.zip"),
        make_zip(&[("OfficerAddon/main.lua", "return { name = 'Officer' }")]),
    )
    .unwrap();
    write_file(
        served.join("officer-addon.kdl"),
        &format!("name \"Officers\"\npath \"OfficerAddon\"\nrequire-roles \"{officer_role}\"\n"),
    );

    let bump = SignOptions {
        bump: true,
        ..SignOptions::default()
    };
    sign_addons_with_options(&served, &key, &[], &bump).await.unwrap();

    let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let server_url = format!("http://{server_addr}");
    let auth = Arc::new(
        DiscordAuth::new(DiscordAuthConfig {
            guild_id: guild_id.into(),
            required_roles: vec![],
            require_auth_all: false,
            auth_client_updates: false,
            client_id: "cid-e2e".into(),
            client_secret: "csec-e2e".into(),
            bot_token: "secret-bot-tok".into(),
            session_secret: b"0123456789abcdef0123456789abcdef".to_vec(),
            public_url: server_url.clone(),
            role_cache_ttl: Duration::from_secs(5),
            outage_grace_ttl: Duration::from_secs(30),
            session_ttl: Duration::from_secs(3600),
            discord_api_base: format!("http://{mock_addr}"),
            discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
        })
        .unwrap(),
    );
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with_auth(
        server_listener,
        served,
        Transport::DevHttp,
        Limits::default(),
        handle,
        Some(Arc::clone(&auth)),
    ));

    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();
    app::add_source(&shared, &api, "Guild", &server_url, "").await.unwrap();

    app::refresh(&shared, &api).await.unwrap();
    let ids: Vec<String> = shared.write_or_recover().rows().into_iter().map(|r| r.id).collect();
    assert_eq!(ids, vec!["pub-addon"]);
    assert!(shared
        .write_or_recover()
        .source_auth
        .get(&server_url)
        .is_some_and(|a| a.enabled));

    let (login_id, verifier, auth_url) = app::begin_discord_login(&shared, &api, &server_url).await.unwrap();
    let parsed_auth = reqwest::Url::parse(&auth_url).unwrap();
    let state = parsed_auth
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("authorize URL missing state");
    let cb_res = reqwest::get(format!(
        "{server_url}{}?code=test-auth-code&state={state}",
        addon_shared::AUTH_DISCORD_CALLBACK_PATH
    ))
    .await
    .unwrap();
    assert_eq!(cb_res.status(), reqwest::StatusCode::OK);

    let user = app::poll_discord_login_once(&shared, &api, &server_url, &login_id, &verifier)
        .await
        .unwrap()
        .expect("poll should return signed-in user");
    assert_eq!(user.username, "raider");

    app::refresh(&shared, &api).await.unwrap();
    let rows = shared.write_or_recover().rows();
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert!(ids.contains(&"pub-addon") && ids.contains(&"member-addon"), "{ids:?}");
    assert!(!ids.contains(&"officer-addon"), "officer addon must remain hidden");
    assert!(rows.iter().find(|r| r.id == "member-addon").unwrap().restricted);
    app::install(&shared, &api, &server_url, "member-addon").await.unwrap();
    assert!(addons.join("MemberAddon/main.lua").is_file());

    *roles_state.lock().unwrap() = vec![member_role.to_string(), officer_role.to_string()];
    auth.expire_role_cache_for_test(false);
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "officer-addon").await.unwrap();
    assert!(addons.join("OfficerAddon/main.lua").is_file());

    roles_state.lock().unwrap().clear();
    auth.expire_role_cache_for_test(false);
    app::refresh(&shared, &api).await.unwrap();
    let remote_ids: Vec<String> = shared
        .write_or_recover()
        .remote
        .get(&server_url)
        .unwrap()
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.info.id.clone())
        .collect();
    assert_eq!(remote_ids, vec!["pub-addon"]);

    shared.write_or_recover().sign_out_source(&server_url).unwrap();
    assert!(shared.write_or_recover().credentials.get(&server_url).is_none());

    stop.shutdown();
}

#[tokio::test]
async fn live_data_key_delegation_update_tamper_rollback_and_key_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();

    let main_key = SigningKey::from_bytes(&[81u8; 32]);
    let data_key_1 = SigningKey::from_bytes(&[82u8; 32]);
    let data_key_2 = SigningKey::from_bytes(&[83u8; 32]);

    let data_pub_1 = addon_shared::format_public_key(&data_key_1.verifying_key());
    std::fs::write(
        served.join("prices.zip"),
        make_zip(&[("Prices/main.lua", "return { name = 'Prices', v = 1 }")]),
    )
    .unwrap();
    write_file(
        served.join("prices.kdl"),
        &format!(
            "name \"Prices\"\nversion \"1.0.0\"\npath \"Prices\"\ndata-key \"{data_pub_1}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n}}\n"
        ),
    );
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);

    sign_addons_with_options(
        &served,
        &main_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    sign_data_addons(&served, &data_key_1, &[], false, false).await.unwrap();
    let v1_data_sig = std::fs::read(served.join("prices.data.sig")).unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let url = start_http_server(served.clone()).await;
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();

    app::add_source(&shared, &api, "Market", &url, "").await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &url, "prices").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":100}"#
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().release,
        Some(1)
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(1)
    );

    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":250}"#);
    sign_data_addons(&served, &data_key_1, &[], false, false).await.unwrap();
    let v2_data_sig = std::fs::read(served.join("prices.data.sig")).unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let msg = app::update_all(&shared, &api).await.unwrap();
    assert!(msg.contains("synced 1 file"), "{msg}");
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":250}"#
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().release,
        Some(1)
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(2)
    );

    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":999999}"#);
    assert!(!verify_dir(&served).await.unwrap().all_ok());
    assert!(app::update_all(&shared, &api).await.is_err());
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":250}"#
    );

    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);
    std::fs::write(served.join("prices.data.sig"), &v1_data_sig).unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());
    let err = app::update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("older"), "{err}");
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":250}"#
    );

    let data_pub_2 = addon_shared::format_public_key(&data_key_2.verifying_key());
    std::fs::write(served.join("prices.data.sig"), &v2_data_sig).unwrap();
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":500}"#);
    let kdl_text = std::fs::read_to_string(served.join("prices.kdl")).unwrap();
    std::fs::write(served.join("prices.kdl"), kdl_text.replace(&data_pub_1, &data_pub_2)).unwrap();
    sign_addons_with_options(
        &served,
        &main_key,
        &["prices".into()],
        &SignOptions {
            bump: true,
            version: Some("1.1.0".into()),
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    sign_data_addons(&served, &data_key_2, &[], true, true).await.unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    app::update_all(&shared, &api).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":500}"#
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().release,
        Some(2)
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(3)
    );

    // Opting out of a live-synced file must suppress phantom updates, and re-enabling syncs latest data.
    app::set_file_sync(&shared, &api, &url, "prices", "Prices/prices.json", false)
        .await
        .unwrap();
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":777}"#);
    sign_data_addons(&served, &data_key_2, &[], true, false).await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    let opt_out_row = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "prices")
        .unwrap();
    assert_eq!(
        opt_out_row.status, "Up to date",
        "opted-out live data must not trigger phantom update"
    );
    app::set_file_sync(&shared, &api, &url, "prices", "Prices/prices.json", true)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":777}"#
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(4)
    );
}

#[tokio::test]
async fn multi_source_parallel_preview_and_selective_update_with_unreachable_server() {
    let tmp = tempfile::tempdir().unwrap();
    let served_a = tmp.path().join("served_a");
    let served_b = tmp.path().join("served_b");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served_a).unwrap();
    std::fs::create_dir_all(&served_b).unwrap();

    let key_a = SigningKey::from_bytes(&[91u8; 32]);
    let key_b = SigningKey::from_bytes(&[92u8; 32]);
    let bump = SignOptions {
        bump: true,
        ..SignOptions::default()
    };

    std::fs::write(
        served_a.join("addon-a.zip"),
        make_zip(&[("AddonA/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write_file(
        served_a.join("addon-a.kdl"),
        "name \"Addon A\"\nversion \"1.0\"\npath \"AddonA\"\n",
    );
    sign_addons_with_options(&served_a, &key_a, &[], &bump).await.unwrap();

    std::fs::write(
        served_b.join("addon-b.zip"),
        make_zip(&[("AddonB/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write_file(
        served_b.join("addon-b.kdl"),
        "name \"Addon B\"\nversion \"1.0\"\npath \"AddonB\"\n",
    );
    sign_addons_with_options(&served_b, &key_b, &[], &bump).await.unwrap();

    let url_a = start_http_server(served_a.clone()).await;
    let url_b = start_http_server(served_b.clone()).await;
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();

    app::add_source(&shared, &api, "Server A", &url_a, "").await.unwrap();
    app::add_source(&shared, &api, "Server B", &url_b, "").await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &url_a, "addon-a").await.unwrap();
    app::install(&shared, &api, &url_b, "addon-b").await.unwrap();

    shared
        .write_or_recover()
        .settings
        .sources
        .push(crate::settings::Source {
            name: "Dead Server".into(),
            url: "http://127.0.0.1:9".into(),
            key: None,
            kind: crate::settings::SourceKind::Signed,
            auto_update: false,
        });

    std::fs::write(
        served_a.join("addon-a.zip"),
        make_zip(&[("AddonA/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    sign_addons_with_options(
        &served_a,
        &key_a,
        &["addon-a".into()],
        &SignOptions {
            bump: true,
            version: Some("2.0".into()),
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    std::fs::write(
        served_b.join("addon-b.zip"),
        make_zip(&[("AddonB/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    sign_addons_with_options(
        &served_b,
        &key_b,
        &["addon-b".into()],
        &SignOptions {
            bump: true,
            version: Some("2.0".into()),
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();

    let (pending, warnings) = app::preview_updates(&shared, &api).await.unwrap();
    assert_eq!(warnings.len(), 1, "expected 1 warning for dead server: {warnings:?}");
    let pending_ids: HashSet<String> = pending.into_iter().map(|u| u.id).collect();
    assert_eq!(
        pending_ids,
        ["addon-a", "addon-b"].into_iter().map(String::from).collect()
    );

    let only_a: HashSet<String> = ["addon-a".to_string()].into_iter().collect();
    let _ = app::update_selected(&shared, &api, Some(&only_a)).await;
    assert!(std::fs::read_to_string(addons.join("AddonA/main.lua"))
        .unwrap()
        .contains("v = 2"));
    assert!(std::fs::read_to_string(addons.join("AddonB/main.lua"))
        .unwrap()
        .contains("v = 1"));
}

#[tokio::test]
async fn profile_export_and_import_across_clean_client_with_real_server() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons_1 = tmp.path().join("AddOns1");
    let addons_2 = tmp.path().join("AddOns2");
    std::fs::create_dir_all(&served).unwrap();
    let key = SigningKey::from_bytes(&[95u8; 32]);
    let bump = SignOptions {
        bump: true,
        ..SignOptions::default()
    };

    std::fs::write(
        served.join("core-lib.zip"),
        make_zip(&[("CoreLib/main.lua", "return { name='CoreLib' }")]),
    )
    .unwrap();
    write_file(
        served.join("core-lib.kdl"),
        "name \"Core Lib\"\nversion \"1.0\"\npath \"CoreLib\"\nlibrary #true\n",
    );
    std::fs::write(
        served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { name='MyHud' }")]),
    )
    .unwrap();
    write_file(
        served.join("my-hud.kdl"),
        "name \"My HUD\"\nversion \"1.0\"\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/news.txt\"\n  file \"MyHud/opt.json\"\n}\n",
    );
    write_file(served.join("my-hud/MyHud/news.txt"), "latest news");
    write_file(served.join("my-hud/MyHud/opt.json"), r#"{"opt":true}"#);
    sign_addons_with_options(&served, &key, &[], &bump).await.unwrap();

    let url = start_http_server(served).await;
    let api = Api::new().unwrap();

    let client_1 = new_signed_client(tmp.path().join("client1.kdl"), &addons_1, true);
    app::add_source(&client_1, &api, "My Server", &url, "").await.unwrap();
    app::refresh(&client_1, &api).await.unwrap();
    app::set_file_sync(&client_1, &api, &url, "my-hud", "MyHud/opt.json", false)
        .await
        .unwrap();
    app::install(&client_1, &api, &url, "my-hud").await.unwrap();
    app::set_enabled(&client_1, "core-lib", false).await.unwrap();

    let profile_path = tmp.path().join("exported-profile.kdl");
    client_1.write_or_recover().export_profile(&profile_path).unwrap();

    let client_2 = new_signed_client(tmp.path().join("client2.kdl"), &addons_2, true);
    let preview = app::preview_import_profile(&client_2, profile_path.clone())
        .await
        .unwrap();
    assert!(!preview.has_unpinned_sources, "exported signed source has a pinned key");
    assert!(preview
        .items
        .iter()
        .any(|s| s.contains("Add signed source") && s.contains(&url)));
    assert!(preview.items.iter().any(|s| s.contains("Install addon: my-hud")));
    assert!(
        client_2.write_or_recover().settings.sources.is_empty(),
        "preview must not modify settings"
    );
    std::fs::write(&profile_path, "source \"Evil\" \"https://evil.example.invalid\"\n").unwrap();
    let summary = app::import_reviewed_profile(&client_2, &api, preview).await.unwrap();
    assert!(
        summary.contains("2 addons") || summary.contains("Installed 2"),
        "{summary}"
    );

    assert!(addons_2.join("CoreLib/main.lua").is_file());
    assert!(addons_2.join("MyHud/main.lua").is_file());
    assert_eq!(addons_txt::list(&addons_2).unwrap(), vec!["MyHud"]);
    assert_eq!(
        std::fs::read_to_string(addons_2.join("MyHud/news.txt")).unwrap(),
        "latest news"
    );
    assert!(
        !addons_2.join("MyHud/opt.json").exists(),
        "opt-out synced file must remain skipped"
    );
    {
        let c2 = client_2.write_or_recover();
        assert_eq!(c2.settings.sources.len(), 1);
        assert!(c2.settings.sources[0].key.is_some());
        assert!(c2.settings.addon("core-lib").unwrap().disabled);
        assert_eq!(
            c2.settings.addon("my-hud").unwrap().sync_disabled,
            vec!["MyHud/opt.json"]
        );
    }

    // Uppercase source URL in profile must still match the already-configured source case-insensitively.
    let addons_3 = tmp.path().join("client3_addons");
    let client_3 = new_signed_client(tmp.path().join("client3.kdl"), &addons_3, true);
    app::add_source(&client_3, &api, "Guild", &url, "").await.unwrap();
    let upper_profile = tmp.path().join("upper-profile.kdl");
    let upper_url = url.to_ascii_uppercase();
    write_file(
        upper_profile.clone(),
        &format!("source \"Guild\" url=\"{upper_url}\"\naddon \"core-lib\" source=\"{upper_url}\"\n"),
    );
    let imp3 = app::import_profile(&client_3, &api, upper_profile).await.unwrap();
    assert!(imp3.contains("installed 1 addon"), "{imp3}");
    assert!(addons_3.join("CoreLib/main.lua").is_file());
}

#[tokio::test]
async fn github_releases_signed_self_update_round_trip() {
    use axum::{http::StatusCode, response::Redirect, routing::get, Router};

    let tmp = tempfile::tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let client_dir = staging.join(CLIENT_DIR);
    std::fs::create_dir_all(&client_dir).unwrap();

    let target = addon_shared::current_target();
    let asset_name = addon_shared::github_client_asset_name(&target);
    let new_binary = crate::self_update::minimal_valid_binary(&target, b"NEW-GITHUB-RELEASE-BINARY");
    std::fs::write(client_dir.join(&asset_name), &new_binary).unwrap();
    write_file(
        client_dir.join(CLIENT_RELEASE_FILE),
        &format!(
            "version \"9.9.9\"\nrelease 42\nnotes \"Signed GitHub release\"\ntarget \"{target}\" \"{asset_name}\"\n"
        ),
    );
    let key = SigningKey::from_bytes(&[77u8; 32]);
    let signed = sign_client_release_with_options(
        &staging,
        &key,
        &SignOptions {
            dedicated_client_key: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap()
    .unwrap();
    let manifest_json = serde_json::to_vec_pretty(&signed).unwrap();
    let pub_key_text = format!("{}\n", addon_shared::format_public_key(&key.verifying_key()));

    let mut tampered = signed.clone();
    tampered.notes = "tampered".into();
    let tampered_json = serde_json::to_vec(&tampered).unwrap();

    let manifest_for_srv = manifest_json.clone();
    let pub_for_srv = pub_key_text.clone();
    let bin_for_srv = new_binary.clone();
    let asset_route = format!("/plushie-aa/add-on-me/releases/download/v9.9.9/{asset_name}");
    let asset_target = format!("/assets/{asset_name}");
    let asset_target_redir = asset_target.clone();
    let app_router = Router::new()
        .route(
            "/plushie-aa/add-on-me/releases/latest/download/client.pub",
            get(|| async { Redirect::temporary("/assets/client.pub") }),
        )
        .route(
            "/assets/client.pub",
            get(move || {
                let p = pub_for_srv.clone();
                async move { p }
            }),
        )
        .route(
            "/plushie-aa/add-on-me/releases/latest/download/client-release.json",
            get(|| async { Redirect::temporary("/plushie-aa/add-on-me/releases/download/v9.9.9/client-release.json") }),
        )
        .route(
            "/plushie-aa/add-on-me/releases/download/v9.9.9/client-release.json",
            get(|| async { Redirect::temporary("/assets/client-release.json") }),
        )
        .route(
            "/assets/client-release.json",
            get(move || {
                let m = manifest_for_srv.clone();
                async move { m }
            }),
        )
        .route(
            &asset_route,
            get(move || {
                let dest = asset_target_redir.clone();
                async move { Redirect::temporary(&dest) }
            }),
        )
        .route(
            &asset_target,
            get(move || {
                let b = bin_for_srv.clone();
                async move { b }
            }),
        )
        .route(
            "/plushie-aa/tampered/releases/latest/download/client-release.json",
            get(move || {
                let t = tampered_json.clone();
                async move { t }
            }),
        )
        .route(
            "/plushie-aa/evil-redir/releases/latest/download/client-release.json",
            get(|| async { Redirect::temporary("https://evil.example.invalid/client-release.json") }),
        )
        .route(
            "/plushie-aa/empty/releases/latest/download/client-release.json",
            get(|| async { StatusCode::NOT_FOUND }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app_router).await.unwrap();
    });
    let mock_gh = format!("http://{addr}");

    let addons = tmp.path().join("AddOns");
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, false);
    shared.write_or_recover().github_web_url = mock_gh;
    let api = Api::new().unwrap();

    let saved_msg = app::configure_self_update(
        &shared,
        &api,
        "https://github.com/plushie-aa/add-on-me/releases/latest",
        "",
    )
    .await
    .unwrap();
    assert!(
        saved_msg.contains("https://github.com/plushie-aa/add-on-me"),
        "{saved_msg}"
    );
    assert_eq!(
        shared.write_or_recover().settings.self_update.url.as_deref(),
        Some("https://github.com/plushie-aa/add-on-me")
    );
    assert_eq!(
        shared.write_or_recover().settings.self_update.key.as_deref(),
        Some(pub_key_text.trim())
    );

    let check_msg = app::check_app_update(&shared, &api).await.unwrap();
    assert!(check_msg.contains("v9.9.9"), "{check_msg}");
    assert_eq!(
        shared.write_or_recover().available_app_update.as_ref().unwrap().notes,
        "Signed GitHub release"
    );

    let exe_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&exe_dir).unwrap();
    let exe_path = exe_dir.join(&asset_name);
    std::fs::write(&exe_path, b"OLD-CLIENT-BINARY").unwrap();
    let (replaced, expected_sha, apply_msg) = app::apply_app_update(&shared, &api, exe_path.clone()).await.unwrap();
    assert!(apply_msg.contains("v9.9.9"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_binary);
    crate::self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.write_or_recover().settings.self_update.min_release, 42);

    shared.write_or_recover().settings.self_update.url = Some("https://github.com/plushie-aa/tampered".into());
    let err = app::check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("signature") || err.contains("refused"), "{err}");

    shared.write_or_recover().settings.self_update.url = Some("https://github.com/plushie-aa/evil-redir".into());
    let err = app::check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("off-origin"), "{err}");

    shared.write_or_recover().settings.self_update.url = Some("https://github.com/plushie-aa/empty".into());
    let msg = app::check_app_update(&shared, &api).await.unwrap();
    assert!(msg.contains("up to date"), "{msg}");
}

#[tokio::test]
async fn per_server_publishing_author_keys_collaborators_and_moderator_review_lifecycle() {
    use addon_server::{
        serve_with_options, DiscordAuth, DiscordAuthConfig, Limits, PublishConfig, PublishService, Transport,
    };
    use axum::{
        extract::Path as UrlPath,
        http::{header, HeaderMap, StatusCode},
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };

    let guild_id = "111111111111111111";
    let reviewer_role = "999999999999999999";
    let alice_id = "222222222222222222";
    let bob_id = "333333333333333333";
    let mod_id = "444444444444444444";

    let mock_discord = Router::new()
        .route(
            "/oauth2/token",
            post(|body: String| async move {
                let tok = if body.contains("code=code-alice") {
                    "tok-alice"
                } else if body.contains("code=code-bob") {
                    "tok-bob"
                } else if body.contains("code=code-mod") {
                    "tok-mod"
                } else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                Json(serde_json::json!({ "access_token": tok, "token_type": "Bearer" })).into_response()
            }),
        )
        .route(
            "/users/@me",
            get(move |headers: HeaderMap| async move {
                match headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
                    Some("Bearer tok-alice") => {
                        Json(serde_json::json!({ "id": alice_id, "username": "alice" })).into_response()
                    }
                    Some("Bearer tok-bob") => {
                        Json(serde_json::json!({ "id": bob_id, "username": "bob" })).into_response()
                    }
                    Some("Bearer tok-mod") => {
                        Json(serde_json::json!({ "id": mod_id, "username": "moderator" })).into_response()
                    }
                    _ => StatusCode::UNAUTHORIZED.into_response(),
                }
            }),
        )
        .route(
            "/guilds/{gid}/members/{uid}",
            get(
                move |UrlPath((gid, uid)): UrlPath<(String, String)>, headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bot pub-bot-tok" || gid != guild_id {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let roles: Vec<&str> = match uid.as_str() {
                        u if u == mod_id => vec![reviewer_role],
                        u if u == alice_id || u == bob_id => vec![],
                        _ => return StatusCode::NOT_FOUND.into_response(),
                    };
                    Json(serde_json::json!({ "roles": roles })).into_response()
                },
            ),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_discord).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    std::fs::create_dir_all(&served).unwrap();
    let server_key = SigningKey::from_bytes(&[83u8; 32]);
    std::fs::write(
        served.join(addon_server::PUBLISHER_KEY_FILE),
        format!("{}\n", addon_shared::format_public_key(&server_key.verifying_key())),
    )
    .unwrap();

    let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_listener.local_addr().unwrap();
    let server_url = format!("http://{server_addr}");

    let auth = Arc::new(
        DiscordAuth::new(DiscordAuthConfig {
            guild_id: guild_id.into(),
            required_roles: vec![],
            require_auth_all: false,
            auth_client_updates: false,
            client_id: "cid-pub".into(),
            client_secret: "csec-pub".into(),
            bot_token: "pub-bot-tok".into(),
            session_secret: b"abcdef0123456789abcdef0123456789".to_vec(),
            public_url: server_url.clone(),
            role_cache_ttl: Duration::from_secs(60),
            outage_grace_ttl: Duration::from_secs(300),
            session_ttl: Duration::from_secs(3600),
            discord_api_base: format!("http://{mock_addr}"),
            discord_authorize_base: "https://discord.com/oauth2/authorize".into(),
        })
        .unwrap(),
    );
    let publish = Arc::new(
        PublishService::new(PublishConfig {
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec![reviewer_role.into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: served.join(".publish"),
        })
        .unwrap(),
    );
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with_options(
        server_listener,
        served.clone(),
        Transport::DevHttp,
        Limits::default(),
        handle,
        Some(auth),
        Some(publish),
    ));

    let api = Api::new().unwrap();

    async fn sign_in_client(
        dir: &std::path::Path,
        label: &str,
        server_url: &str,
        api: &Api,
        code: &str,
    ) -> app::Shared {
        let client_dir = dir.join(label);
        let addons_dir = client_dir.join("AddOns");
        std::fs::create_dir_all(&addons_dir).unwrap();
        let shared = new_signed_client(client_dir.join("settings.kdl"), &addons_dir, true);
        app::add_source(&shared, api, "Guild", server_url, "").await.unwrap();
        app::refresh(&shared, api).await.unwrap();
        let (login_id, verifier, auth_url) = app::begin_discord_login(&shared, api, server_url).await.unwrap();
        let state = reqwest::Url::parse(&auth_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let cb = reqwest::get(format!(
            "{server_url}{}?code={code}&state={state}",
            addon_shared::AUTH_DISCORD_CALLBACK_PATH
        ))
        .await
        .unwrap();
        assert_eq!(cb.status(), reqwest::StatusCode::OK);
        let user = app::poll_discord_login_once(&shared, api, server_url, &login_id, &verifier)
            .await
            .unwrap()
            .expect("Discord login must complete");
        assert!(!user.id.is_empty());
        shared
    }

    let alice = sign_in_client(tmp.path(), "alice", &server_url, &api, "code-alice").await;
    let bob = sign_in_client(tmp.path(), "bob", &server_url, &api, "code-bob").await;
    let moderator = sign_in_client(tmp.path(), "mod", &server_url, &api, "code-mod").await;

    let zip_v1 = tmp.path().join("cool-v1.zip");
    std::fs::write(
        &zip_v1,
        make_zip(&[(
            "CoolAddon/main.lua",
            "return { name = 'Cool Addon', version = '1.0.0', author = 'alice', OnLoad = function() end }",
        )]),
    )
    .unwrap();
    let draft_v1 = app::publish::PublishDraft {
        id: "cool-addon".into(),
        name: "Cool Addon".into(),
        version: "1.0.0".into(),
        path: "CoolAddon".into(),
        description: "First version".into(),
        author: "alice".into(),
        tags: vec!["ui".into()],
        notes: "Initial release".into(),
        zip_path: zip_v1.display().to_string(),
        ..Default::default()
    };
    let sub_resp = app::publish::submit_addon(&alice, &api, &server_url, draft_v1)
        .await
        .unwrap();
    assert_eq!(sub_resp.status, "pending_review");
    let submission_id = sub_resp.submission_id.expect("pending submission id");
    assert!(
        alice
            .write_or_recover()
            .credentials
            .get_author_key(&server_url)
            .is_some(),
        "local author Ed25519 key must be saved in CredentialStore"
    );

    app::refresh(&alice, &api).await.unwrap();
    assert!(alice.write_or_recover().rows().is_empty());

    assert!(
        app::publish::review_submission(&alice, &api, &server_url, &submission_id, true, "self")
            .await
            .is_err()
    );

    let mod_status = app::publish::fetch_publish_status(&moderator, &api, &server_url)
        .await
        .unwrap();
    assert!(mod_status.is_reviewer);
    assert_eq!(mod_status.pending_reviews.len(), 1);
    assert_eq!(mod_status.pending_reviews[0].submission_id, submission_id);

    // Improvement #1: reviewer code inspection endpoints (non-reviewer rejected, moderator gets file previews + zip).
    let alice_tok = alice.write_or_recover().credentials.get(&server_url).unwrap();
    let mod_tok = moderator.write_or_recover().credentials.get(&server_url).unwrap();
    assert!(
        api.publish_inspect_submission_files(&server_url, &alice_tok, true, &submission_id)
            .await
            .is_err(),
        "non-reviewer must not inspect pending submissions"
    );
    let inspected = api
        .publish_inspect_submission_files(&server_url, &mod_tok, true, &submission_id)
        .await
        .unwrap();
    assert_eq!(inspected.addon_id, "cool-addon");
    assert_eq!(inspected.files.len(), 1);
    assert_eq!(inspected.files[0].path, "CoolAddon/main.lua");
    assert!(inspected.files[0]
        .preview
        .as_deref()
        .unwrap_or("")
        .contains("Cool Addon"));
    let staged_zip_bytes = api
        .publish_download_submission_zip(&server_url, &mod_tok, true, &submission_id)
        .await
        .unwrap();
    assert_eq!(staged_zip_bytes, std::fs::read(&zip_v1).unwrap());
    let offline_zip = tmp.path().join("cool-addon-v1.0.0.zip");
    let dl_msg = app::publish::download_submission_zip(&moderator, &api, &server_url, &submission_id, &offline_zip)
        .await
        .unwrap();
    assert!(dl_msg.contains("Saved submission zip"), "{dl_msg}");
    assert_eq!(std::fs::read(&offline_zip).unwrap(), staged_zip_bytes);

    let approve_msg = app::publish::review_submission(&moderator, &api, &server_url, &submission_id, true, "LGTM")
        .await
        .unwrap();
    assert!(approve_msg.contains("release 1"), "{approve_msg}");

    // S2: Operator-managed KDL policy (`warning`) must survive author update publishes.
    {
        let kdl_path = served.join("cool-addon.kdl");
        let mut kdl_text = std::fs::read_to_string(&kdl_path).unwrap();
        kdl_text.push_str("warning \"Operator security notice\"\n");
        std::fs::write(&kdl_path, kdl_text).unwrap();
    }

    app::refresh(&bob, &api).await.unwrap();
    let bob_rows = bob.write_or_recover().rows();
    assert_eq!(bob_rows.len(), 1);
    assert_eq!(bob_rows[0].id, "cool-addon");
    assert_eq!(bob_rows[0].version, "1.0.0");

    let zip_v2 = tmp.path().join("cool-v2.zip");
    std::fs::write(
        &zip_v2,
        make_zip(&[(
            "CoolAddon/main.lua",
            "return { name = 'Cool Addon', version = '1.1.0', author = 'alice', OnLoad = function() end }",
        )]),
    )
    .unwrap();
    let draft_v2 = app::publish::PublishDraft {
        id: "cool-addon".into(),
        name: "Cool Addon".into(),
        version: "1.1.0".into(),
        path: "CoolAddon".into(),
        description: "Updated by Bob".into(),
        author: "alice".into(),
        tags: vec!["ui".into()],
        zip_path: zip_v2.display().to_string(),
        ..Default::default()
    };
    let err = app::publish::submit_addon(&bob, &api, &server_url, draft_v2.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("collaborator"), "{err}");

    let req_msg = app::publish::request_collaborator(&alice, &api, &server_url, "cool-addon", bob_id, "bob")
        .await
        .unwrap();
    assert!(req_msg.contains("awaiting moderator approval"), "{req_msg}");

    assert!(app::publish::submit_addon(&bob, &api, &server_url, draft_v2.clone())
        .await
        .is_err());

    let mod_status = app::publish::fetch_publish_status(&moderator, &api, &server_url)
        .await
        .unwrap();
    assert_eq!(mod_status.pending_collaborator_reviews.len(), 1);
    let req_id = mod_status.pending_collaborator_reviews[0].request_id.clone();
    app::publish::review_collaborator(&moderator, &api, &server_url, &req_id, true, "trusted")
        .await
        .unwrap();

    let update_resp = app::publish::submit_addon(&bob, &api, &server_url, draft_v2)
        .await
        .unwrap();
    assert_eq!(update_resp.status, "published");
    assert_eq!(update_resp.release, Some(2));
    // Verify operator-managed KDL directive survived Bob's update publish.
    let updated_kdl = std::fs::read_to_string(served.join("cool-addon.kdl")).unwrap();
    assert!(
        updated_kdl.contains("warning \"Operator security notice\""),
        "operator warning must survive update publish: {updated_kdl}"
    );

    app::refresh(&alice, &api).await.unwrap();
    let install_msg = app::install(&alice, &api, &server_url, "cool-addon").await.unwrap();
    assert!(install_msg.contains("1.1.0"), "{install_msg}");

    // Improvement #2: history, rollback (monotonic release 3), ownership transfer, and unpublish.
    let hist = api
        .publish_addon_history(&server_url, &alice_tok, true, "cool-addon")
        .await
        .unwrap();
    assert_eq!(hist.current_release, 2);
    assert_eq!(hist.history.len(), 1);
    assert_eq!(hist.history[0].release, 1);
    assert_eq!(hist.history[0].version, "1.0.0");

    let rb_resp = api
        .publish_rollback_addon(
            &server_url,
            &mod_tok,
            true,
            &addon_shared::publish::RollbackAddonRequest {
                addon_id: "cool-addon".into(),
                target_release: 1,
                reason: "revert regression".into(),
                timestamp: 0,
                signature: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(rb_resp.status, "rolled_back");
    assert_eq!(rb_resp.release, Some(3));

    app::publish::remove_collaborator(&alice, &api, &server_url, "cool-addon", bob_id)
        .await
        .unwrap();
    let draft_v3 = app::publish::PublishDraft {
        id: "cool-addon".into(),
        name: "Cool Addon".into(),
        version: "1.2.0".into(),
        path: "CoolAddon".into(),
        zip_path: zip_v2.display().to_string(),
        ..Default::default()
    };
    assert!(app::publish::submit_addon(&bob, &api, &server_url, draft_v3)
        .await
        .is_err());

    let xfer = api
        .publish_transfer_owner(
            &server_url,
            &mod_tok,
            true,
            &addon_shared::publish::TransferOwnerRequest {
                addon_id: "cool-addon".into(),
                new_owner_id: bob_id.into(),
                timestamp: 0,
                signature: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(xfer.status, "transferred");

    let unpub = api
        .publish_unpublish_addon(
            &server_url,
            &mod_tok,
            true,
            &addon_shared::publish::UnpublishAddonRequest {
                addon_id: "cool-addon".into(),
                reason: "cleanup".into(),
                timestamp: 0,
                signature: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(unpub.status, "unpublished");
    assert!(!served.join("cool-addon.zip").exists());

    // Improvement #3: verify append-only JSONL audit log recorded the lifecycle.
    let audit_raw = std::fs::read_to_string(served.join(".publish/audit.jsonl")).unwrap();
    let actions: Vec<String> = audit_raw
        .lines()
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).expect("valid audit JSON line");
            v["action"].as_str().unwrap().to_string()
        })
        .collect();
    for expected in [
        "key_register",
        "submit_queued",
        "submission_inspected",
        "submission_downloaded",
        "review_submission_approved",
        "collab_requested",
        "review_collab_approved",
        "submit_published",
        "addon_rolled_back",
        "collab_removed",
        "addon_transferred",
        "addon_unpublished",
    ] {
        assert!(
            actions.iter().any(|a| a == expected),
            "missing audit action {expected:?} in {actions:?}"
        );
    }

    stop.shutdown();
}

#[tokio::test]
async fn local_dev_auth_publishing_without_discord() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons_dir = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::create_dir_all(&addons_dir).unwrap();

    let server_key = SigningKey::from_bytes(&[77u8; 32]);
    std::fs::write(
        served.join(addon_server::PUBLISHER_KEY_FILE),
        format!("{}\n", addon_shared::format_public_key(&server_key.verifying_key())),
    )
    .unwrap();

    let reviewer_role = "999000000000000001";
    let auth = Arc::new(
        addon_server::DiscordAuth::new_dev(
            addon_shared::AuthUser {
                id: "100000000000000001".into(),
                username: "dev-local".into(),
            },
            vec![reviewer_role.into()],
        )
        .unwrap(),
    );
    let publish = Arc::new(
        addon_server::PublishService::new(addon_server::PublishConfig {
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec![reviewer_role.into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: served.join(".publish"),
        })
        .unwrap(),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = axum_server::Handle::new();
    let stop_srv = stop.clone();
    let served_verify = served.clone();
    tokio::spawn(async move {
        addon_server::serve_with_options(
            listener,
            served,
            addon_server::Transport::DevHttp,
            addon_server::Limits::default(),
            stop_srv,
            Some(auth),
            Some(publish),
        )
        .await
        .unwrap();
    });
    let server_url = format!("http://{addr}");

    let (mut app_state, _) = App::open(tmp.path().join("settings.kdl"));
    app_state.settings.allow_http = true;
    app_state.settings.default_install_dir = Some(addons_dir.clone());
    app_state.cam_managed_path = None;
    let shared = Arc::new(std::sync::RwLock::new(app_state));
    let api = Api::new().unwrap();

    app::add_source(&shared, &api, "Local Dev", &server_url, "")
        .await
        .unwrap();
    app::refresh(&shared, &api).await.unwrap();

    // No Discord sign-in or stored bearer token — dev auth session is active automatically.
    {
        let app_guard = shared.write_or_recover();
        assert!(app_guard.credentials.get(&server_url).is_none());
        assert!(app::publish::is_dev_auth_session(&app_guard, &server_url));
    }

    // Link author key, submit a new addon zip, approve it in the Review Queue, and install it.
    app::publish::link_author_key(&shared, &api, &server_url, false)
        .await
        .unwrap();

    let draft_zip = tmp.path().join("LocalDevAddon.zip");
    std::fs::write(
        &draft_zip,
        make_zip(&[(
            "LocalDevAddon/main.lua",
            "return { name = 'Local Dev Addon', version = '1.0.0', OnLoad = function() end }",
        )]),
    )
    .unwrap();
    let sub = app::publish::submit_addon(
        &shared,
        &api,
        &server_url,
        app::publish::PublishDraft {
            id: "local-dev-addon".into(),
            name: "Local Dev Addon".into(),
            version: "1.0.0".into(),
            path: "LocalDevAddon".into(),
            zip_path: draft_zip.display().to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(sub.status, "pending_review");
    let sub_id = sub.submission_id.unwrap();

    // `verify_dir_with_publish` must pass while a pending submission zip is staged.
    let verify_pending = addon_server::verify_dir_with_publish(&served_verify, Some(&served_verify.join(".publish")))
        .await
        .unwrap();
    assert!(
        verify_pending.all_ok(),
        "verify must accept staged pending submission: {verify_pending:?}"
    );

    let st = app::publish::fetch_publish_status(&shared, &api, &server_url)
        .await
        .unwrap();
    assert!(st.is_reviewer);
    assert_eq!(st.pending_reviews.len(), 1);

    app::publish::review_submission(&shared, &api, &server_url, &sub_id, true, "lgtm")
        .await
        .unwrap();

    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "local-dev-addon")
        .await
        .unwrap();
    assert!(addons_dir.join("LocalDevAddon/main.lua").is_file());

    // Now publish directly from an unzipped addon folder (auto-zipped + metadata auto-populated,
    // including a bare Lua table file like away.lua, addon.kdl tags/repo, and icon.png).
    let folder_addon = tmp.path().join("Notify");
    std::fs::create_dir_all(folder_addon.join(".git")).unwrap();
    std::fs::create_dir_all(folder_addon.join(".data")).unwrap();
    std::fs::write(folder_addon.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(folder_addon.join(".data/user.lua"), b"broken lua ignored").unwrap();
    std::fs::write(
        folder_addon.join("main.lua"),
        b"return { name = 'Notify', author = 'Plushie', version = '2.0.0', desc = 'Away alerts', OnLoad = function() end }",
    )
    .unwrap();
    std::fs::write(folder_addon.join("away.lua"), b"{ enabled = true, msg = 'AFK' }").unwrap();
    std::fs::write(
        folder_addon.join("addon.kdl"),
        b"tags \"chat\" \"qol\"\nkeywords \"afk\" \"alert\"\ndependencies \"local-dev-addon\"\nlibrary #true\nkofi \"plushie\"\nrepo \"plushie-aa/notify\"\nbranch \"main\"\n",
    )
    .unwrap();
    let tiny_png: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
    ];
    std::fs::write(folder_addon.join("icon.png"), tiny_png).unwrap();

    let inspected = app::publish::inspect_draft_source(&folder_addon).unwrap();
    assert!(inspected.is_folder);
    assert_eq!(inspected.suggested_id, "notify");
    assert_eq!(inspected.icon_path, folder_addon.join("icon.png").to_string_lossy());

    // Submit with blank text fields so submit_addon populates them from metadata and zips the folder.
    let folder_sub = app::publish::submit_addon(
        &shared,
        &api,
        &server_url,
        app::publish::PublishDraft {
            zip_path: format!("\"{}\"", folder_addon.display()),
            icon_path: inspected.icon_path.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(folder_sub.status, "pending_review");
    let folder_sub_id = folder_sub.submission_id.unwrap();
    app::publish::review_submission(&shared, &api, &server_url, &folder_sub_id, true, "approved")
        .await
        .unwrap();

    app::refresh(&shared, &api).await.unwrap();
    {
        let app_guard = shared.write_or_recover();
        let entry = &app_guard
            .remote
            .get(&server_url)
            .unwrap()
            .as_ref()
            .unwrap()
            .iter()
            .find(|r| r.info.id == "notify")
            .expect("published folder addon in catalog")
            .info;
        assert_eq!(entry.name, "Notify");
        assert_eq!(entry.version, "2.0.0");
        assert_eq!(entry.author, "Plushie");
        assert_eq!(entry.description, "Away alerts");
        assert_eq!(entry.repo, "plushie-aa/notify");
        assert_eq!(entry.branch, "main");
        assert_eq!(entry.tags, vec!["chat".to_string(), "qol".to_string()]);
        assert!(entry.icon.is_some(), "expected auto-detected icon to be uploaded");
    }
    app::install(&shared, &api, &server_url, "notify").await.unwrap();
    assert!(addons_dir.join("Notify/main.lua").is_file());
    assert!(addons_dir.join("Notify/away.lua").is_file());

    // Add a static synced file (`motd.txt` -> auto-prefixed `Notify/motd.txt`) and a live data file
    // (`.data/prices.json` -> `Notify/.data/prices.json`), then verify clients auto-sync both.
    let motd_file = tmp.path().join("motd.txt");
    std::fs::write(&motd_file, b"Hello from server sync!").unwrap();
    let prices_file = tmp.path().join("prices.json");
    std::fs::write(&prices_file, br#"{"gold":100}"#).unwrap();
    let bad_lua = tmp.path().join("script.lua");
    std::fs::write(&bad_lua, b"return { run = function() os.execute('calc') end }").unwrap();

    let upsert = |file: &std::path::Path, target: &'static str, live: bool| {
        let shared = shared.clone();
        let api = api.clone();
        let server_url = server_url.clone();
        let path_str = file.display().to_string();
        async move {
            app::publish::upsert_sync_file(
                &shared,
                &api,
                &app::publish::SyncFileUpsertInput {
                    source_url: &server_url,
                    addon_id: "notify",
                    addon_folder: "Notify",
                    local_file_path: &path_str,
                    target_input: target,
                    live,
                },
            )
            .await
        }
    };

    // Live synced files must refuse executable Lua (functions/calls/statements) and `main.lua`,
    // while native binaries like .exe must be refused even on non-live synced files.
    assert!(upsert(&bad_lua, "script.lua", true).await.is_err());
    let pure_lua = tmp.path().join("live_away.lua");
    std::fs::write(&pure_lua, b"{ enabled = true, threshold = -5, msg = 'AFK' }").unwrap();
    assert!(upsert(&pure_lua, "main.lua", true).await.is_err());
    // Pure data-literal `.lua` tables (like `away.lua` / `live_away.lua`) ARE accepted as live files.
    upsert(&pure_lua, "live_away.lua", true).await.unwrap();
    let bad_exe = tmp.path().join("helper.exe");
    std::fs::write(&bad_exe, b"MZfake").unwrap();
    assert!(upsert(&bad_exe, "helper.exe", false).await.is_err());

    // `./notify/Motd.txt` normalizes without duplicating `Notify/`, and updating it to `motd.txt`
    // (case-only rename) keeps the file intact.
    upsert(&motd_file, "./notify/Motd.txt", false).await.unwrap();
    upsert(&motd_file, "motd.txt", false).await.unwrap();
    upsert(&prices_file, ".data/prices.json", true).await.unwrap();

    let st_after_sync = app::publish::fetch_publish_status(&shared, &api, &server_url)
        .await
        .unwrap();
    let notify_summary = st_after_sync
        .my_addons
        .iter()
        .find(|a| a.id == "notify")
        .expect("notify in my_addons");
    assert_eq!(notify_summary.author, "Plushie");
    assert_eq!(notify_summary.keywords, vec!["afk".to_string(), "alert".to_string()]);
    assert_eq!(notify_summary.dependencies, vec!["local-dev-addon".to_string()]);
    assert!(notify_summary.library);
    assert_eq!(notify_summary.kofi, "plushie");
    assert_eq!(notify_summary.sync_files.len(), 3);
    assert!(notify_summary
        .sync_files
        .iter()
        .any(|f| f.target == "Notify/motd.txt" && !f.live));
    assert!(notify_summary
        .sync_files
        .iter()
        .any(|f| f.target == "Notify/.data/prices.json" && f.live));
    assert!(notify_summary
        .sync_files
        .iter()
        .any(|f| f.target == "Notify/live_away.lua" && f.live));

    // Pushing an update zip that collides with an existing synced file (`Notify/motd.txt`) must be rejected.
    let colliding_zip = tmp.path().join("notify-colliding.zip");
    std::fs::write(
        &colliding_zip,
        make_zip(&[
            (
                "Notify/main.lua",
                "return { name = 'Notify', author = 'Plushie', version = '2.0.1', OnLoad = function() end }",
            ),
            ("Notify/motd.txt", "collides with synced file"),
        ]),
    )
    .unwrap();
    assert!(app::publish::submit_addon(
        &shared,
        &api,
        &server_url,
        app::publish::PublishDraft {
            id: "notify".into(),
            name: "Notify".into(),
            version: "2.0.1".into(),
            path: "Notify".into(),
            zip_path: colliding_zip.display().to_string(),
            ..Default::default()
        },
    )
    .await
    .is_err());
    let rel_before_live_update = notify_summary.release;

    // Update the live file contents — main addon release must NOT bump, only live data signature updates.
    std::fs::write(&prices_file, br#"{"gold":250}"#).unwrap();
    upsert(&prices_file, "Notify/.data/prices.json", true).await.unwrap();
    let st_after_live = app::publish::fetch_publish_status(&shared, &api, &server_url)
        .await
        .unwrap();
    let rel_after_live_update = st_after_live
        .my_addons
        .iter()
        .find(|a| a.id == "notify")
        .unwrap()
        .release;
    assert_eq!(rel_after_live_update, rel_before_live_update);

    // Client installs/updates and auto-syncs both files from the server.
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "notify").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("Notify/motd.txt")).unwrap(),
        "Hello from server sync!"
    );
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("Notify/.data/prices.json")).unwrap(),
        r#"{"gold":250}"#
    );
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("Notify/live_away.lua")).unwrap(),
        "{ enabled = true, threshold = -5, msg = 'AFK' }"
    );

    // Remove the static synced file and live_away.lua and verify the catalog & signatures remain clean.
    app::publish::remove_sync_file(&shared, &api, &server_url, "notify", "Notify/motd.txt")
        .await
        .unwrap();
    app::publish::remove_sync_file(&shared, &api, &server_url, "notify", "Notify/live_away.lua")
        .await
        .unwrap();
    let st_after_rm = app::publish::fetch_publish_status(&shared, &api, &server_url)
        .await
        .unwrap();
    let remaining = &st_after_rm
        .my_addons
        .iter()
        .find(|a| a.id == "notify")
        .unwrap()
        .sync_files;
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].target, "Notify/.data/prices.json");

    let pub_dir = served_verify.join(".publish");
    let verify = addon_server::verify_dir_with_publish(&served_verify, Some(&pub_dir))
        .await
        .unwrap();
    assert!(verify.all_ok(), "catalog + publish verify must pass: {verify:?}");

    // Removing the final live file must preserve `min-data-release` so re-adding a live file
    // continues monotonically instead of resetting `data_release` back to 1.
    let before_remove_data_rel = addon_server::read_addon(&served_verify, "notify")
        .await
        .unwrap()
        .unwrap()
        .data_release
        .unwrap();
    assert!(before_remove_data_rel >= 2);
    app::publish::remove_sync_file(&shared, &api, &server_url, "notify", "Notify/.data/prices.json")
        .await
        .unwrap();
    // Client update with live file removed must preserve its local `data_release` high-water mark.
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "notify").await.unwrap();
    assert_eq!(
        shared.write_or_recover().settings.addon("notify").unwrap().data_release,
        Some(before_remove_data_rel)
    );
    // Re-add the live file: server must advance past `before_remove_data_rel` (not restart at 1).
    upsert(&prices_file, ".data/prices.json", true).await.unwrap();
    let after_readd_data_rel = addon_server::read_addon(&served_verify, "notify")
        .await
        .unwrap()
        .unwrap()
        .data_release
        .unwrap();
    assert!(
        after_readd_data_rel > before_remove_data_rel,
        "expected monotonic data_release > {before_remove_data_rel}, got {after_readd_data_rel}"
    );
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "notify").await.unwrap();
    assert_eq!(
        shared.write_or_recover().settings.addon("notify").unwrap().data_release,
        Some(after_readd_data_rel)
    );

    // Public `/files/` responses must send `Cache-Control: no-store` so proxies never serve stale live bytes.
    let file_resp = reqwest::Client::new()
        .get(format!("{server_url}/api/addons/notify/files/Notify/.data/prices.json"))
        .send()
        .await
        .unwrap();
    assert_eq!(file_resp.status(), reqwest::StatusCode::OK);
    let cc = file_resp
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cc.contains("no-store"), "expected no-store Cache-Control, got {cc:?}");

    // External `data-key` guard: pinning a different external `data-key` on `notify` must block
    // BOTH flipping `live: true -> false` AND removing the sole live file via Publish Studio.
    let external_dk = SigningKey::from_bytes(&[99u8; 32]);
    let external_dk_pub = addon_shared::format_public_key(&external_dk.verifying_key());
    let kdl_path = served_verify.join("notify.kdl");
    let orig_kdl = std::fs::read_to_string(&kdl_path).unwrap();
    let patched_kdl = addon_shared::config::set_kdl_top_level_node(
        &orig_kdl,
        "data-key",
        &format!("data-key {}", addon_shared::kdl_quote(&external_dk_pub)),
    );
    std::fs::write(&kdl_path, &patched_kdl).unwrap();

    // Flipping `live: true -> false` must be rejected!
    assert!(
        upsert(&prices_file, "Notify/.data/prices.json", false).await.is_err(),
        "flipping live: true -> false must not bypass external data-key protection"
    );
    // Removing the sole live file must ALSO be rejected!
    assert!(
        app::publish::remove_sync_file(&shared, &api, &server_url, "notify", "Notify/.data/prices.json")
            .await
            .is_err(),
        "removing the last live file must not bypass external data-key protection"
    );
    // Restore original KDL for clean shutdown.
    std::fs::write(&kdl_path, &orig_kdl).unwrap();

    stop.shutdown();
}

#[tokio::test]
async fn live_file_expiry_dedicated_publish_data_key_and_pending_release_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();

    let main_key = SigningKey::from_bytes(&[101u8; 32]);
    let data_key = SigningKey::from_bytes(&[102u8; 32]);
    let data_pub = addon_shared::format_public_key(&data_key.verifying_key());

    // Addon v1 with one live file `Prices/prices.json`.
    std::fs::write(
        served.join("prices.zip"),
        make_zip(&[(
            "Prices/main.lua",
            "return { name = 'Prices', version = '1.0.0', OnLoad = function() end }",
        )]),
    )
    .unwrap();
    write_file(
        served.join("prices.kdl"),
        &format!(
            "name \"Prices\"\nversion \"1.0.0\"\npath \"Prices\"\ndata-key \"{data_pub}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n}}\n"
        ),
    );
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);
    sign_addons_with_options(
        &served,
        &main_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    // Sign with an already-expired timestamp -> verify_dir and client must reject it.
    addon_server::sign_data_addons_with_expiry(&served, &data_key, &[], false, true, Some("2020-01-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(!verify_dir(&served).await.unwrap().all_ok());

    // Re-sign with a far-future expiration -> verify_dir and client accept it.
    addon_server::sign_data_addons_with_expiry(&served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let url = start_http_server(served.clone()).await;
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();
    app::add_source(&shared, &api, "Market", &url, "").await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &url, "prices").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":100}"#
    );

    // Server publishes v2 zip AND updates existing live file AND introduces a brand-new live file `Prices/new_live.json`.
    // With per-server auto_update OFF, `background_update_check` must refresh `Prices/prices.json`
    // WITHOUT silently dropping the unapproved brand-new `Prices/new_live.json` onto disk.
    std::fs::write(
        served.join("prices.zip"),
        make_zip(&[(
            "Prices/main.lua",
            "return { name = 'Prices', version = '2.0.0', OnLoad = function() end }",
        )]),
    )
    .unwrap();
    write_file(
        served.join("prices.kdl"),
        &format!(
            "name \"Prices\"\nversion \"2.0.0\"\nrelease 1\npath \"Prices\"\ndata-key \"{data_pub}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n  file \"Prices/new_live.json\" live=#true\n}}\n"
        ),
    );
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":300}"#);
    write_file(served.join("prices/Prices/new_live.json"), r#"{"new":true}"#);
    sign_addons_with_options(
        &served,
        &main_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    addon_server::sign_data_addons_with_expiry(&served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    // Clear fetch throttle so background_update_check polls immediately.
    shared.write_or_recover().source_last_fetched.clear();
    app::background_update_check(&shared, &api).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(),
        r#"{"gold":300}"#
    );
    assert!(
        !addons.join("Prices/new_live.json").exists(),
        "brand-new live file from unapproved pending release must not be written before user updates"
    );
    // Once the user explicitly updates, both the v2 zip and `Prices/new_live.json` are installed.
    app::update_all(&shared, &api).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/new_live.json")).unwrap(),
        r#"{"new":true}"#
    );

    // Defense-in-depth: `sign_data_addons_with_expiry` must reject executable Lua in a live `.lua`
    // file, and even if a compromised `data.key` manually signs executable Lua on disk, the client
    // must refuse to write it during sync.
    write_file(
        served.join("prices.kdl"),
        &format!(
            "name \"Prices\"\nversion \"2.0.0\"\nrelease 2\npath \"Prices\"\ndata-key \"{data_pub}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n  file \"Prices/new_live.json\" live=#true\n  file \"Prices/table.lua\" live=#true\n}}\n"
        ),
    );
    write_file(served.join("prices/Prices/table.lua"), "{ ok = true }");
    sign_addons_with_options(
        &served,
        &main_key,
        &[],
        &SignOptions {
            bump: true,
            ..SignOptions::default()
        },
    )
    .await
    .unwrap();
    addon_server::sign_data_addons_with_expiry(&served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
        .await
        .unwrap();
    app::update_all(&shared, &api).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/table.lua")).unwrap(),
        "{ ok = true }"
    );

    // Replace `table.lua` with executable Lua: `sign_data` must refuse to sign it.
    write_file(
        served.join("prices/Prices/table.lua"),
        "return { pwn = function() os.execute('calc') end }",
    );
    assert!(
        addon_server::sign_data_addons_with_expiry(&served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"),)
            .await
            .is_err(),
        "sign-data must refuse to sign executable Lua in a live=#true file"
    );

    // Simulate a compromised `data.key` bypassing `sign-data` and signing the executable Lua directly.
    let mut compromised = addon_server::read_addon(&served, "prices").await.unwrap().unwrap();
    let next_dr = compromised.data_release.unwrap_or(0) + 1;
    compromised.data_release = Some(next_dr);
    compromised.data_expires_at = Some("2099-01-01T00:00:00Z".into());
    compromised.data_signature = None;
    let forged_sig = addon_shared::sign_data(&compromised, &data_key);
    let sig_kdl = addon_shared::config::format_data_signature_file_with_expiry(
        next_dr,
        &forged_sig,
        Some("2099-01-01T00:00:00Z"),
    );
    write_file(served.join("prices.data.sig"), &sig_kdl);

    shared.write_or_recover().source_last_fetched.clear();
    let _ = app::background_update_check(&shared, &api).await;
    assert_eq!(
        std::fs::read_to_string(addons.join("Prices/table.lua")).unwrap(),
        "{ ok = true }",
        "client must refuse to overwrite disk with executable Lua even when validly signed by data.key"
    );
}

#[tokio::test]
async fn publish_auto_detects_and_syncs_kdl_live_files() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons_dir = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::create_dir_all(&addons_dir).unwrap();

    let server_key = SigningKey::from_bytes(&[88u8; 32]);
    std::fs::write(
        served.join(addon_server::PUBLISHER_KEY_FILE),
        format!("{}\n", addon_shared::format_public_key(&server_key.verifying_key())),
    )
    .unwrap();

    let reviewer_role = "999000000000000088";
    let auth = Arc::new(
        addon_server::DiscordAuth::new_dev(
            addon_shared::AuthUser {
                id: "100000000000000088".into(),
                username: "sync-author".into(),
            },
            vec![reviewer_role.into()],
        )
        .unwrap(),
    );
    let publish = Arc::new(
        addon_server::PublishService::new(addon_server::PublishConfig {
            signing_key: server_key,
            data_signing_key: None,
            reviewer_roles: vec![reviewer_role.into()],
            allowed_roles: vec![],
            review_updates: false,
            state_dir: served.join(".publish"),
        })
        .unwrap(),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = axum_server::Handle::new();
    let stop_srv = stop.clone();
    let served_verify = served.clone();
    tokio::spawn(async move {
        addon_server::serve_with_options(
            listener,
            served,
            addon_server::Transport::DevHttp,
            addon_server::Limits::default(),
            stop_srv,
            Some(auth),
            Some(publish),
        )
        .await
        .unwrap();
    });
    let server_url = format!("http://{addr}");

    let (mut app_state, _) = App::open(tmp.path().join("settings.kdl"));
    app_state.settings.allow_http = true;
    app_state.settings.default_install_dir = Some(addons_dir.clone());
    app_state.cam_managed_path = None;
    let shared = Arc::new(std::sync::RwLock::new(app_state));
    let api = Api::new().unwrap();

    app::add_source(&shared, &api, "Sync Dev", &server_url, "")
        .await
        .unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::publish::link_author_key(&shared, &api, &server_url, false)
        .await
        .unwrap();

    // Build a mixed-case addon folder whose addon.kdl omits `path` (must default to folder name `AutoSync`)
    // and declares:
    //  1) a live data file stored locally in `.data/GuildList.txt` targeting `AutoSync/.data/synced/GuildList.txt`
    //  2) a static synced file living directly in the folder (`AutoSync/motd.txt`), which must be
    //     omitted from the auto-packed zip instead of colliding with `zip_bytes_conflicts_with_sync`
    //  3) a declared file `Missing.txt` that does not exist locally (must default to unchecked)
    let addon_dir = tmp.path().join("AutoSync");
    std::fs::create_dir_all(addon_dir.join(".data")).unwrap();
    std::fs::write(
        addon_dir.join("main.lua"),
        b"return { name = 'AutoSync', author = 'SyncAuthor', version = '1.0.0', OnLoad = function() end }",
    )
    .unwrap();
    std::fs::write(
        addon_dir.join("addon.kdl"),
        b"name \"AutoSync\"\nversion \"1.0.0\"\nsync {\n  file \"GuildList.txt\" to=\"AutoSync/.data/synced/GuildList.txt\" live=#true\n  file \"AutoSync/motd.txt\"\n  file \"Missing.txt\" to=\"AutoSync/.data/synced/Missing.txt\" live=#true\n}\n",
    )
    .unwrap();
    std::fs::write(addon_dir.join(".data/GuildList.txt"), b"{\n    \"Tilikum\",\n}\n").unwrap();
    std::fs::write(addon_dir.join("motd.txt"), b"Welcome to AutoSync!").unwrap();

    let inspected = app::publish::inspect_draft_source(&addon_dir).unwrap();
    assert_eq!(inspected.suggested_id, "autosync");
    assert_eq!(inspected.sync_files.len(), 3);
    assert_eq!(inspected.sync_files[0].target, "AutoSync/.data/synced/GuildList.txt");
    assert!(inspected.sync_files[0].live);
    assert!(inspected.sync_files[0].included);
    assert!(inspected.sync_files[0].file_path.ends_with("GuildList.txt"));
    assert_eq!(inspected.sync_files[1].target, "AutoSync/motd.txt");
    assert!(!inspected.sync_files[1].live);
    assert!(inspected.sync_files[1].included);
    assert_eq!(inspected.sync_files[2].target, "AutoSync/.data/synced/Missing.txt");
    assert!(!inspected.sync_files[2].included);
    assert!(inspected.sync_files[2].file_path.is_empty());

    // Submit the addon with its auto-detected synced files.
    let sub = app::publish::submit_addon(
        &shared,
        &api,
        &server_url,
        app::publish::PublishDraft {
            zip_path: addon_dir.display().to_string(),
            sync_files: inspected.sync_files.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(sub.status, "pending_review");
    let sub_id = sub.submission_id.unwrap();

    // `verify_dir_with_publish` must pass while a pending submission zip is staged.
    let verify_pending = addon_server::verify_dir_with_publish(&served_verify, Some(&served_verify.join(".publish")))
        .await
        .unwrap();
    assert!(
        verify_pending.all_ok(),
        "verify must accept staged pending submission: {verify_pending:?}"
    );

    // Pending submission summary & reviewer inspector must surface the staged synced files.
    let status = app::publish::fetch_publish_status(&shared, &api, &server_url)
        .await
        .unwrap();
    let pending = status
        .pending_reviews
        .iter()
        .find(|s| s.submission_id == sub_id)
        .expect("pending review present");
    assert_eq!(pending.sync_files.len(), 2);

    let files_resp = app::publish::inspect_submission_files(&shared, &api, &server_url, &sub_id)
        .await
        .unwrap();
    let guild_preview = files_resp
        .files
        .iter()
        .find(|f| f.path == "[sync live] AutoSync/.data/synced/GuildList.txt")
        .expect("staged live sync file listed in inspector");
    assert!(guild_preview.preview.as_deref().unwrap_or_default().contains("Tilikum"));
    assert!(files_resp.files.iter().any(|f| f.path == "[sync] AutoSync/motd.txt"));

    // Approve -> server writes synced files, updates KDL, and signs both .sig and .data.sig.
    app::publish::review_submission(&shared, &api, &server_url, &sub_id, true, "looks good")
        .await
        .unwrap();
    assert!(served_verify
        .join("autosync/AutoSync/.data/synced/GuildList.txt")
        .is_file());
    assert!(served_verify.join("autosync/AutoSync/motd.txt").is_file());
    assert!(served_verify.join("autosync.sig").is_file());
    assert!(served_verify.join("autosync.data.sig").is_file());
    let verify = addon_server::verify_dir_with_publish(&served_verify, Some(&served_verify.join(".publish")))
        .await
        .unwrap();
    assert!(verify.all_ok(), "catalog + publish verify must pass: {verify:?}");

    // Client installs the addon and gets both synced files automatically.
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "autosync").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("AutoSync/.data/synced/GuildList.txt")).unwrap(),
        "{\n    \"Tilikum\",\n}\n"
    );
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("AutoSync/motd.txt")).unwrap(),
        "Welcome to AutoSync!"
    );

    // Push an immediate update (review_updates = false) leaving `sync_files` empty on PublishDraft
    // to also verify the fast-path inspection fallback populates `addon.kdl` synced files automatically.
    std::fs::write(
        addon_dir.join("main.lua"),
        b"return { name = 'AutoSync', author = 'SyncAuthor', version = '1.0.1', OnLoad = function() end }",
    )
    .unwrap();
    std::fs::write(
        addon_dir.join("addon.kdl"),
        b"name \"AutoSync\"\nversion \"1.0.1\"\nsync {\n  file \"GuildList.txt\" to=\"AutoSync/.data/synced/GuildList.txt\" live=#true\n  file \"AutoSync/motd.txt\"\n}\n",
    )
    .unwrap();
    std::fs::write(
        addon_dir.join(".data/GuildList.txt"),
        b"{\n    \"Tilikum\",\n    \"Plushie\",\n}\n",
    )
    .unwrap();
    let update_resp = app::publish::submit_addon(
        &shared,
        &api,
        &server_url,
        app::publish::PublishDraft {
            zip_path: addon_dir.display().to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(update_resp.status, "published");
    app::refresh(&shared, &api).await.unwrap();
    app::update_all(&shared, &api).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("AutoSync/.data/synced/GuildList.txt")).unwrap(),
        "{\n    \"Tilikum\",\n    \"Plushie\",\n}\n"
    );
    let verify_v2 = addon_server::verify_dir_with_publish(&served_verify, Some(&served_verify.join(".publish")))
        .await
        .unwrap();
    assert!(verify_v2.all_ok(), "post-update verify must pass: {verify_v2:?}");

    stop.shutdown();
}
