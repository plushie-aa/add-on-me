//! End-to-end integration tests exercising the `add-on-me` client against a real
//! local `addon-server` instance (both plain HTTP and TLS/HTTPS with custom CA).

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
    Arc::new(Mutex::new(app))
}

fn write_file(path: PathBuf, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Spins up a real `addon-server` pointing at the repository's `example-addons/`
/// folder, verifies its signatures, pins its public key, installs both example
/// addons, checks synced files & ArcheAge Classic `main.lua` return tables, and
/// removes them cleanly.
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

    // Repository example-addons must always pass `addon-server verify`.
    let report = verify_dir(&repo_examples).await.unwrap();
    assert!(report.all_ok(), "example-addons verification failed: {report:?}");
    assert_eq!(report.addons.len(), 2);

    let url = start_http_server(repo_examples).await;
    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();

    // Auto-pin the server's publisher.pub via add_source.
    let added_msg = app::add_source(&shared, &api, "Examples", &url, "").await.unwrap();
    assert!(added_msg.contains("ed25519:"), "{added_msg}");

    let list_msg = app::refresh(&shared, &api).await.unwrap();
    assert_eq!(list_msg, "Examples offers 2 addons.");
    let rows = shared.lock().unwrap().rows();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.action == "Install" && !r.unsigned));

    // Install both example addons.
    app::install(&shared, &api, &url, "hello-world").await.unwrap();
    app::install(&shared, &api, &url, "dark-theme").await.unwrap();

    let hello_lua = std::fs::read_to_string(addons.join("HelloWorld/main.lua")).unwrap();
    assert!(hello_lua.contains("return hello_world_addon"), "{hello_lua}");
    assert!(addons.join("HelloWorld/motd.txt").is_file(), "synced motd.txt missing");

    let dark_lua = std::fs::read_to_string(addons.join("DarkTheme/main.lua")).unwrap();
    assert!(dark_lua.contains("return dark_theme_addon"), "{dark_lua}");
    assert!(addons.join("DarkTheme/icons/readme.txt").is_file(), "nested file missing");

    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["HelloWorld", "DarkTheme"]);

    // Clean removal leaves no folders or addons.txt entries behind.
    app::remove(&shared, "hello-world").await.unwrap();
    app::remove(&shared, "dark-theme").await.unwrap();
    assert!(!addons.join("HelloWorld").exists());
    assert!(!addons.join("DarkTheme").exists());
    assert!(addons_txt::list(&addons).unwrap().is_empty());
}

/// Full publisher -> local `addon-server` -> client lifecycle:
/// streamlined `--bump` signing, dependency auto-install + load ordering,
/// `.data/` preservation, disable state preserved across updates, update preview,
/// synced file updates, and tamper / downgrade refusal.
#[tokio::test]
async fn publisher_bump_sign_update_preview_sync_data_and_tamper_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    let key = SigningKey::from_bytes(&[31u8; 32]);

    // 1. Initial publish using streamlined `--bump` (no release numbers in KDL yet!).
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

    let bump = SignOptions { bump: true, ..SignOptions::default() };
    let signed_v1 = sign_addons_with_options(&served, &key, &[], &bump).await.unwrap();
    assert_eq!(signed_v1.signed.len(), 2);
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let url = start_http_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = new_signed_client(settings_path.clone(), &addons, true);
    let api = Api::new().unwrap();

    // 2. Client pins publisher key, refreshes, and installs `my-hud` (auto-installing `core-lib` first).
    app::add_source(&shared, &api, "Local", &url, "").await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    let install_msg = app::install(&shared, &api, &url, "my-hud").await.unwrap();
    assert!(install_msg.contains("Core Lib"), "{install_msg}");
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["CoreLib", "MyHud"]);
    assert_eq!(std::fs::read_to_string(addons.join("MyHud/motd.txt")).unwrap(), "motd v1");

    // Simulate user-saved `.data/` settings and disabling `core-lib`.
    write_file(addons.join("MyHud/.data/prefs.lua"), "return { scale = 1.25 }");
    app::set_enabled(&shared, "core-lib", false).await.unwrap();
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["MyHud"]);

    // 3. Publisher updates ONLY `my-hud` + synced file and runs `sign --bump --version 2.0.0 my-hud`.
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

    // 4. Client runs `preview_updates` -> sees `my-hud` 1.0.0 -> 2.0.0 without touching disk yet.
    let (pending, warnings) = app::preview_updates(&shared, &api).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "my-hud");
    assert_eq!((pending[0].old_version.as_str(), pending[0].new_version.as_str()), ("1.0.0", "2.0.0"));
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua")).unwrap().contains("v=1"));

    // 5. Client applies `update_all` -> updates zip + synced file, preserves `.data/`, keeps `core-lib` disabled.
    let update_msg = app::update_all(&shared, &api).await.unwrap();
    assert!(update_msg.contains("My HUD"), "{update_msg}");
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua")).unwrap().contains("v=2"));
    assert_eq!(std::fs::read_to_string(addons.join("MyHud/motd.txt")).unwrap(), "motd v2");
    assert_eq!(
        std::fs::read_to_string(addons.join("MyHud/.data/prefs.lua")).unwrap(),
        "return { scale = 1.25 }"
    );
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["MyHud"]);

    // 6. Tamper test: replacing zip without re-signing is detected by verify_dir and refused by client.
    std::fs::write(
        served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { evil = true }")]),
    )
    .unwrap();
    assert!(!verify_dir(&served).await.unwrap().all_ok());
    let tamper_err = app::update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(tamper_err.contains("signature"), "{tamper_err}");
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua")).unwrap().contains("v=2"));

    // 7. Rollback test: re-signing release 1 is refused as a downgrade.
    write_file(
        served.join("my-hud.kdl"),
        "id \"my-hud\"\nname \"My HUD\"\nversion \"1.0.0\"\nrelease 1\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/motd.txt\"\n}\n",
    );
    sign_addons_with_options(&served, &key, &["my-hud".into()], &SignOptions::default())
        .await
        .unwrap();
    let rollback_err = app::update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(rollback_err.contains("older release"), "{rollback_err}");
    assert!(std::fs::read_to_string(addons.join("MyHud/main.lua")).unwrap().contains("v=2"));

    // 8. Reopening `settings.kdl` preserves installed versions, synced hashes, and disabled state.
    let (reopened, err) = App::open(settings_path);
    assert!(err.is_none(), "{err:?}");
    assert_eq!(reopened.settings.addon("my-hud").unwrap().version, "2.0.0");
    assert_eq!(reopened.settings.addon("my-hud").unwrap().release, Some(2));
    assert!(reopened.settings.addon("core-lib").unwrap().disabled);
}

/// Spins up a real HTTPS `addon-server` with a self-made CA, verifies that
/// `allow_http = false` works with `Api::with_certificate`, installs a signed
/// addon, and applies a signed self-update over HTTPS.
#[tokio::test]
async fn https_custom_ca_addon_install_and_client_self_update() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    let certs = tmp.path().join("certs");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::create_dir_all(&certs).unwrap();

    // Generate a real CA + leaf TLS certificate for 127.0.0.1.
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Addon Manager Test CA");
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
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

    // Prepare one signed addon + one signed client self-update release.
    let pub_key = SigningKey::from_bytes(&[55u8; 32]);
    std::fs::write(
        served.join("secure.zip"),
        make_zip(&[("SecureAddon/main.lua", "return { name='Secure' }")]),
    )
    .unwrap();
    write_file(served.join("secure.kdl"), "id \"secure\"\nname \"Secure\"\nversion \"1.0.0\"\npath \"SecureAddon\"\n");
    sign_addons_with_options(
        &served,
        &pub_key,
        &[],
        &SignOptions { bump: true, ..SignOptions::default() },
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

    // Serve over real HTTPS.
    let tls = load_tls(&cert_path, &key_path).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with(listener, served, Transport::Https(tls), Limits::default(), handle));
    let https_url = format!("https://{addr}");

    // Without trusting the custom CA, TLS fails.
    let untrusted_api = Api::new().unwrap();
    assert!(untrusted_api.publisher_key(&https_url).await.is_err());

    // With the custom CA trusted and allow_http = false, full addon + self-update flows succeed!
    let api = Api::with_certificate(Some(&ca_pem_path)).unwrap();
    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, false);

    app::add_source(&shared, &api, "HTTPS Server", &https_url, "").await.unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &https_url, "secure").await.unwrap();
    assert!(addons.join("SecureAddon/main.lua").is_file());

    // Self-update over HTTPS: check -> download -> verify -> atomic swap.
    app::configure_self_update(&shared, &api, &https_url, "").await.unwrap();
    let check_msg = app::check_app_update(&shared, &api).await.unwrap();
    assert!(check_msg.contains("9.9.0"), "{check_msg}");

    let fake_exe = tmp.path().join("bin/add-on-me");
    write_file(fake_exe.clone(), "OLD-BINARY");
    let (replaced, expected_sha, apply_msg) = app::apply_app_update(&shared, &api, fake_exe.clone()).await.unwrap();
    assert!(apply_msg.contains("9.9.0"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_binary);
    crate::self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.lock().unwrap().settings.self_update.min_release, 2);

    stop.shutdown();
}

/// End-to-end Discord OAuth PKCE + Bot role gating between a real `addon-server`
/// (pointing at a local mock Discord OAuth/Bot API) and a real `add-on-me` client:
/// anonymous public-only listing -> PKCE login -> member role unlocks member addon
/// while officer addon stays gated -> role promotion unlocks officer addon ->
/// role revocation hides gated addons -> sign-out clears token.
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
            get(move |UrlPath((gid, uid)): UrlPath<(String, String)>, headers: HeaderMap| {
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
            }),
        );
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_discord).await;
    });

    // Real signed addon-server directory with public, member, and officer addons.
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

    let bump = SignOptions { bump: true, ..SignOptions::default() };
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
            role_cache_ttl: Duration::from_millis(50),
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
        Some(auth),
    ));

    let shared = new_signed_client(tmp.path().join("settings.kdl"), &addons, true);
    let api = Api::new().unwrap();
    app::add_source(&shared, &api, "Guild", &server_url, "").await.unwrap();

    // 1. Anonymous client sees only pub-addon.
    app::refresh(&shared, &api).await.unwrap();
    let ids: Vec<String> = shared.lock().unwrap().rows().into_iter().map(|r| r.id).collect();
    assert_eq!(ids, vec!["pub-addon"]);
    assert!(shared.lock().unwrap().source_auth.get(&server_url).is_some_and(|a| a.enabled));

    // 2. Complete PKCE login flow as a member.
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

    // 3. Member sees pub + member addons, installs member-addon; officer-addon stays hidden.
    app::refresh(&shared, &api).await.unwrap();
    let rows = shared.lock().unwrap().rows();
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert!(ids.contains(&"pub-addon") && ids.contains(&"member-addon"), "{ids:?}");
    assert!(!ids.contains(&"officer-addon"), "officer addon must remain hidden");
    assert!(rows.iter().find(|r| r.id == "member-addon").unwrap().restricted);
    app::install(&shared, &api, &server_url, "member-addon").await.unwrap();
    assert!(addons.join("MemberAddon/main.lua").is_file());

    // 4. Promote user to officer -> wait past cache TTL -> officer-addon unlocks and installs.
    *roles_state.lock().unwrap() = vec![member_role.to_string(), officer_role.to_string()];
    tokio::time::sleep(Duration::from_millis(80)).await;
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &server_url, "officer-addon").await.unwrap();
    assert!(addons.join("OfficerAddon/main.lua").is_file());

    // 5. Revoke roles -> gated addons disappear from server listing.
    roles_state.lock().unwrap().clear();
    tokio::time::sleep(Duration::from_millis(80)).await;
    app::refresh(&shared, &api).await.unwrap();
    let remote_ids: Vec<String> = shared
        .lock()
        .unwrap()
        .remote
        .get(&server_url)
        .unwrap()
        .as_ref()
        .unwrap()
        .iter()
        .map(|r| r.info.id.clone())
        .collect();
    assert_eq!(remote_ids, vec!["pub-addon"]);

    // 6. Sign out clears credentials cleanly.
    shared.lock().unwrap().sign_out_source(&server_url).unwrap();
    assert!(shared.lock().unwrap().credentials.get(&server_url).is_none());

    stop.shutdown();
}

/// End-to-end `live=#true` data-key delegation: installs addon with delegated
/// live-data key, applies live-data-only update without bumping main `release`,
/// rejects tampered live data and `data_release` rollback, and smoothly handles
/// live-data key rotation when re-signed by the main publisher key.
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
    assert_eq!(std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(), r#"{"gold":100}"#);
    assert_eq!(shared.lock().unwrap().settings.addon("prices").unwrap().release, Some(1));
    assert_eq!(shared.lock().unwrap().settings.addon("prices").unwrap().data_release, Some(1));

    // 1. Live-data-only update: bump data_release to 2 while main release stays 1.
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":250}"#);
    sign_data_addons(&served, &data_key_1, &[], false, false).await.unwrap();
    let v2_data_sig = std::fs::read(served.join("prices.data.sig")).unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());

    let msg = app::update_all(&shared, &api).await.unwrap();
    assert!(msg.contains("synced 1 file"), "{msg}");
    assert_eq!(std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(), r#"{"gold":250}"#);
    assert_eq!(shared.lock().unwrap().settings.addon("prices").unwrap().release, Some(1));
    assert_eq!(shared.lock().unwrap().settings.addon("prices").unwrap().data_release, Some(2));

    // 2. Tamper live file without re-signing -> client refuses update.
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":999999}"#);
    assert!(!verify_dir(&served).await.unwrap().all_ok());
    assert!(app::update_all(&shared, &api).await.is_err());
    assert_eq!(std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(), r#"{"gold":250}"#);

    // 3. Rollback live data_release back to 1 (replaying valid v1 .data.sig from data_key_1) -> refused.
    write_file(served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);
    std::fs::write(served.join("prices.data.sig"), &v1_data_sig).unwrap();
    assert!(verify_dir(&served).await.unwrap().all_ok());
    let err = app::update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("older"), "{err}");
    assert_eq!(std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(), r#"{"gold":250}"#);

    // 4. Rotate live-data key to data_key_2 (main publisher signs release 2 delegating data_key_2).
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
    assert_eq!(std::fs::read_to_string(addons.join("Prices/prices.json")).unwrap(), r#"{"gold":500}"#);
    assert_eq!(shared.lock().unwrap().settings.addon("prices").unwrap().release, Some(2));
    assert_eq!(shared.lock().unwrap().settings.addon("prices").unwrap().data_release, Some(3));
}

/// Parallel multi-source preview and selective update when one configured source
/// is unreachable: healthy sources both report updates, dead source produces a
/// warning, and `update_selected` updates only checked IDs.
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
    let bump = SignOptions { bump: true, ..SignOptions::default() };

    std::fs::write(served_a.join("addon-a.zip"), make_zip(&[("AddonA/main.lua", "return { v = 1 }")])).unwrap();
    write_file(served_a.join("addon-a.kdl"), "name \"Addon A\"\nversion \"1.0\"\npath \"AddonA\"\n");
    sign_addons_with_options(&served_a, &key_a, &[], &bump).await.unwrap();

    std::fs::write(served_b.join("addon-b.zip"), make_zip(&[("AddonB/main.lua", "return { v = 1 }")])).unwrap();
    write_file(served_b.join("addon-b.kdl"), "name \"Addon B\"\nversion \"1.0\"\npath \"AddonB\"\n");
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

    // Add an unreachable third source.
    shared.lock().unwrap().settings.sources.push(crate::settings::Source {
        name: "Dead Server".into(),
        url: "http://127.0.0.1:9".into(),
        key: None,
        kind: crate::settings::SourceKind::Signed,
    });

    // Publish v2 on both healthy servers.
    std::fs::write(served_a.join("addon-a.zip"), make_zip(&[("AddonA/main.lua", "return { v = 2 }")])).unwrap();
    sign_addons_with_options(
        &served_a,
        &key_a,
        &["addon-a".into()],
        &SignOptions { bump: true, version: Some("2.0".into()), ..SignOptions::default() },
    )
    .await
    .unwrap();
    std::fs::write(served_b.join("addon-b.zip"), make_zip(&[("AddonB/main.lua", "return { v = 2 }")])).unwrap();
    sign_addons_with_options(
        &served_b,
        &key_b,
        &["addon-b".into()],
        &SignOptions { bump: true, version: Some("2.0".into()), ..SignOptions::default() },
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

    // Select only addon-a; dead server reports an error alongside the successful update,
    // addon-a updates to v2, and addon-b stays at v1.
    let only_a: HashSet<String> = ["addon-a".to_string()].into_iter().collect();
    let _ = app::update_selected(&shared, &api, Some(&only_a)).await;
    assert!(std::fs::read_to_string(addons.join("AddonA/main.lua")).unwrap().contains("v = 2"));
    assert!(std::fs::read_to_string(addons.join("AddonB/main.lua")).unwrap().contains("v = 1"));
}

/// Exporting a `.kdl` profile from one client and importing it into a clean
/// client against a real signed server reproduces sources, pinned keys,
/// installed addons, disabled state in `addons.txt`, and per-file sync opt-outs.
#[tokio::test]
async fn profile_export_and_import_across_clean_client_with_real_server() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons_1 = tmp.path().join("AddOns1");
    let addons_2 = tmp.path().join("AddOns2");
    std::fs::create_dir_all(&served).unwrap();
    let key = SigningKey::from_bytes(&[95u8; 32]);
    let bump = SignOptions { bump: true, ..SignOptions::default() };

    std::fs::write(served.join("core-lib.zip"), make_zip(&[("CoreLib/main.lua", "return { name='CoreLib' }")])).unwrap();
    write_file(served.join("core-lib.kdl"), "name \"Core Lib\"\nversion \"1.0\"\npath \"CoreLib\"\nlibrary #true\n");
    std::fs::write(served.join("my-hud.zip"), make_zip(&[("MyHud/main.lua", "return { name='MyHud' }")])).unwrap();
    write_file(
        served.join("my-hud.kdl"),
        "name \"My HUD\"\nversion \"1.0\"\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/news.txt\"\n  file \"MyHud/opt.json\"\n}\n",
    );
    write_file(served.join("my-hud/MyHud/news.txt"), "latest news");
    write_file(served.join("my-hud/MyHud/opt.json"), r#"{"opt":true}"#);
    sign_addons_with_options(&served, &key, &[], &bump).await.unwrap();

    let url = start_http_server(served).await;
    let api = Api::new().unwrap();

    // Client 1: install, disable CoreLib, opt out of opt.json, and export profile.
    let client_1 = new_signed_client(tmp.path().join("client1.kdl"), &addons_1, true);
    app::add_source(&client_1, &api, "My Server", &url, "").await.unwrap();
    app::refresh(&client_1, &api).await.unwrap();
    app::set_file_sync(&client_1, &api, &url, "my-hud", "MyHud/opt.json", false)
        .await
        .unwrap();
    app::install(&client_1, &api, &url, "my-hud").await.unwrap();
    app::set_enabled(&client_1, "core-lib", false).await.unwrap();

    let profile_path = tmp.path().join("exported-profile.kdl");
    client_1.lock().unwrap().export_profile(&profile_path).unwrap();

    // Client 2: preview does not mutate settings, lists the pinned source + addons, then
    // import_reviewed_profile imports the reviewed snapshot even if the file on disk is tampered afterward.
    let client_2 = new_signed_client(tmp.path().join("client2.kdl"), &addons_2, true);
    let preview = app::preview_import_profile(&client_2, profile_path.clone()).await.unwrap();
    assert!(!preview.has_unpinned_sources, "exported signed source has a pinned key");
    assert!(preview.items.iter().any(|s| s.contains("Add signed source") && s.contains(&url)));
    assert!(preview.items.iter().any(|s| s.contains("Install addon: my-hud")));
    assert!(client_2.lock().unwrap().settings.sources.is_empty(), "preview must not modify settings");
    // Simulate TOCTOU swap after user previewed the file.
    std::fs::write(&profile_path, "source \"Evil\" \"https://evil.example.invalid\"\n").unwrap();
    let summary = app::import_reviewed_profile(&client_2, &api, preview).await.unwrap();
    assert!(summary.contains("2 addons") || summary.contains("Installed 2"), "{summary}");

    // Verify full fidelity on Client 2.
    assert!(addons_2.join("CoreLib/main.lua").is_file());
    assert!(addons_2.join("MyHud/main.lua").is_file());
    assert_eq!(addons_txt::list(&addons_2).unwrap(), vec!["MyHud"]);
    assert_eq!(std::fs::read_to_string(addons_2.join("MyHud/news.txt")).unwrap(), "latest news");
    assert!(!addons_2.join("MyHud/opt.json").exists(), "opt-out synced file must remain skipped");
    let c2 = client_2.lock().unwrap();
    assert_eq!(c2.settings.sources.len(), 1);
    assert!(c2.settings.sources[0].key.is_some());
    assert!(c2.settings.addon("core-lib").unwrap().disabled);
    assert_eq!(c2.settings.addon("my-hud").unwrap().sync_disabled, vec!["MyHud/opt.json"]);
}

/// End-to-end signed self-update hosted on GitHub Releases:
/// - `addon-server` signs `client-release.json` with a dedicated Ed25519 key
/// - `configure_self_update` normalizes a GitHub Releases URL and auto-pins `client.pub`
/// - `check_app_update` & `apply_app_update` follow GitHub's 302 redirects, verify
///   Ed25519 signature, exact size/SHA-256, and platform executable header, atomically
///   replace the binary, and reject off-origin redirects and tampered manifests.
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
            get(|| async {
                Redirect::temporary("/plushie-aa/add-on-me/releases/download/v9.9.9/client-release.json")
            }),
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
        // Tampered manifest repo
        .route(
            "/plushie-aa/tampered/releases/latest/download/client-release.json",
            get(move || {
                let t = tampered_json.clone();
                async move { t }
            }),
        )
        // Off-origin redirect repo
        .route(
            "/plushie-aa/evil-redir/releases/latest/download/client-release.json",
            get(|| async { Redirect::temporary("https://evil.example.invalid/client-release.json") }),
        )
        // 404 repo (no release manifest published yet)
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
    shared.lock().unwrap().github_web_url = mock_gh;
    let api = Api::new().unwrap();

    // 1. Configure with /releases/latest suffix and empty key -> normalizes & auto-pins client.pub.
    let saved_msg = app::configure_self_update(
        &shared,
        &api,
        "https://github.com/plushie-aa/add-on-me/releases/latest",
        "",
    )
    .await
    .unwrap();
    assert!(saved_msg.contains("https://github.com/plushie-aa/add-on-me"), "{saved_msg}");
    assert_eq!(
        shared.lock().unwrap().settings.self_update.url.as_deref(),
        Some("https://github.com/plushie-aa/add-on-me")
    );
    assert_eq!(
        shared.lock().unwrap().settings.self_update.key.as_deref(),
        Some(pub_key_text.trim())
    );

    // 2. Check finds v9.9.9 via redirect chain and verifies Ed25519 signature.
    let check_msg = app::check_app_update(&shared, &api).await.unwrap();
    assert!(check_msg.contains("v9.9.9"), "{check_msg}");
    assert_eq!(
        shared.lock().unwrap().available_app_update.as_ref().unwrap().notes,
        "Signed GitHub release"
    );

    // 3. Apply downloads binary via redirect, verifies SHA-256 + header, replaces exe, bumps min_release.
    let exe_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&exe_dir).unwrap();
    let exe_path = exe_dir.join(&asset_name);
    std::fs::write(&exe_path, b"OLD-CLIENT-BINARY").unwrap();
    let (replaced, expected_sha, apply_msg) = app::apply_app_update(&shared, &api, exe_path.clone())
        .await
        .unwrap();
    assert!(apply_msg.contains("v9.9.9"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_binary);
    crate::self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.lock().unwrap().settings.self_update.min_release, 42);

    // 4. Tampered manifest is rejected by Ed25519 verification.
    shared.lock().unwrap().settings.self_update.url = Some("https://github.com/plushie-aa/tampered".into());
    let err = app::check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("signature") || err.contains("refused"), "{err}");

    // 5. Off-origin redirect is blocked.
    shared.lock().unwrap().settings.self_update.url = Some("https://github.com/plushie-aa/evil-redir".into());
    let err = app::check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("off-origin"), "{err}");

    // 6. Missing manifest (404) reports up-to-date gracefully.
    shared.lock().unwrap().settings.self_update.url = Some("https://github.com/plushie-aa/empty".into());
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

    // Mock Discord API supporting three distinct users (alice, bob, moderator).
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
            get(move |UrlPath((gid, uid)): UrlPath<(String, String)>, headers: HeaderMap| async move {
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
            }),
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

    // Helper: create a signed client and complete PKCE Discord login with `code`.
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

    // 1. Alice submits a new addon (auto-generates & links her local Ed25519 key).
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
        alice.lock().unwrap().credentials.get_author_key(&server_url).is_some(),
        "local author Ed25519 key must be saved in CredentialStore"
    );

    // Not listed yet before review.
    app::refresh(&alice, &api).await.unwrap();
    assert!(alice.lock().unwrap().rows().is_empty());

    // 2. Non-reviewer (Alice) cannot self-approve.
    assert!(
        app::publish::review_submission(&alice, &api, &server_url, &submission_id, true, "self")
            .await
            .is_err()
    );

    // 3. Moderator sees the pending submission and approves it -> published & counter-signed!
    let mod_status = app::publish::fetch_publish_status(&moderator, &api, &server_url)
        .await
        .unwrap();
    assert!(mod_status.is_reviewer);
    assert_eq!(mod_status.pending_reviews.len(), 1);
    assert_eq!(mod_status.pending_reviews[0].submission_id, submission_id);

    let approve_msg =
        app::publish::review_submission(&moderator, &api, &server_url, &submission_id, true, "LGTM")
            .await
            .unwrap();
    assert!(approve_msg.contains("release 1"), "{approve_msg}");

    // Catalog now lists cool-addon v1.0.0 with valid server signature!
    app::refresh(&bob, &api).await.unwrap();
    let bob_rows = bob.lock().unwrap().rows();
    assert_eq!(bob_rows.len(), 1);
    assert_eq!(bob_rows[0].id, "cool-addon");
    assert_eq!(bob_rows[0].version, "1.0.0");

    // 4. Bob is NOT a collaborator yet -> pushing v1.1.0 is forbidden.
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

    // 5. Alice requests adding Bob as a collaborator -> moderator approves!
    let req_msg = app::publish::request_collaborator(&alice, &api, &server_url, "cool-addon", bob_id, "bob")
        .await
        .unwrap();
    assert!(req_msg.contains("awaiting moderator approval"), "{req_msg}");

    // Still blocked until moderator approves!
    assert!(
        app::publish::submit_addon(&bob, &api, &server_url, draft_v2.clone())
            .await
            .is_err()
    );

    let mod_status = app::publish::fetch_publish_status(&moderator, &api, &server_url)
        .await
        .unwrap();
    assert_eq!(mod_status.pending_collaborator_reviews.len(), 1);
    let req_id = mod_status.pending_collaborator_reviews[0].request_id.clone();
    app::publish::review_collaborator(&moderator, &api, &server_url, &req_id, true, "trusted")
        .await
        .unwrap();

    // 6. Now Bob (approved collaborator) pushes v1.1.0 directly -> published immediately as release 2!
    let update_resp = app::publish::submit_addon(&bob, &api, &server_url, draft_v2)
        .await
        .unwrap();
    assert_eq!(update_resp.status, "published");
    assert_eq!(update_resp.release, Some(2));

    // End-user client refreshes and installs the counter-signed v1.1.0 cleanly!
    app::refresh(&alice, &api).await.unwrap();
    let install_msg = app::install(&alice, &api, &server_url, "cool-addon").await.unwrap();
    assert!(install_msg.contains("1.1.0"), "{install_msg}");

    // 7. Alice immediately revokes Bob -> Bob's next push is rejected!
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
    assert!(
        app::publish::submit_addon(&bob, &api, &server_url, draft_v3)
            .await
            .is_err()
    );

    stop.shutdown();
}
