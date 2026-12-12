//! End-to-end client integration tests against a local `addon-server`.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use addon_server::{
    load_tls, serve_with, serve_with_auth, serve_with_options, sign_addons_with_options,
    sign_client_release_with_options, sign_data_addons, sign_data_addons_with_expiry, verify_dir,
    verify_dir_with_publish, Limits, PublishConfig, PublishService, SignOptions, Transport, CLIENT_DIR,
    CLIENT_RELEASE_FILE,
};
use ed25519_dalek::SigningKey;

use crate::{
    addons_txt,
    api::Api,
    app::{self, publish::PublishDraft, App, Shared},
    test_support::{
        draft, make_png, make_text_zip as make_zip, sign_in_mock_discord, spawn_router, src, start_addon_server,
        start_dev_publish_harness, write_addon, write_file, MockDiscordServer, MockDiscordUser, TestEnv,
    },
    RwLockExt,
};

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

async fn sign_bump(dir: &Path, key: &SigningKey, ids: &[&str], version: Option<&str>) -> addon_server::SignReport {
    let ids: Vec<String> = ids.iter().map(|s| (*s).into()).collect();
    sign_addons_with_options(
        dir,
        key,
        &ids,
        &SignOptions {
            bump: true,
            version: version.map(str::to_string),
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

async fn sign_nobump(dir: &Path, key: &SigningKey, ids: &[&str]) {
    let ids: Vec<String> = ids.iter().map(|s| (*s).into()).collect();
    sign_addons_with_options(dir, key, &ids, &SignOptions::default())
        .await
        .unwrap();
}

fn find_row(shared: &Shared, id: &str) -> app::Row {
    shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap()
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

    let url = start_addon_server(repo_examples).await;
    let env = TestEnv::new();
    let shared = env.shared(vec![], true, false);

    let added_msg = app::add_source(&shared, &env.api, "Examples", &url, "").await.unwrap();
    assert!(added_msg.contains("ed25519:"), "{added_msg}");

    assert_eq!(
        app::refresh(&shared, &env.api).await.unwrap(),
        "Examples offers 2 addons."
    );
    let rows = shared.write_or_recover().rows();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.action == "Install" && !r.unsigned));

    app::install(&shared, &env.api, &url, "hello-world").await.unwrap();
    app::install(&shared, &env.api, &url, "dark-theme").await.unwrap();

    assert!(env
        .read_addon("HelloWorld/main.lua")
        .contains("return hello_world_addon"));
    assert!(
        env.addons.join("HelloWorld/motd.txt").is_file(),
        "synced motd.txt missing"
    );
    assert!(env.read_addon("DarkTheme/main.lua").contains("return dark_theme_addon"));
    assert!(
        env.addons.join("DarkTheme/icons/readme.txt").is_file(),
        "nested file missing"
    );
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["HelloWorld", "DarkTheme"]);

    app::remove(&shared, "hello-world").await.unwrap();
    app::remove(&shared, "dark-theme").await.unwrap();
    assert!(!env.addons.join("HelloWorld").exists());
    assert!(!env.addons.join("DarkTheme").exists());
    assert!(addons_txt::list(&env.addons).unwrap().is_empty());
}

#[tokio::test]
async fn publisher_bump_sign_update_preview_sync_data_and_tamper_lifecycle() {
    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[31u8; 32]);

    write_addon(
        &env.served,
        "core-lib",
        &[("CoreLib/main.lua", "return { name='CoreLib' }")],
        "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.0.0\"\npath \"CoreLib\"\nlibrary #true\n",
    );
    write_addon(
        &env.served,
        "my-hud",
        &[("MyHud/main.lua", "return { name='MyHud', v=1 }")],
        "id \"my-hud\"\nname \"My HUD\"\nversion \"1.0.0\"\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/motd.txt\"\n}\n",
    );
    write_file(env.served.join("my-hud/MyHud/motd.txt"), "motd v1");

    let signed_v1 = sign_bump(&env.served, &key, &[], None).await;
    assert_eq!(signed_v1.signed.len(), 2);
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    let url = env.start_server().await;
    let shared = env.shared(vec![], true, false);

    app::add_source(&shared, &env.api, "Local", &url, "").await.unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    let install_msg = app::install(&shared, &env.api, &url, "my-hud").await.unwrap();
    assert!(install_msg.contains("Core Lib"), "{install_msg}");
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["CoreLib", "MyHud"]);
    assert_eq!(env.read_addon("MyHud/motd.txt"), "motd v1");

    write_file(env.addons.join("MyHud/.data/prefs.lua"), "return { scale = 1.25 }");
    app::set_enabled(&shared, "core-lib", false).await.unwrap();
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["MyHud"]);

    write_file(
        env.served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { name='MyHud', v=2 }")]),
    );
    write_file(env.served.join("my-hud/MyHud/motd.txt"), "motd v2");
    let signed_v2 = sign_bump(&env.served, &key, &["my-hud"], Some("2.0.0")).await;
    assert_eq!(
        (signed_v2.signed[0].release, signed_v2.signed[0].version.as_str()),
        (Some(2), "2.0.0")
    );
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    let (pending, warnings) = app::preview_updates(&shared, &env.api).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (
            pending[0].id.as_str(),
            pending[0].old_version.as_str(),
            pending[0].new_version.as_str()
        ),
        ("my-hud", "1.0.0", "2.0.0")
    );
    assert!(env.read_addon("MyHud/main.lua").contains("v=1"));

    let update_msg = app::update_all(&shared, &env.api).await.unwrap();
    assert!(update_msg.contains("My HUD"), "{update_msg}");
    assert!(env.read_addon("MyHud/main.lua").contains("v=2"));
    assert_eq!(env.read_addon("MyHud/motd.txt"), "motd v2");
    assert_eq!(env.read_addon("MyHud/.data/prefs.lua"), "return { scale = 1.25 }");
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["MyHud"]);

    write_file(
        env.served.join("my-hud.zip"),
        make_zip(&[("MyHud/main.lua", "return { evil = true }")]),
    );
    assert!(!verify_dir(&env.served).await.unwrap().all_ok());
    let tamper_err = app::update_all(&shared, &env.api).await.unwrap_err().to_string();
    assert!(tamper_err.contains("signature"), "{tamper_err}");
    assert!(env.read_addon("MyHud/main.lua").contains("v=2"));

    let hud_kdl = |ver: &str, rel: u64| {
        format!("id \"my-hud\"\nname \"My HUD\"\nversion \"{ver}\"\nrelease {rel}\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {{\n  file \"MyHud/motd.txt\"\n}}\n")
    };
    write_file(env.served.join("my-hud.kdl"), hud_kdl("1.0.0", 1));
    sign_nobump(&env.served, &key, &["my-hud"]).await;
    let rollback_err = app::update_all(&shared, &env.api).await.unwrap_err().to_string();
    assert!(rollback_err.contains("older release"), "{rollback_err}");
    assert!(env.read_addon("MyHud/main.lua").contains("v=2"));

    write_addon(
        &env.served,
        "my-hud",
        &[("MyHud/main.lua", "return { name='My HUD', v=20 }")],
        &hud_kdl("2.0.0", 2),
    );
    sign_nobump(&env.served, &key, &["my-hud"]).await;
    app::refresh(&shared, &env.api).await.unwrap();
    assert_eq!(find_row(&shared, "my-hud").status, "Changed without a new release");
    assert!(app::update_all(&shared, &env.api).await.is_err());

    let other_key = SigningKey::from_bytes(&[99u8; 32]);
    std::fs::remove_file(env.served.join("publisher.pub")).unwrap();
    write_file(env.served.join("my-hud.kdl"), hud_kdl("3.0.0", 3));
    sign_nobump(&env.served, &other_key, &["my-hud"]).await;
    app::refresh(&shared, &env.api).await.unwrap();
    assert_eq!(find_row(&shared, "my-hud").status, "Not trusted");

    let (reopened, err) = App::open(env.settings_path);
    assert!(err.is_none(), "{err:?}");
    let hud = reopened.settings.addon("my-hud").unwrap();
    assert_eq!((hud.version.as_str(), hud.release), ("2.0.0", Some(2)));
    assert!(reopened.settings.addon("core-lib").unwrap().disabled);
}

#[tokio::test]
async fn https_custom_ca_addon_install_and_client_self_update() {
    let env = TestEnv::new();
    let certs = env.tmp.path().join("certs");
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
    write_file(&ca_pem_path, ca_cert.pem());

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
    let (cert_path, key_path) = (certs.join("server.pem"), certs.join("server.key"));
    write_file(&cert_path, server_cert.pem());
    write_file(&key_path, server_key.serialize_pem());

    let pub_key = SigningKey::from_bytes(&[55u8; 32]);
    write_addon(
        &env.served,
        "secure",
        &[("SecureAddon/main.lua", "return { name='Secure' }")],
        "id \"secure\"\nname \"Secure\"\nversion \"1.0.0\"\npath \"SecureAddon\"\n",
    );
    sign_bump(&env.served, &pub_key, &[], None).await;

    let target = addon_shared::current_target();
    let client_dir = env.served.join(CLIENT_DIR);
    let new_binary = crate::self_update::minimal_valid_binary(&target, b"NEW-HTTPS-CLIENT-BINARY");
    write_file(client_dir.join("add-on-me-new"), &new_binary);
    write_file(
        client_dir.join(CLIENT_RELEASE_FILE),
        format!("version \"9.9.0\"\nrelease 1\nnotes \"HTTPS release\"\ntarget \"{target}\" \"add-on-me-new\"\n"),
    );
    let client_key = SigningKey::from_bytes(&[56u8; 32]);
    sign_client_release_with_options(
        &env.served,
        &client_key,
        &SignOptions {
            bump: true,
            dedicated_client_key: true,
            expires_at: Some("2099-01-01T00:00:00Z".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    let tls = load_tls(&cert_path, &key_path).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with(
        listener,
        env.served.clone(),
        Transport::Https(tls),
        Limits::default(),
        handle,
    ));
    let https_url = format!("https://{addr}");

    assert!(env.api.publisher_key(&https_url).await.is_err());

    let api = Api::with_certificate(Some(&ca_pem_path)).unwrap();
    let shared = env.shared(vec![], false, false);

    app::add_source(&shared, &api, "HTTPS Server", &https_url, "")
        .await
        .unwrap();
    app::refresh(&shared, &api).await.unwrap();
    app::install(&shared, &api, &https_url, "secure").await.unwrap();
    assert!(env.addons.join("SecureAddon/main.lua").is_file());

    app::configure_self_update(&shared, &api, &https_url, "").await.unwrap();
    let check_msg = app::check_app_update(&shared, &api).await.unwrap();
    assert!(check_msg.contains("9.9.0"), "{check_msg}");

    let fake_exe = env.tmp.path().join("bin/add-on-me");
    write_file(&fake_exe, "OLD-BINARY");
    let (replaced, expected_sha, apply_msg) = app::apply_app_update(&shared, &api, fake_exe).await.unwrap();
    assert!(apply_msg.contains("9.9.0"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_binary);
    crate::self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.write_or_recover().settings.self_update.min_release, 2);

    stop.shutdown();
}

#[tokio::test]
async fn discord_role_gated_server_and_client_lifecycle() {
    let (guild_id, member_role, officer_role, user_id) = (
        "111111111111111111",
        "222222222222222222",
        "333333333333333333",
        "444444444444444444",
    );
    let discord = MockDiscordServer::start(
        guild_id,
        "secret-bot-tok",
        vec![MockDiscordUser {
            code: "test-auth-code".into(),
            token: "discord-access-tok".into(),
            id: user_id.into(),
            username: "raider".into(),
            roles: vec![member_role.into()],
        }],
    )
    .await;

    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[71u8; 32]);
    write_addon(
        &env.served,
        "pub-addon",
        &[("PubAddon/main.lua", "return { name = 'Pub' }")],
        "name \"Public\"\npath \"PubAddon\"\n",
    );
    write_addon(
        &env.served,
        "member-addon",
        &[("MemberAddon/main.lua", "return { name = 'Member' }")],
        &format!("name \"Members\"\npath \"MemberAddon\"\nrequire-roles \"{member_role}\"\n"),
    );
    write_addon(
        &env.served,
        "officer-addon",
        &[("OfficerAddon/main.lua", "return { name = 'Officer' }")],
        &format!("name \"Officers\"\npath \"OfficerAddon\"\nrequire-roles \"{officer_role}\"\n"),
    );
    sign_bump(&env.served, &key, &[], None).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    let auth = discord.discord_auth(&server_url, "cid-e2e", Duration::from_secs(5));
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with_auth(
        listener,
        env.served.clone(),
        Transport::DevHttp,
        Limits::default(),
        handle,
        Some(Arc::clone(&auth)),
    ));

    let shared = env.shared(vec![], true, false);
    app::add_source(&shared, &env.api, "Guild", &server_url, "")
        .await
        .unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    assert_eq!(
        shared
            .write_or_recover()
            .rows()
            .into_iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        vec!["pub-addon"]
    );
    assert!(shared
        .write_or_recover()
        .source_auth
        .get(&server_url)
        .is_some_and(|a| a.enabled));

    let user = sign_in_mock_discord(&shared, &env.api, &server_url, "test-auth-code").await;
    assert_eq!(user.username, "raider");

    app::refresh(&shared, &env.api).await.unwrap();
    let rows = shared.write_or_recover().rows();
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert!(
        ids.contains(&"pub-addon") && ids.contains(&"member-addon") && !ids.contains(&"officer-addon"),
        "{ids:?}"
    );
    assert!(rows.iter().find(|r| r.id == "member-addon").unwrap().restricted);
    app::install(&shared, &env.api, &server_url, "member-addon")
        .await
        .unwrap();
    assert!(env.addons.join("MemberAddon/main.lua").is_file());

    discord.set_roles(user_id, vec![member_role.into(), officer_role.into()]);
    auth.expire_role_cache_for_test(false);
    app::refresh(&shared, &env.api).await.unwrap();
    app::install(&shared, &env.api, &server_url, "officer-addon")
        .await
        .unwrap();
    assert!(env.addons.join("OfficerAddon/main.lua").is_file());

    discord.set_roles(user_id, vec![]);
    auth.expire_role_cache_for_test(false);
    app::refresh(&shared, &env.api).await.unwrap();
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
    let env = TestEnv::new();
    let (main_key, data_key_1, data_key_2) = (
        SigningKey::from_bytes(&[81u8; 32]),
        SigningKey::from_bytes(&[82u8; 32]),
        SigningKey::from_bytes(&[83u8; 32]),
    );
    let data_pub_1 = addon_shared::format_public_key(&data_key_1.verifying_key());
    write_addon(
        &env.served,
        "prices",
        &[("Prices/main.lua", "return { name = 'Prices', v = 1 }")],
        &format!(
            "name \"Prices\"\nversion \"1.0.0\"\npath \"Prices\"\ndata-key \"{data_pub_1}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n}}\n"
        ),
    );
    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);

    sign_bump(&env.served, &main_key, &[], None).await;
    sign_data_addons(&env.served, &data_key_1, &[], false, false)
        .await
        .unwrap();
    let v1_data_sig = std::fs::read(env.served.join("prices.data.sig")).unwrap();
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    let url = env.start_server().await;
    let shared = env.shared(vec![], true, false);
    app::add_source(&shared, &env.api, "Market", &url, "").await.unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    app::install(&shared, &env.api, &url, "prices").await.unwrap();
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":100}"#);
    {
        let app = shared.write_or_recover();
        let m = app.settings.addon("prices").unwrap();
        assert_eq!((m.release, m.data_release), (Some(1), Some(1)));
    }

    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":250}"#);
    sign_data_addons(&env.served, &data_key_1, &[], false, false)
        .await
        .unwrap();
    let v2_data_sig = std::fs::read(env.served.join("prices.data.sig")).unwrap();
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    let msg = app::update_all(&shared, &env.api).await.unwrap();
    assert!(msg.contains("synced 1 file"), "{msg}");
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":250}"#);
    {
        let app = shared.write_or_recover();
        let m = app.settings.addon("prices").unwrap();
        assert_eq!((m.release, m.data_release), (Some(1), Some(2)));
    }

    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":999999}"#);
    assert!(!verify_dir(&env.served).await.unwrap().all_ok());
    assert!(app::update_all(&shared, &env.api).await.is_err());
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":250}"#);

    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);
    write_file(env.served.join("prices.data.sig"), &v1_data_sig);
    assert!(verify_dir(&env.served).await.unwrap().all_ok());
    let err = app::update_all(&shared, &env.api).await.unwrap_err().to_string();
    assert!(err.contains("older"), "{err}");
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":250}"#);

    let data_pub_2 = addon_shared::format_public_key(&data_key_2.verifying_key());
    write_file(env.served.join("prices.data.sig"), &v2_data_sig);
    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":500}"#);
    let kdl_text = std::fs::read_to_string(env.served.join("prices.kdl")).unwrap();
    write_file(
        env.served.join("prices.kdl"),
        kdl_text.replace(&data_pub_1, &data_pub_2),
    );
    sign_bump(&env.served, &main_key, &["prices"], Some("1.1.0")).await;
    sign_data_addons(&env.served, &data_key_2, &[], true, true)
        .await
        .unwrap();
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    app::update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":500}"#);
    {
        let app = shared.write_or_recover();
        let m = app.settings.addon("prices").unwrap();
        assert_eq!((m.release, m.data_release), (Some(2), Some(3)));
    }

    app::set_file_sync(&shared, &env.api, &url, "prices", "Prices/prices.json", false)
        .await
        .unwrap();
    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":777}"#);
    sign_data_addons(&env.served, &data_key_2, &[], true, false)
        .await
        .unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    assert_eq!(find_row(&shared, "prices").status, "Up to date");
    app::set_file_sync(&shared, &env.api, &url, "prices", "Prices/prices.json", true)
        .await
        .unwrap();
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":777}"#);
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(4)
    );
}

#[tokio::test]
async fn multi_source_parallel_preview_and_selective_update_with_unreachable_server() {
    let env = TestEnv::new();
    let (served_a, served_b) = (env.tmp.path().join("served_a"), env.tmp.path().join("served_b"));
    let (key_a, key_b) = (SigningKey::from_bytes(&[91u8; 32]), SigningKey::from_bytes(&[92u8; 32]));

    write_addon(
        &served_a,
        "addon-a",
        &[("AddonA/main.lua", "return { v = 1 }")],
        "name \"Addon A\"\nversion \"1.0\"\npath \"AddonA\"\n",
    );
    sign_bump(&served_a, &key_a, &[], None).await;
    write_addon(
        &served_b,
        "addon-b",
        &[("AddonB/main.lua", "return { v = 1 }")],
        "name \"Addon B\"\nversion \"1.0\"\npath \"AddonB\"\n",
    );
    sign_bump(&served_b, &key_b, &[], None).await;

    let (url_a, url_b) = (
        start_addon_server(served_a.clone()).await,
        start_addon_server(served_b.clone()).await,
    );
    let shared = env.shared(vec![], true, false);

    app::add_source(&shared, &env.api, "Server A", &url_a, "")
        .await
        .unwrap();
    app::add_source(&shared, &env.api, "Server B", &url_b, "")
        .await
        .unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    app::install(&shared, &env.api, &url_a, "addon-a").await.unwrap();
    app::install(&shared, &env.api, &url_b, "addon-b").await.unwrap();

    shared
        .write_or_recover()
        .settings
        .sources
        .push(src("Dead Server", "http://127.0.0.1:9"));

    write_file(
        served_a.join("addon-a.zip"),
        make_zip(&[("AddonA/main.lua", "return { v = 2 }")]),
    );
    sign_bump(&served_a, &key_a, &["addon-a"], Some("2.0")).await;
    write_file(
        served_b.join("addon-b.zip"),
        make_zip(&[("AddonB/main.lua", "return { v = 2 }")]),
    );
    sign_bump(&served_b, &key_b, &["addon-b"], Some("2.0")).await;

    let (pending, warnings) = app::preview_updates(&shared, &env.api).await.unwrap();
    assert_eq!(warnings.len(), 1, "expected 1 warning for dead server: {warnings:?}");
    let pending_ids: HashSet<String> = pending.into_iter().map(|u| u.id).collect();
    assert_eq!(
        pending_ids,
        ["addon-a", "addon-b"].into_iter().map(String::from).collect()
    );

    let only_a: HashSet<String> = ["addon-a".to_string()].into_iter().collect();
    let _ = app::update_selected(&shared, &env.api, Some(&only_a)).await;
    assert!(env.read_addon("AddonA/main.lua").contains("v = 2"));
    assert!(env.read_addon("AddonB/main.lua").contains("v = 1"));
}

#[tokio::test]
async fn profile_export_and_import_across_clean_client_with_real_server() {
    let env = TestEnv::new();
    let (addons_1, addons_2) = (env.tmp.path().join("AddOns1"), env.tmp.path().join("AddOns2"));
    let key = SigningKey::from_bytes(&[95u8; 32]);

    write_addon(
        &env.served,
        "core-lib",
        &[("CoreLib/main.lua", "return { name='CoreLib' }")],
        "name \"Core Lib\"\nversion \"1.0\"\npath \"CoreLib\"\nlibrary #true\n",
    );
    write_addon(
        &env.served,
        "my-hud",
        &[("MyHud/main.lua", "return { name='MyHud' }")],
        "name \"My HUD\"\nversion \"1.0\"\npath \"MyHud\"\ndependencies \"CoreLib\"\nsync {\n  file \"MyHud/news.txt\"\n  file \"MyHud/opt.json\"\n}\n",
    );
    write_file(env.served.join("my-hud/MyHud/news.txt"), "latest news");
    write_file(env.served.join("my-hud/MyHud/opt.json"), r#"{"opt":true}"#);
    sign_bump(&env.served, &key, &[], None).await;

    let url = env.start_server().await;

    let client_1 = new_signed_client(env.tmp.path().join("client1.kdl"), &addons_1, true);
    app::add_source(&client_1, &env.api, "My Server", &url, "")
        .await
        .unwrap();
    app::refresh(&client_1, &env.api).await.unwrap();
    app::set_file_sync(&client_1, &env.api, &url, "my-hud", "MyHud/opt.json", false)
        .await
        .unwrap();
    app::install(&client_1, &env.api, &url, "my-hud").await.unwrap();
    app::set_enabled(&client_1, "core-lib", false).await.unwrap();

    let profile_path = env.tmp.path().join("exported-profile.kdl");
    client_1.write_or_recover().export_profile(&profile_path).unwrap();

    let client_2 = new_signed_client(env.tmp.path().join("client2.kdl"), &addons_2, true);
    let preview = app::preview_import_profile(&client_2, profile_path.clone())
        .await
        .unwrap();
    assert!(!preview.has_unpinned_sources);
    assert!(preview
        .items
        .iter()
        .any(|s| s.contains("Add signed source") && s.contains(&url)));
    assert!(preview.items.iter().any(|s| s.contains("Install addon: my-hud")));
    assert!(client_2.write_or_recover().settings.sources.is_empty());

    write_file(&profile_path, "source \"Evil\" \"https://evil.example.invalid\"\n");
    let summary = app::import_reviewed_profile(&client_2, &env.api, preview)
        .await
        .unwrap();
    assert!(
        summary.contains("2 addons") || summary.contains("Installed 2"),
        "{summary}"
    );

    assert!(addons_2.join("CoreLib/main.lua").is_file() && addons_2.join("MyHud/main.lua").is_file());
    assert_eq!(addons_txt::list(&addons_2).unwrap(), vec!["MyHud"]);
    assert_eq!(
        std::fs::read_to_string(addons_2.join("MyHud/news.txt")).unwrap(),
        "latest news"
    );
    assert!(!addons_2.join("MyHud/opt.json").exists());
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

    let addons_3 = env.tmp.path().join("client3_addons");
    let client_3 = new_signed_client(env.tmp.path().join("client3.kdl"), &addons_3, true);
    app::add_source(&client_3, &env.api, "Guild", &url, "").await.unwrap();
    let upper_profile = env.tmp.path().join("upper-profile.kdl");
    let upper_url = url.to_ascii_uppercase();
    write_file(
        &upper_profile,
        format!("source \"Guild\" url=\"{upper_url}\"\naddon \"core-lib\" source=\"{upper_url}\"\n"),
    );
    let imp3 = app::import_profile(&client_3, &env.api, upper_profile).await.unwrap();
    assert!(imp3.contains("installed 1 addon"), "{imp3}");
    assert!(addons_3.join("CoreLib/main.lua").is_file());
}

#[tokio::test]
async fn github_releases_signed_self_update_round_trip() {
    use axum::{http::StatusCode, response::Redirect, routing::get, Router};

    let env = TestEnv::new();
    let staging = env.tmp.path().join("staging");
    let client_dir = staging.join(CLIENT_DIR);
    let target = addon_shared::current_target();
    let asset_name = addon_shared::github_client_asset_name(&target);
    let new_binary = crate::self_update::minimal_valid_binary(&target, b"NEW-GITHUB-RELEASE-BINARY");
    write_file(client_dir.join(&asset_name), &new_binary);
    write_file(
        client_dir.join(CLIENT_RELEASE_FILE),
        format!(
            "version \"9.9.9\"\nrelease 42\nnotes \"Signed GitHub release\"\ntarget \"{target}\" \"{asset_name}\"\n"
        ),
    );
    let key = SigningKey::from_bytes(&[77u8; 32]);
    let signed = sign_client_release_with_options(
        &staging,
        &key,
        &SignOptions {
            dedicated_client_key: true,
            ..Default::default()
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

    let asset_route = format!("/plushie-aa/add-on-me/releases/download/v9.9.9/{asset_name}");
    let asset_target = format!("/assets/{asset_name}");
    let asset_target_redir = asset_target.clone();
    let pub_for_srv = pub_key_text.clone();
    let bin_for_srv = new_binary.clone();
    let (mock_gh, _task) = spawn_router(
        Router::new()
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
                    let m = manifest_json.clone();
                    async move { m }
                }),
            )
            .route(
                &asset_route,
                get(move || {
                    let d = asset_target_redir.clone();
                    async move { Redirect::temporary(&d) }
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
            ),
    )
    .await;

    let shared = env.shared(vec![], false, false);
    shared.write_or_recover().github_web_url = mock_gh;

    let saved_msg = app::configure_self_update(
        &shared,
        &env.api,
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

    let check_msg = app::check_app_update(&shared, &env.api).await.unwrap();
    assert!(check_msg.contains("v9.9.9"), "{check_msg}");
    assert_eq!(
        shared.write_or_recover().available_app_update.as_ref().unwrap().notes,
        "Signed GitHub release"
    );

    let exe_path = env.tmp.path().join("bin").join(&asset_name);
    write_file(&exe_path, b"OLD-CLIENT-BINARY");
    let (replaced, expected_sha, apply_msg) = app::apply_app_update(&shared, &env.api, exe_path).await.unwrap();
    assert!(apply_msg.contains("v9.9.9"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_binary);
    crate::self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.write_or_recover().settings.self_update.min_release, 42);

    for (repo_url, expected) in [
        ("https://github.com/plushie-aa/tampered", "signature"),
        ("https://github.com/plushie-aa/evil-redir", "off-origin"),
    ] {
        shared.write_or_recover().settings.self_update.url = Some(repo_url.into());
        let err = app::check_app_update(&shared, &env.api).await.unwrap_err().to_string();
        assert!(
            err.contains(expected) || (expected == "signature" && err.contains("refused")),
            "{repo_url}: {err}"
        );
    }

    shared.write_or_recover().settings.self_update.url = Some("https://github.com/plushie-aa/empty".into());
    assert!(app::check_app_update(&shared, &env.api)
        .await
        .unwrap()
        .contains("up to date"));
}

#[tokio::test]
async fn per_server_publishing_author_keys_collaborators_and_moderator_review_lifecycle() {
    let (guild_id, reviewer_role, alice_id, bob_id, mod_id) = (
        "111111111111111111",
        "999999999999999999",
        "222222222222222222",
        "333333333333333333",
        "444444444444444444",
    );
    let discord = MockDiscordServer::start(
        guild_id,
        "pub-bot-tok",
        vec![
            MockDiscordUser {
                code: "code-alice".into(),
                token: "tok-alice".into(),
                id: alice_id.into(),
                username: "alice".into(),
                roles: vec![],
            },
            MockDiscordUser {
                code: "code-bob".into(),
                token: "tok-bob".into(),
                id: bob_id.into(),
                username: "bob".into(),
                roles: vec![],
            },
            MockDiscordUser {
                code: "code-mod".into(),
                token: "tok-mod".into(),
                id: mod_id.into(),
                username: "moderator".into(),
                roles: vec![reviewer_role.into()],
            },
        ],
    )
    .await;

    let env = TestEnv::new();
    let server_key = SigningKey::from_bytes(&[83u8; 32]);
    write_file(
        env.served.join(addon_server::PUBLISHER_KEY_FILE),
        format!("{}\n", addon_shared::format_public_key(&server_key.verifying_key())),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_url = format!("http://{}", listener.local_addr().unwrap());
    let auth = discord.discord_auth(&server_url, "cid-pub", Duration::from_secs(60));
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
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(serve_with_options(
        listener,
        env.served.clone(),
        Transport::DevHttp,
        Limits::default(),
        handle,
        Some(auth),
        Some(publish),
    ));

    let sign_in = |label: &'static str, code: &'static str| {
        let dir = env.tmp.path().join(label);
        let server_url = server_url.clone();
        let api = env.api.clone();
        async move {
            let addons_dir = dir.join("AddOns");
            std::fs::create_dir_all(&addons_dir).unwrap();
            let shared = new_signed_client(dir.join("settings.kdl"), &addons_dir, true);
            app::add_source(&shared, &api, "Guild", &server_url, "").await.unwrap();
            app::refresh(&shared, &api).await.unwrap();
            let user = sign_in_mock_discord(&shared, &api, &server_url, code).await;
            assert!(!user.id.is_empty());
            shared
        }
    };
    let alice = sign_in("alice", "code-alice").await;
    let bob = sign_in("bob", "code-bob").await;
    let moderator = sign_in("mod", "code-mod").await;

    let zip_v1 = env.tmp.path().join("cool-v1.zip");
    write_file(
        &zip_v1,
        make_zip(&[(
            "CoolAddon/main.lua",
            "return { name = 'Cool Addon', version = '1.0.0', author = 'alice', OnLoad = function() end }",
        )]),
    );
    let draft_v1 = PublishDraft {
        description: "First version".into(),
        author: "alice".into(),
        tags: vec!["ui".into()],
        notes: "Initial release".into(),
        ..draft("cool-addon", "Cool Addon", "1.0.0", "CoolAddon", &zip_v1)
    };
    let sub_resp = app::publish::submit_addon(&alice, &env.api, &server_url, draft_v1)
        .await
        .unwrap();
    assert_eq!(sub_resp.status, "pending_review");
    let submission_id = sub_resp.submission_id.expect("pending submission id");
    assert!(alice
        .write_or_recover()
        .credentials
        .get_author_key(&server_url)
        .is_some());

    app::refresh(&alice, &env.api).await.unwrap();
    assert!(alice.write_or_recover().rows().is_empty());
    assert!(
        app::publish::review_submission(&alice, &env.api, &server_url, &submission_id, true, "self")
            .await
            .is_err()
    );

    let mod_status = app::publish::fetch_publish_status(&moderator, &env.api, &server_url)
        .await
        .unwrap();
    assert!(mod_status.is_reviewer);
    assert_eq!(mod_status.pending_reviews.len(), 1);
    assert_eq!(mod_status.pending_reviews[0].submission_id, submission_id);

    let alice_tok = alice.write_or_recover().credentials.get(&server_url).unwrap();
    let mod_tok = moderator.write_or_recover().credentials.get(&server_url).unwrap();
    assert!(env
        .api
        .publish_inspect_submission_files(&server_url, &alice_tok, true, &submission_id)
        .await
        .is_err());
    let inspected = env
        .api
        .publish_inspect_submission_files(&server_url, &mod_tok, true, &submission_id)
        .await
        .unwrap();
    assert_eq!(
        (
            inspected.addon_id.as_str(),
            inspected.files.len(),
            inspected.files[0].path.as_str()
        ),
        ("cool-addon", 1, "CoolAddon/main.lua")
    );
    assert!(inspected.files[0]
        .preview
        .as_deref()
        .unwrap_or("")
        .contains("Cool Addon"));

    let staged_zip_bytes = env
        .api
        .publish_download_submission_zip(&server_url, &mod_tok, true, &submission_id)
        .await
        .unwrap();
    assert_eq!(staged_zip_bytes, std::fs::read(&zip_v1).unwrap());
    let offline_zip = env.tmp.path().join("cool-addon-v1.0.0.zip");
    let dl_msg = app::publish::download_submission_zip(&moderator, &env.api, &server_url, &submission_id, &offline_zip)
        .await
        .unwrap();
    assert!(dl_msg.contains("Saved submission zip"), "{dl_msg}");
    assert_eq!(std::fs::read(&offline_zip).unwrap(), staged_zip_bytes);

    let approve_msg = app::publish::review_submission(&moderator, &env.api, &server_url, &submission_id, true, "LGTM")
        .await
        .unwrap();
    assert!(approve_msg.contains("release 1"), "{approve_msg}");

    let kdl_path = env.served.join("cool-addon.kdl");
    let mut kdl_text = std::fs::read_to_string(&kdl_path).unwrap();
    kdl_text.push_str("warning \"Operator security notice\"\n");
    write_file(&kdl_path, kdl_text);

    app::refresh(&bob, &env.api).await.unwrap();
    let bob_rows = bob.write_or_recover().rows();
    assert_eq!(bob_rows.len(), 1);
    assert_eq!(
        (bob_rows[0].id.as_str(), bob_rows[0].version.as_str()),
        ("cool-addon", "1.0.0")
    );

    let zip_v2 = env.tmp.path().join("cool-v2.zip");
    write_file(
        &zip_v2,
        make_zip(&[(
            "CoolAddon/main.lua",
            "return { name = 'Cool Addon', version = '1.1.0', author = 'alice', OnLoad = function() end }",
        )]),
    );
    let draft_v2 = PublishDraft {
        description: "Updated by Bob".into(),
        author: "alice".into(),
        tags: vec!["ui".into()],
        ..draft("cool-addon", "Cool Addon", "1.1.0", "CoolAddon", &zip_v2)
    };
    let err = app::publish::submit_addon(&bob, &env.api, &server_url, draft_v2.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("collaborator"), "{err}");

    let req_msg = app::publish::request_collaborator(&alice, &env.api, &server_url, "cool-addon", bob_id, "bob")
        .await
        .unwrap();
    assert!(req_msg.contains("awaiting moderator approval"), "{req_msg}");
    assert!(
        app::publish::submit_addon(&bob, &env.api, &server_url, draft_v2.clone())
            .await
            .is_err()
    );

    let mod_status = app::publish::fetch_publish_status(&moderator, &env.api, &server_url)
        .await
        .unwrap();
    assert_eq!(mod_status.pending_collaborator_reviews.len(), 1);
    let req_id = mod_status.pending_collaborator_reviews[0].request_id.clone();
    app::publish::review_collaborator(&moderator, &env.api, &server_url, &req_id, true, "trusted")
        .await
        .unwrap();

    let update_resp = app::publish::submit_addon(&bob, &env.api, &server_url, draft_v2)
        .await
        .unwrap();
    assert_eq!(
        (update_resp.status.as_str(), update_resp.release),
        ("published", Some(2))
    );
    assert!(std::fs::read_to_string(&kdl_path)
        .unwrap()
        .contains("warning \"Operator security notice\""));

    app::refresh(&alice, &env.api).await.unwrap();
    assert!(app::install(&alice, &env.api, &server_url, "cool-addon")
        .await
        .unwrap()
        .contains("1.1.0"));

    let hist = env
        .api
        .publish_addon_history(&server_url, &alice_tok, true, "cool-addon")
        .await
        .unwrap();
    assert_eq!(
        (
            hist.current_release,
            hist.history.len(),
            hist.history[0].release,
            hist.history[0].version.as_str()
        ),
        (2, 1, 1, "1.0.0")
    );

    let rb_resp = env
        .api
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
    assert_eq!((rb_resp.status.as_str(), rb_resp.release), ("rolled_back", Some(3)));

    app::publish::remove_collaborator(&alice, &env.api, &server_url, "cool-addon", bob_id)
        .await
        .unwrap();
    let draft_v3 = draft("cool-addon", "Cool Addon", "1.2.0", "CoolAddon", &zip_v2);
    assert!(app::publish::submit_addon(&bob, &env.api, &server_url, draft_v3)
        .await
        .is_err());

    let xfer = env
        .api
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

    let unpub = env
        .api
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
    assert!(!env.served.join("cool-addon.zip").exists());

    let actions: Vec<String> = std::fs::read_to_string(env.served.join(".publish/audit.jsonl"))
        .unwrap()
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["action"]
                .as_str()
                .unwrap()
                .to_string()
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
    let h = start_dev_publish_harness(77, "999000000000000001", "100000000000000001", "dev-local", "Local Dev").await;

    {
        let app_guard = h.shared.write_or_recover();
        assert!(app_guard.credentials.get(&h.server_url).is_none());
        assert!(app::publish::is_dev_auth_session(&app_guard, &h.server_url));
    }

    app::publish::link_author_key(&h.shared, &h.env.api, &h.server_url, false)
        .await
        .unwrap();

    let draft_zip = h.env.tmp.path().join("LocalDevAddon.zip");
    write_file(
        &draft_zip,
        make_zip(&[(
            "LocalDevAddon/main.lua",
            "return { name = 'Local Dev Addon', version = '1.0.0', OnLoad = function() end }",
        )]),
    );
    let sub = app::publish::submit_addon(
        &h.shared,
        &h.env.api,
        &h.server_url,
        draft(
            "local-dev-addon",
            "Local Dev Addon",
            "1.0.0",
            "LocalDevAddon",
            &draft_zip,
        ),
    )
    .await
    .unwrap();
    assert_eq!(sub.status, "pending_review");
    let sub_id = sub.submission_id.unwrap();

    let verify_pending = verify_dir_with_publish(&h.env.served, Some(&h.env.served.join(".publish")))
        .await
        .unwrap();
    assert!(verify_pending.all_ok(), "{verify_pending:?}");

    let st = app::publish::fetch_publish_status(&h.shared, &h.env.api, &h.server_url)
        .await
        .unwrap();
    assert!(st.is_reviewer && st.pending_reviews.len() == 1);

    app::publish::review_submission(&h.shared, &h.env.api, &h.server_url, &sub_id, true, "lgtm")
        .await
        .unwrap();
    app::refresh(&h.shared, &h.env.api).await.unwrap();
    app::install(&h.shared, &h.env.api, &h.server_url, "local-dev-addon")
        .await
        .unwrap();
    assert!(h.env.addons.join("LocalDevAddon/main.lua").is_file());

    let folder_addon = h.env.tmp.path().join("Notify");
    write_file(folder_addon.join(".git/HEAD"), b"ref: refs/heads/main\n");
    write_file(folder_addon.join(".data/user.lua"), b"broken lua ignored");
    write_file(
        folder_addon.join("main.lua"),
        b"return { name = 'Notify', author = 'Plushie', version = '2.0.0', desc = 'Away alerts', OnLoad = function() end }",
    );
    write_file(folder_addon.join("away.lua"), b"{ enabled = true, msg = 'AFK' }");
    write_file(
        folder_addon.join("addon.kdl"),
        b"tags \"chat\" \"qol\"\nkeywords \"afk\" \"alert\"\ndependencies \"local-dev-addon\"\nlibrary #true\nkofi \"plushie\"\nrepo \"plushie-aa/notify\"\nbranch \"main\"\n",
    );
    write_file(folder_addon.join("icon.png"), make_png(1, 1));

    let inspected = app::publish::inspect_draft_source(&folder_addon).unwrap();
    assert!(inspected.is_folder && inspected.suggested_id == "notify");
    assert_eq!(inspected.icon_path, folder_addon.join("icon.png").to_string_lossy());

    let folder_sub = app::publish::submit_addon(
        &h.shared,
        &h.env.api,
        &h.server_url,
        PublishDraft {
            zip_path: format!("\"{}\"", folder_addon.display()),
            icon_path: inspected.icon_path.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(folder_sub.status, "pending_review");
    app::publish::review_submission(
        &h.shared,
        &h.env.api,
        &h.server_url,
        &folder_sub.submission_id.unwrap(),
        true,
        "approved",
    )
    .await
    .unwrap();

    app::refresh(&h.shared, &h.env.api).await.unwrap();
    {
        let app_guard = h.shared.write_or_recover();
        let entry = &app_guard
            .remote
            .get(&h.server_url)
            .unwrap()
            .as_ref()
            .unwrap()
            .iter()
            .find(|r| r.info.id == "notify")
            .unwrap()
            .info;
        assert_eq!(
            (
                entry.name.as_str(),
                entry.version.as_str(),
                entry.author.as_str(),
                entry.description.as_str(),
                entry.repo.as_str(),
                entry.branch.as_str()
            ),
            ("Notify", "2.0.0", "Plushie", "Away alerts", "plushie-aa/notify", "main")
        );
        assert_eq!(entry.tags, vec!["chat".to_string(), "qol".to_string()]);
        assert!(entry.icon.is_some());
    }
    app::install(&h.shared, &h.env.api, &h.server_url, "notify")
        .await
        .unwrap();
    assert!(h.env.addons.join("Notify/main.lua").is_file() && h.env.addons.join("Notify/away.lua").is_file());

    let motd_file = h.env.tmp.path().join("motd.txt");
    let prices_file = h.env.tmp.path().join("prices.json");
    let bad_lua = h.env.tmp.path().join("script.lua");
    let pure_lua = h.env.tmp.path().join("live_away.lua");
    let bad_exe = h.env.tmp.path().join("helper.exe");
    write_file(&motd_file, b"Hello from server sync!");
    write_file(&prices_file, br#"{"gold":100}"#);
    write_file(&bad_lua, b"return { run = function() os.execute('calc') end }");
    write_file(&pure_lua, b"{ enabled = true, threshold = -5, msg = 'AFK' }");
    write_file(&bad_exe, b"MZfake");

    let upsert = |file: &Path, target: &'static str, live: bool| {
        let shared = h.shared.clone();
        let api = h.env.api.clone();
        let server_url = h.server_url.clone();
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

    assert!(upsert(&bad_lua, "script.lua", true).await.is_err());
    assert!(upsert(&pure_lua, "main.lua", true).await.is_err());
    upsert(&pure_lua, "live_away.lua", true).await.unwrap();
    assert!(upsert(&bad_exe, "helper.exe", false).await.is_err());

    upsert(&motd_file, "./notify/Motd.txt", false).await.unwrap();
    upsert(&motd_file, "motd.txt", false).await.unwrap();
    upsert(&prices_file, ".data/prices.json", true).await.unwrap();

    let st_after_sync = app::publish::fetch_publish_status(&h.shared, &h.env.api, &h.server_url)
        .await
        .unwrap();
    let notify_summary = st_after_sync.my_addons.iter().find(|a| a.id == "notify").unwrap();
    assert_eq!(notify_summary.author, "Plushie");
    assert_eq!(notify_summary.keywords, vec!["afk".to_string(), "alert".to_string()]);
    assert_eq!(notify_summary.dependencies, vec!["local-dev-addon".to_string()]);
    assert!(notify_summary.library && notify_summary.kofi == "plushie" && notify_summary.sync_files.len() == 3);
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

    let colliding_zip = h.env.tmp.path().join("notify-colliding.zip");
    write_file(
        &colliding_zip,
        make_zip(&[
            (
                "Notify/main.lua",
                "return { name = 'Notify', author = 'Plushie', version = '2.0.1', OnLoad = function() end }",
            ),
            ("Notify/motd.txt", "collides with synced file"),
        ]),
    );
    assert!(app::publish::submit_addon(
        &h.shared,
        &h.env.api,
        &h.server_url,
        draft("notify", "Notify", "2.0.1", "Notify", &colliding_zip)
    )
    .await
    .is_err());
    let rel_before_live = notify_summary.release;

    write_file(&prices_file, br#"{"gold":250}"#);
    upsert(&prices_file, "Notify/.data/prices.json", true).await.unwrap();
    let st_after_live = app::publish::fetch_publish_status(&h.shared, &h.env.api, &h.server_url)
        .await
        .unwrap();
    assert_eq!(
        st_after_live
            .my_addons
            .iter()
            .find(|a| a.id == "notify")
            .unwrap()
            .release,
        rel_before_live
    );

    app::refresh(&h.shared, &h.env.api).await.unwrap();
    app::install(&h.shared, &h.env.api, &h.server_url, "notify")
        .await
        .unwrap();
    assert_eq!(h.env.read_addon("Notify/motd.txt"), "Hello from server sync!");
    assert_eq!(h.env.read_addon("Notify/.data/prices.json"), r#"{"gold":250}"#);
    assert_eq!(
        h.env.read_addon("Notify/live_away.lua"),
        "{ enabled = true, threshold = -5, msg = 'AFK' }"
    );

    app::publish::remove_sync_file(&h.shared, &h.env.api, &h.server_url, "notify", "Notify/motd.txt")
        .await
        .unwrap();
    app::publish::remove_sync_file(&h.shared, &h.env.api, &h.server_url, "notify", "Notify/live_away.lua")
        .await
        .unwrap();
    let st_after_rm = app::publish::fetch_publish_status(&h.shared, &h.env.api, &h.server_url)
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

    let pub_dir = h.env.served.join(".publish");
    assert!(verify_dir_with_publish(&h.env.served, Some(&pub_dir))
        .await
        .unwrap()
        .all_ok());

    let before_remove_dr = addon_server::read_addon(&h.env.served, "notify")
        .await
        .unwrap()
        .unwrap()
        .data_release
        .unwrap();
    assert!(before_remove_dr >= 2);
    app::publish::remove_sync_file(
        &h.shared,
        &h.env.api,
        &h.server_url,
        "notify",
        "Notify/.data/prices.json",
    )
    .await
    .unwrap();
    app::refresh(&h.shared, &h.env.api).await.unwrap();
    app::install(&h.shared, &h.env.api, &h.server_url, "notify")
        .await
        .unwrap();
    assert_eq!(
        h.shared
            .write_or_recover()
            .settings
            .addon("notify")
            .unwrap()
            .data_release,
        Some(before_remove_dr)
    );

    write_file(&prices_file, r#"{"gold":150}"#);
    upsert(&prices_file, ".data/prices.json", true).await.unwrap();
    let after_readd_dr = addon_server::read_addon(&h.env.served, "notify")
        .await
        .unwrap()
        .unwrap()
        .data_release
        .unwrap();
    assert!(
        after_readd_dr > before_remove_dr,
        "expected monotonic data_release > {before_remove_dr}, got {after_readd_dr}"
    );
    app::refresh(&h.shared, &h.env.api).await.unwrap();
    app::install(&h.shared, &h.env.api, &h.server_url, "notify")
        .await
        .unwrap();
    assert_eq!(
        h.shared
            .write_or_recover()
            .settings
            .addon("notify")
            .unwrap()
            .data_release,
        Some(after_readd_dr)
    );

    let file_resp = reqwest::Client::new()
        .get(format!(
            "{}/api/addons/notify/files/Notify/.data/prices.json",
            h.server_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(file_resp.status(), reqwest::StatusCode::OK);
    let cc = file_resp
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cc.contains("no-store"), "{cc:?}");

    let external_dk_pub = addon_shared::format_public_key(&SigningKey::from_bytes(&[99u8; 32]).verifying_key());
    let kdl_path = h.env.served.join("notify.kdl");
    let orig_kdl = std::fs::read_to_string(&kdl_path).unwrap();
    let patched_kdl = addon_shared::config::set_kdl_top_level_node(
        &orig_kdl,
        "data-key",
        &format!("data-key {}", addon_shared::kdl_quote(&external_dk_pub)),
    );
    write_file(&kdl_path, &patched_kdl);
    assert!(upsert(&prices_file, "Notify/.data/prices.json", false).await.is_err());
    assert!(app::publish::remove_sync_file(
        &h.shared,
        &h.env.api,
        &h.server_url,
        "notify",
        "Notify/.data/prices.json"
    )
    .await
    .is_err());
    write_file(&kdl_path, &orig_kdl);

    h.stop.shutdown();
}

#[tokio::test]
async fn live_file_expiry_dedicated_publish_data_key_and_pending_release_isolation() {
    let env = TestEnv::new();
    let main_key = SigningKey::from_bytes(&[101u8; 32]);
    let data_key = SigningKey::from_bytes(&[102u8; 32]);
    let data_pub = addon_shared::format_public_key(&data_key.verifying_key());

    write_addon(
        &env.served,
        "prices",
        &[("Prices/main.lua", "return { name = 'Prices', version = '1.0.0', OnLoad = function() end }")],
        &format!(
            "name \"Prices\"\nversion \"1.0.0\"\npath \"Prices\"\ndata-key \"{data_pub}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n}}\n"
        ),
    );
    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":100}"#);
    sign_bump(&env.served, &main_key, &[], None).await;

    sign_data_addons_with_expiry(&env.served, &data_key, &[], false, true, Some("2020-01-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(!verify_dir(&env.served).await.unwrap().all_ok());

    sign_data_addons_with_expiry(&env.served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    let url = env.start_server().await;
    let shared = env.shared(vec![], true, false);
    app::add_source(&shared, &env.api, "Market", &url, "").await.unwrap();
    app::refresh(&shared, &env.api).await.unwrap();
    app::install(&shared, &env.api, &url, "prices").await.unwrap();
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":100}"#);

    write_addon(
        &env.served,
        "prices",
        &[("Prices/main.lua", "return { name = 'Prices', version = '2.0.0', OnLoad = function() end }")],
        &format!(
            "name \"Prices\"\nversion \"2.0.0\"\nrelease 1\npath \"Prices\"\ndata-key \"{data_pub}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n  file \"Prices/new_live.json\" live=#true\n}}\n"
        ),
    );
    write_file(env.served.join("prices/Prices/prices.json"), r#"{"gold":300}"#);
    write_file(env.served.join("prices/Prices/new_live.json"), r#"{"new":true}"#);
    sign_bump(&env.served, &main_key, &[], None).await;
    sign_data_addons_with_expiry(&env.served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
        .await
        .unwrap();
    assert!(verify_dir(&env.served).await.unwrap().all_ok());

    shared.write_or_recover().source_last_fetched.clear();
    app::background_update_check(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Prices/prices.json"), r#"{"gold":300}"#);
    assert!(!env.addons.join("Prices/new_live.json").exists());

    app::update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Prices/new_live.json"), r#"{"new":true}"#);

    write_file(
        env.served.join("prices.kdl"),
        format!(
            "name \"Prices\"\nversion \"2.0.0\"\nrelease 2\npath \"Prices\"\ndata-key \"{data_pub}\"\nsync {{\n  file \"Prices/prices.json\" live=#true\n  file \"Prices/new_live.json\" live=#true\n  file \"Prices/table.lua\" live=#true\n}}\n"
        ),
    );
    write_file(env.served.join("prices/Prices/table.lua"), "{ ok = true }");
    sign_bump(&env.served, &main_key, &[], None).await;
    sign_data_addons_with_expiry(&env.served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
        .await
        .unwrap();
    app::update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Prices/table.lua"), "{ ok = true }");

    write_file(
        env.served.join("prices/Prices/table.lua"),
        "return { pwn = function() os.execute('calc') end }",
    );
    assert!(
        sign_data_addons_with_expiry(&env.served, &data_key, &[], false, true, Some("2099-01-01T00:00:00Z"))
            .await
            .is_err()
    );

    let mut compromised = addon_server::read_addon(&env.served, "prices").await.unwrap().unwrap();
    let next_dr = compromised.data_release.unwrap_or(0) + 1;
    compromised.data_release = Some(next_dr);
    compromised.data_expires_at = Some("2099-01-01T00:00:00Z".into());
    compromised.data_signature = None;
    let forged_sig = addon_shared::sign_data(&compromised, &data_key);
    write_file(
        env.served.join("prices.data.sig"),
        addon_shared::config::format_data_signature_file_with_expiry(
            next_dr,
            &forged_sig,
            Some("2099-01-01T00:00:00Z"),
        ),
    );

    shared.write_or_recover().source_last_fetched.clear();
    let _ = app::background_update_check(&shared, &env.api).await;
    assert_eq!(env.read_addon("Prices/table.lua"), "{ ok = true }");
}

#[tokio::test]
async fn publish_auto_detects_and_syncs_kdl_live_files() {
    let h = start_dev_publish_harness(
        88,
        "999000000000000088",
        "100000000000000088",
        "sync-author",
        "Sync Dev",
    )
    .await;
    app::publish::link_author_key(&h.shared, &h.env.api, &h.server_url, false)
        .await
        .unwrap();

    let addon_dir = h.env.tmp.path().join("AutoSync");
    write_file(
        addon_dir.join("main.lua"),
        b"return { name = 'AutoSync', author = 'SyncAuthor', version = '1.0.0', OnLoad = function() end }",
    );
    write_file(
        addon_dir.join("addon.kdl"),
        b"name \"AutoSync\"\nversion \"1.0.0\"\nsync {\n  file \"GuildList.txt\" to=\"AutoSync/.data/synced/GuildList.txt\" live=#true\n  file \"AutoSync/motd.txt\"\n  file \"Missing.txt\" to=\"AutoSync/.data/synced/Missing.txt\" live=#true\n}\n",
    );
    write_file(addon_dir.join(".data/GuildList.txt"), b"{\n    \"Tilikum\",\n}\n");
    write_file(addon_dir.join("motd.txt"), b"Welcome to AutoSync!");

    let inspected = app::publish::inspect_draft_source(&addon_dir).unwrap();
    assert_eq!(
        (inspected.suggested_id.as_str(), inspected.sync_files.len()),
        ("autosync", 3)
    );
    assert_eq!(inspected.sync_files[0].target, "AutoSync/.data/synced/GuildList.txt");
    assert!(
        inspected.sync_files[0].live
            && inspected.sync_files[0].included
            && inspected.sync_files[0].file_path.ends_with("GuildList.txt")
    );
    assert_eq!(inspected.sync_files[1].target, "AutoSync/motd.txt");
    assert!(!inspected.sync_files[1].live && inspected.sync_files[1].included);
    assert_eq!(inspected.sync_files[2].target, "AutoSync/.data/synced/Missing.txt");
    assert!(!inspected.sync_files[2].included && inspected.sync_files[2].file_path.is_empty());

    let sub = app::publish::submit_addon(
        &h.shared,
        &h.env.api,
        &h.server_url,
        PublishDraft {
            zip_path: addon_dir.display().to_string(),
            sync_files: inspected.sync_files.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(sub.status, "pending_review");
    let sub_id = sub.submission_id.unwrap();

    let pub_dir = h.env.served.join(".publish");
    assert!(verify_dir_with_publish(&h.env.served, Some(&pub_dir))
        .await
        .unwrap()
        .all_ok());

    let status = app::publish::fetch_publish_status(&h.shared, &h.env.api, &h.server_url)
        .await
        .unwrap();
    let pending = status
        .pending_reviews
        .iter()
        .find(|s| s.submission_id == sub_id)
        .unwrap();
    assert_eq!(pending.sync_files.len(), 2);

    let files_resp = app::publish::inspect_submission_files(&h.shared, &h.env.api, &h.server_url, &sub_id)
        .await
        .unwrap();
    let guild_preview = files_resp
        .files
        .iter()
        .find(|f| f.path == "[sync live] AutoSync/.data/synced/GuildList.txt")
        .unwrap();
    assert!(guild_preview.preview.as_deref().unwrap_or_default().contains("Tilikum"));
    assert!(files_resp.files.iter().any(|f| f.path == "[sync] AutoSync/motd.txt"));

    app::publish::review_submission(&h.shared, &h.env.api, &h.server_url, &sub_id, true, "looks good")
        .await
        .unwrap();
    for rel in [
        "autosync/AutoSync/.data/synced/GuildList.txt",
        "autosync/AutoSync/motd.txt",
        "autosync.sig",
        "autosync.data.sig",
    ] {
        assert!(h.env.served.join(rel).is_file(), "missing {rel}");
    }
    assert!(verify_dir_with_publish(&h.env.served, Some(&pub_dir))
        .await
        .unwrap()
        .all_ok());

    app::refresh(&h.shared, &h.env.api).await.unwrap();
    app::install(&h.shared, &h.env.api, &h.server_url, "autosync")
        .await
        .unwrap();
    assert_eq!(
        h.env.read_addon("AutoSync/.data/synced/GuildList.txt"),
        "{\n    \"Tilikum\",\n}\n"
    );
    assert_eq!(h.env.read_addon("AutoSync/motd.txt"), "Welcome to AutoSync!");

    write_file(
        addon_dir.join("main.lua"),
        b"return { name = 'AutoSync', author = 'SyncAuthor', version = '1.0.1', OnLoad = function() end }",
    );
    write_file(
        addon_dir.join("addon.kdl"),
        b"name \"AutoSync\"\nversion \"1.0.1\"\nsync {\n  file \"GuildList.txt\" to=\"AutoSync/.data/synced/GuildList.txt\" live=#true\n  file \"AutoSync/motd.txt\"\n}\n",
    );
    write_file(
        addon_dir.join(".data/GuildList.txt"),
        b"{\n    \"Tilikum\",\n    \"Plushie\",\n}\n",
    );
    let update_resp = app::publish::submit_addon(
        &h.shared,
        &h.env.api,
        &h.server_url,
        PublishDraft {
            zip_path: addon_dir.display().to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(update_resp.status, "published");
    app::refresh(&h.shared, &h.env.api).await.unwrap();
    app::update_all(&h.shared, &h.env.api).await.unwrap();
    assert_eq!(
        h.env.read_addon("AutoSync/.data/synced/GuildList.txt"),
        "{\n    \"Tilikum\",\n    \"Plushie\",\n}\n"
    );
    assert!(verify_dir_with_publish(&h.env.served, Some(&pub_dir))
        .await
        .unwrap()
        .all_ok());

    h.stop.shutdown();
}
