use super::{
    rows::{push_metadata_facts, MetadataView},
    *,
};
use crate::{
    addons_txt,
    test_support::{
        classic_src, make_png, make_text_zip as make_zip, managed, signed_src, spawn_router, src, start_addon_server,
        write_addon, write_file as write, ClassicMockRelease, ClassicMockServer, TestEnv,
    },
};
use ed25519_dalek::SigningKey;

async fn sign(dir: &Path, key: &SigningKey) {
    addon_server::sign_addons(dir, key, &[], false).await.unwrap();
}

async fn sign_bump(dir: &Path, key: &SigningKey, id: &str, version: Option<&str>) {
    addon_server::sign_addons_with_options(
        dir,
        key,
        &[id.into()],
        &addon_server::SignOptions {
            bump: true,
            version: version.map(str::to_string),
            ..Default::default()
        },
    )
    .await
    .unwrap();
}

fn row_by_id(shared: &Shared, id: &str) -> Row {
    shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap()
}

fn snap_row_ids(snap: &Snapshot) -> Vec<&str> {
    snap.items
        .iter()
        .filter_map(|i| match i {
            Item::Addon(r) => Some(r.id.as_str()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn install_update_remove_against_real_server() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "cool",
        &[("Cool-v1/main.lua", "return { v = 1 }"), ("Cool-v1/old.lua", "-- old")],
        "name \"Cool Addon\"\nversion \"1.0\"\npath \"Cool\"\n",
    );
    let url = env.start_server().await;
    let shared = env.shared_for(&url);

    assert_eq!(refresh(&shared, &env.api).await.unwrap(), "Test offers 1 addon.");
    assert_eq!(shared.write_or_recover().rows()[0].action, "Install");

    let msg = install(&shared, &env.api, &url, "cool").await.unwrap();
    assert!(msg.starts_with("Installed Cool Addon 1.0"), "{msg}");
    assert_eq!(env.read_addon("Cool/main.lua"), "return { v = 1 }");
    assert_eq!(env.read_addon("addons.txt"), "Cool");
    assert_eq!(shared.write_or_recover().rows()[0].status, "Up to date");

    write(env.addons.join("Cool/.data/state.lua"), "keep me");

    let saved = Settings::load(&env.settings_path).unwrap();
    let m = saved.addon("cool").unwrap();
    assert_eq!(m.install_dir, env.addons);
    assert_eq!(m.path, "Cool");
    assert_eq!(m.source.url, url);
    assert_eq!(m.files, vec!["Cool/main.lua", "Cool/old.lua"]);

    write_addon(
        &env.served,
        "cool",
        &[("Cool-v2/main.lua", "return { v = 2 }")],
        "name \"Cool Addon\"\nversion \"2.0\"\npath \"Cool\"\n",
    );
    refresh(&shared, &env.api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].action, "Update");
    let msg = install(&shared, &env.api, &url, "cool").await.unwrap();
    assert_eq!(msg, "Updated Cool Addon from 1.0 to 2.0.");
    assert_eq!(env.read_addon("Cool/main.lua"), "return { v = 2 }");
    assert_eq!(env.read_addon("Cool/.data/state.lua"), "keep me");
    assert!(!env.addons.join("Cool/old.lua").exists());
    assert_eq!(env.read_addon("addons.txt"), "Cool");

    assert_eq!(remove(&shared, "cool").await.unwrap(), "Removed Cool Addon.");
    assert!(!env.addons.join("Cool").exists());
    assert_eq!(env.read_addon("addons.txt"), "");
    assert!(Settings::load(&env.settings_path).unwrap().addons.is_empty());
}

#[tokio::test]
async fn a_source_with_a_key_never_accepts_unsigned_even_in_development_mode() {
    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[6; 32]);
    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { v = 1 }")],
        "path \"Cool\"\nrelease 5\n",
    );
    sign(&env.served, &key).await;
    let url = env.start_server().await;
    let shared = env.signed_shared(&url, &key);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "cool").await.unwrap();

    std::fs::remove_file(env.served.join("cool.sig")).unwrap();
    write(
        env.served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { evil = true }")]),
    );
    shared.write_or_recover().settings.allow_unsigned = true;
    assert!(update_all(&shared, &env.api).await.is_err());
    assert_eq!(env.read_addon("Cool/main.lua"), "return { v = 1 }");
}

#[tokio::test]
async fn no_downgrade_through_another_source_of_the_same_publisher() {
    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[7; 32]);
    let (new_dir, old_dir) = (env.tmp.path().join("new"), env.tmp.path().join("old"));
    for (dir, release, body) in [(&new_dir, 5, "return { v = 5 }"), (&old_dir, 1, "return { v = 1 }")] {
        write_addon(
            dir,
            "cool",
            &[("Cool/main.lua", body)],
            &format!("path \"Cool\"\nrelease {release}\n"),
        );
        sign(dir, &key).await;
    }
    let (new_url, old_url) = (start_addon_server(new_dir).await, start_addon_server(old_dir).await);
    let shared = env.signed_shared(&new_url, &key);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &new_url, "cool").await.unwrap();
    shared
        .write_or_recover()
        .settings
        .sources
        .push(signed_src("Mirror", &old_url, &key));
    refresh(&shared, &env.api).await.unwrap();
    let row = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.source_url == old_url)
        .unwrap();
    assert_eq!(
        (row.status.as_str(), row.action.as_str()),
        ("Server has an older release", "")
    );
    let err = install(&shared, &env.api, &old_url, "cool")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("downgrades"), "{err}");
    assert_eq!(env.read_addon("Cool/main.lua"), "return { v = 5 }");
}

#[tokio::test]
async fn a_failed_sync_is_retried_as_an_update() {
    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[8; 32]);
    let config = |release: u32| format!("path \"Cool\"\nrelease {release}\nsync {{\n  file \"Cool/news.txt\"\n}}\n");
    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { v = 1 }")],
        &config(1),
    );
    write(env.served.join("cool/Cool/news.txt"), "n1");
    sign(&env.served, &key).await;
    let url = env.start_server().await;
    let shared = env.signed_shared(&url, &key);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "cool").await.unwrap();

    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { v = 2 }")],
        &config(2),
    );
    write(env.served.join("cool/Cool/news.txt"), "n2");
    sign(&env.served, &key).await;
    refresh(&shared, &env.api).await.unwrap();
    write(env.served.join("cool/Cool/news.txt"), "tampered!");
    assert!(install(&shared, &env.api, &url, "cool").await.is_err());
    assert_eq!(
        Settings::load(&env.settings_path)
            .unwrap()
            .addon("cool")
            .unwrap()
            .release,
        Some(1)
    );

    write(env.served.join("cool/Cool/news.txt"), "n2");
    assert_eq!(update_all(&shared, &env.api).await.unwrap(), "Cool: synced 1 file.");
    assert_eq!(
        Settings::load(&env.settings_path)
            .unwrap()
            .addon("cool")
            .unwrap()
            .release,
        Some(2)
    );
    assert_eq!(env.read_addon("Cool/news.txt"), "n2");
}

#[test]
fn a_signed_release_without_a_folder_is_not_trusted() {
    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[9; 32]);
    let app = env.app(vec![signed_src("Test", "http://127.0.0.1:9", &key)], true, false);
    let mut info = AddonInfo {
        id: "x".into(),
        name: "X".into(),
        version: "1".into(),
        release: Some(1),
        size: 1,
        sha256: "00".into(),
        ..AddonInfo::default()
    };
    info.signature = Some(addon_shared::sign(&info, &key));
    assert!(matches!(app.trust(&app.settings.sources[0], &info), Trust::Rejected(_)));
    info.path = "X".into();
    info.signature = Some(addon_shared::sign(&info, &key));
    assert_eq!(app.trust(&app.settings.sources[0], &info), Trust::Signed);
}

#[tokio::test]
async fn https_and_signatures_are_required_unless_development_mode_allows() {
    let env = TestEnv::new();
    write_addon(&env.served, "x", &[("X/main.lua", "return {}")], "path \"X\"\n");
    let url = env.start_server().await;
    let shared = env.shared_for(&url);

    {
        let mut app = shared.write_or_recover();
        app.settings.allow_http = false;
        assert!(app.check_url_allowed("HTTP://127.0.0.1:9").is_err());
        assert!(app.check_url_allowed("ftp://x").is_err());
        assert!(app.check_url_allowed("HTTPS://example.org").is_ok());
    }
    let err = refresh(&shared, &env.api).await.unwrap_err().to_string();
    assert!(err.contains("plain http"), "{err}");
    let err = add_source(&shared, &env.api, "", "http://example.org", "")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("plain http"), "{err}");

    {
        let mut app = shared.write_or_recover();
        app.settings.allow_http = true;
        app.settings.allow_unsigned = false;
    }
    let msg = refresh(&shared, &env.api).await.unwrap();
    assert!(msg.contains("can't be trusted"), "{msg}");
    let row = shared.write_or_recover().rows()[0].clone();
    assert_eq!((row.status.as_str(), row.action.as_str()), ("Not trusted", ""));
    assert!(install(&shared, &env.api, &url, "x").await.is_err());

    shared.write_or_recover().settings.allow_unsigned = true;
    refresh(&shared, &env.api).await.unwrap();
    assert!(shared.write_or_recover().rows()[0].unsigned);
    install(&shared, &env.api, &url, "x").await.unwrap();
}

#[tokio::test]
async fn adding_a_source_pins_the_servers_key() {
    let env = TestEnv::new();
    write_addon(&env.served, "x", &[("X/main.lua", "x")], "path \"X\"\nrelease 1\n");
    let key = SigningKey::from_bytes(&[5; 32]);
    sign(&env.served, &key).await;
    let url = env.start_server().await;
    let shared = env.shared(vec![], true, false);
    let expected = addon_shared::format_public_key(&key.verifying_key());
    let msg = add_source(&shared, &env.api, "Mine", &url, "").await.unwrap();
    assert!(msg.contains(&expected), "{msg}");
    assert_eq!(
        shared.write_or_recover().settings.sources[0].key.as_deref(),
        Some(expected.as_str())
    );
    let err = add_source(&shared, &env.api, "Other", "http://127.0.0.1:9", "ed25519:bad")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a publisher key"), "{err}");
}

#[test]
fn search_and_installed_first() {
    let env = TestEnv::new();
    let mut app = env.app(vec![src("Test", "http://127.0.0.1:9")], true, true);
    let info = |id: &str, name: &str, alias: &str, tags: &[&str]| AddonInfo {
        id: id.into(),
        name: name.into(),
        alias: alias.into(),
        version: "1".into(),
        description: format!("{name} does things"),
        path: name.into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        size: 1,
        sha256: "00".into(),
        ..AddonInfo::default()
    };
    app.remote.insert(
        "http://127.0.0.1:9".into(),
        Ok(vec![
            RemoteAddon::from_signed(info("a", "Alpha", "", &["ui"])),
            RemoteAddon::from_signed(info("b", "Bravo", "BR", &["combat"])),
            RemoteAddon::from_signed(info("z", "Zülü", "", &["ui", "maps"])),
        ]),
    );
    let source = app.settings.sources[0].clone();
    app.settings.upsert_addon(ManagedAddon {
        name: "Zülü".into(),
        tags: vec!["ui".into(), "maps".into()],
        files: vec!["Zulu/z.lua".into()],
        ..managed("z", "Zulu", source, env.tmp.path())
    });
    let names = |app: &App| app.rows().iter().map(|r| r.name.clone()).collect::<Vec<_>>();
    assert_eq!(
        names(&app),
        vec!["Zülü", "Alpha", "Bravo"],
        "installed first, then by name"
    );
    for (q, expected) in [
        ("ui", vec!["Zülü", "Alpha"]),
        ("#ui maps", vec!["Zülü"]),
        ("ZÜLÜ", vec!["Zülü"]),
        ("br", vec!["Bravo"]),
        ("nothing", vec![]),
    ] {
        app.query = q.into();
        assert_eq!(names(&app), expected, "query={q:?}");
    }

    app.query.clear();
    app.settings.installed_first = false;
    app.settings.sort = SortBy::Tag;
    let outline = |app: &App| {
        app.items()
            .into_iter()
            .map(|i| match i {
                Item::Source(s) => format!("[{}]", s.name),
                Item::Tag { name, count } => format!("#{name} ({count})"),
                Item::Addon(r) => r.name.clone(),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(outline(&app), vec!["[Test]"], "sections start collapsed by default");
    app.toggle_section("http://127.0.0.1:9");
    assert_eq!(
        outline(&app),
        vec![
            "[Test]",
            "#combat (1)",
            "Bravo",
            "#maps (1)",
            "Zülü",
            "#ui (2)",
            "Alpha",
            "Zülü"
        ]
    );
    app.settings.descending = true;
    assert_eq!(
        outline(&app),
        vec![
            "[Test]",
            "#ui (2)",
            "Alpha",
            "Zülü",
            "#maps (1)",
            "Zülü",
            "#combat (1)",
            "Bravo"
        ]
    );
    app.settings.descending = false;
    app.toggle_section("http://127.0.0.1:9");
    assert_eq!(outline(&app), vec!["[Test]"], "folded");
    app.toggle_section("http://127.0.0.1:9");
    app.settings.sort = SortBy::Status;
    assert_eq!(names(&app), vec!["Zülü", "Alpha", "Bravo"]);
    app.settings.sort = SortBy::Name;
    app.settings.descending = true;
    assert_eq!(names(&app), vec!["Zülü", "Bravo", "Alpha"]);
    app.settings.installed_first = true;
    app.settings.sort = SortBy::Tag;
    app.settings.descending = false;
    assert_eq!(names(&app), vec!["Bravo", "Zülü", "Zülü", "Alpha"]);

    app.settings.sort = SortBy::Name;
    app.settings.sources.push(src("Second", "http://127.0.0.1:8"));
    app.remote
        .insert("http://127.0.0.1:8".into(), Err("could not reach it".into()));
    let sections: Vec<(String, bool)> = app
        .items()
        .into_iter()
        .filter_map(|i| match i {
            Item::Source(s) => Some((s.name, s.error)),
            _ => None,
        })
        .collect();
    assert_eq!(
        sections,
        vec![("Test".to_string(), false), ("Second".to_string(), true)]
    );
    app.settings.sources.remove(0);
    assert_eq!(outline(&app), vec!["[Second]", "[Other installed addons]"]);
    app.toggle_section(OTHER_SECTION);
    assert_eq!(
        outline(&app),
        vec!["[Second]", "[Other installed addons]", "Zülü"],
        "Zülü's source was removed"
    );
}

#[tokio::test]
async fn synced_files_follow_the_server() {
    let env = TestEnv::new();
    let config = |extra: &str| {
        format!("name \"Cool\"\nversion \"1\"\npath \"Cool\"\nsync {{\n  file \"Cool/news.txt\"\n{extra}}}\n")
    };
    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { code = 1 }")],
        &config("  file \"prices.json\" to=\"Cool/data/prices.json\"\n"),
    );
    write(env.served.join("cool/Cool/news.txt"), "news 1");
    write(env.served.join("cool/prices.json"), "{}");
    let url = env.start_server().await;
    let shared = env.shared_for(&url);

    refresh(&shared, &env.api).await.unwrap();
    assert!(shared.write_or_recover().rows()[0].note.contains("syncs 2 files"));
    let msg = install(&shared, &env.api, &url, "cool").await.unwrap();
    assert!(msg.contains("synced 2 files"), "{msg}");
    assert_eq!(env.read_addon("Cool/news.txt"), "news 1");
    assert_eq!(env.read_addon("Cool/data/prices.json"), "{}");
    assert_eq!(
        Settings::load(&env.settings_path)
            .unwrap()
            .addon("cool")
            .unwrap()
            .synced
            .len(),
        2
    );
    let details = shared.write_or_recover().rows()[0].details.clone();
    assert_eq!(
        details.files,
        vec![
            DetailFile::syncable("Cool/data/prices.json", true, false),
            DetailFile::plain("Cool/main.lua"),
            DetailFile::syncable("Cool/news.txt", true, false),
        ]
    );
    assert!(details
        .facts
        .iter()
        .any(|f| f.label == "Folder" && Path::new(&f.value) == env.addons.join("Cool")));

    write(env.served.join("cool/Cool/news.txt"), "news 2");
    refresh(&shared, &env.api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].action, "Update");
    assert_eq!(update_all(&shared, &env.api).await.unwrap(), "Cool: synced 1 file.");
    assert_eq!(env.read_addon("Cool/news.txt"), "news 2");
    assert_eq!(env.read_addon("Cool/main.lua"), "return { code = 1 }", "zip untouched");

    write(env.addons.join("Cool/news.txt"), "edited");
    update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Cool/news.txt"), "news 2");
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Everything is up to date."
    );

    write(env.served.join("cool.kdl"), config(""));
    let msg = update_all(&shared, &env.api).await.unwrap();
    assert!(msg.contains("removed 1 file no longer synced"), "{msg}");
    assert!(!env.addons.join("Cool/data").exists());

    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { code = 2 }")],
        &config("").replace("version \"1\"", "version \"2\""),
    );
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Updated Cool from 1 to 2."
    );
    assert_eq!(env.read_addon("Cool/main.lua"), "return { code = 2 }");
    assert_eq!(env.read_addon("Cool/news.txt"), "news 2");

    remove(&shared, "cool").await.unwrap();
    assert!(!env.addons.join("Cool").exists());
}

#[tokio::test]
async fn replaces_unmanaged_folder_preserving_data_and_protects_sync_only_user_files() {
    let env = TestEnv::new();
    write(env.addons.join("Cool/main.lua"), "manual");
    write(env.addons.join("Cool/extra.lua"), "old manual");
    write(env.addons.join("Cool/.data/prefs.lua"), "mine");
    write(env.addons.join("addons.txt"), "OtherManual\n");
    write_addon(
        &env.served,
        "cool",
        &[("Cool-v1/main.lua", "return { code = 1 }")],
        "path \"Cool\"\n",
    );
    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();

    install(&shared, &env.api, &url, "cool").await.unwrap();
    assert_eq!(env.read_addon("Cool/main.lua"), "return { code = 1 }");
    assert!(!env.addons.join("Cool/extra.lua").exists());
    assert_eq!(env.read_addon("Cool/.data/prefs.lua"), "mine");
    assert_eq!(env.read_addon("addons.txt"), "OtherManual\nCool");

    write(env.addons.join("Cool/notes.txt"), "user notes");
    write(env.served.join("cool/Cool/notes.txt"), "server");
    write(
        env.served.join("cool.kdl"),
        "path \"Cool\"\nsync {\n  file \"Cool/notes.txt\"\n}\n",
    );
    refresh(&shared, &env.api).await.unwrap();
    let err = format!("{:#}", update_all(&shared, &env.api).await.unwrap_err());
    assert!(err.contains("notes.txt"), "{err}");
    assert_eq!(env.read_addon("Cool/notes.txt"), "user notes");
}

#[tokio::test]
async fn unreadable_addons_txt_fails_before_touching_addon_folder() {
    let env = TestEnv::new();
    write(env.addons.join("Cool/main.lua"), "keep");
    std::fs::create_dir_all(env.addons.join("addons.txt")).unwrap();
    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return {}")],
        "path \"Cool\"\n",
    );
    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();

    assert!(install(&shared, &env.api, &url, "cool").await.is_err());
    assert_eq!(env.read_addon("Cool/main.lua"), "keep");
}

#[tokio::test]
async fn no_update_into_a_missing_folder() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return {}")],
        "path \"Cool\"\nsync {\n  file \"Cool/notes.txt\"\n}\n",
    );
    write(env.served.join("cool/Cool/notes.txt"), "server");
    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "cool").await.unwrap();
    std::fs::remove_dir_all(&env.addons).unwrap(); // "unplugged"
    let err = update_all(&shared, &env.api).await.unwrap_err().to_string();
    assert!(err.contains("is not there"), "{err}");
    assert!(!env.addons.exists());
}

#[tokio::test]
async fn addons_cannot_share_or_enter_each_others_folders() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "trusted",
        &[("Trusted/main.lua", "return { ok = true }")],
        "path \"Trusted\"\n",
    );
    write_addon(
        &env.served,
        "evil",
        &[
            ("Trusted/main.lua", "return { evil = true }"),
            ("Trusted/patch.lua", "-- evil"),
        ],
        "path \"Evil\"\n",
    );
    write_addon(
        &env.served,
        "squat",
        &[("Squat/main.lua", "return {}")],
        "path \"Trusted\"\n",
    );
    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "trusted").await.unwrap();
    install(&shared, &env.api, &url, "evil").await.unwrap();
    assert_eq!(env.read_addon("Trusted/main.lua"), "return { ok = true }");
    assert!(!env.addons.join("Trusted/patch.lua").exists());
    assert!(env.addons.join("Evil/patch.lua").exists());
    let err = format!("{:#}", install(&shared, &env.api, &url, "squat").await.unwrap_err());
    assert!(err.contains("overlaps"), "{err}");
}

#[tokio::test]
async fn install_update_and_remove_from_a_local_zip() {
    let env = TestEnv::new();
    let zip = env.tmp.path().join("downloads/My Addon.zip");
    write(
        &zip,
        make_zip(&[
            ("MyAddon-v1/main.lua", "return { v = 1 }"),
            ("MyAddon-v1/old.lua", "-- old"),
        ]),
    );
    let shared = env.shared(vec![], false, false);

    let msg = install_local(&shared, &env.api, zip.to_str().unwrap()).await.unwrap();
    assert!(msg.starts_with("Installed My Addon"), "{msg}");
    assert_eq!(env.read_addon("My Addon/main.lua"), "return { v = 1 }");
    assert_eq!(env.read_addon("addons.txt"), "My Addon");
    let saved = Settings::load(&env.settings_path).unwrap();
    let m = saved.addon("My-Addon").unwrap();
    assert_eq!(m.path, "My Addon", "derived from the zip file name");
    assert_eq!(
        m.source.local_path().unwrap().canonicalize().unwrap(),
        zip.canonicalize().unwrap()
    );
    let outline = |shared: &Shared| {
        shared
            .write_or_recover()
            .items()
            .into_iter()
            .map(|i| match i {
                Item::Source(s) => format!("[{}]", s.name),
                Item::Tag { name, .. } => format!("#{name}"),
                Item::Addon(r) => format!("{}: {} / {}", r.name, r.status, r.action),
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(outline(&shared), vec!["[This computer]"]);
    shared.write_or_recover().toggle_section(LOCAL_SECTION);
    assert_eq!(
        outline(&shared),
        vec!["[This computer]", "My Addon: Up to date / Reinstall"]
    );

    write(env.addons.join("My Addon/.data/local.txt"), "saved");

    write(&zip, make_zip(&[("MyAddon-v2/main.lua", "return { v = 2 }")]));
    assert_eq!(refresh(&shared, &env.api).await.unwrap(), "Checked 1 local addon.");
    assert_eq!(outline(&shared)[1], "My Addon: Update available / Update");
    let msg = update_all(&shared, &env.api).await.unwrap();
    assert!(msg.contains("My Addon"), "{msg}");
    assert_eq!(env.read_addon("My Addon/main.lua"), "return { v = 2 }");
    assert_eq!(env.read_addon("My Addon/.data/local.txt"), "saved");
    assert!(!env.addons.join("My Addon/old.lua").exists());
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Everything is up to date."
    );

    write(
        zip.with_extension("kdl"),
        "name \"Mine\"\nalias \"MA\"\nversion \"3.0\"\ntags \"ui\"\npath \"Custom\"\nlong-description \"Line one.\\nLine two.\"\n",
    );
    write(&zip, make_zip(&[("MyAddon-v3/main.lua", "return { v = 3 }")]));
    let url = format!("file://{}", zip.canonicalize().unwrap().display());
    install(&shared, &env.api, &url, "My-Addon").await.unwrap();
    assert_eq!(env.read_addon("Custom/main.lua"), "return { v = 3 }");
    assert_eq!(env.read_addon("Custom/.data/local.txt"), "saved");
    assert_eq!(env.read_addon("addons.txt"), "Custom");
    assert!(!env.addons.join("My Addon").exists(), "the old folder is gone");
    let row = shared.write_or_recover().rows()[0].clone();
    assert_eq!(
        (row.name.as_str(), row.alias.as_str(), row.version.as_str()),
        ("Mine", "MA", "3.0")
    );
    assert_eq!(row.tags, vec!["ui"]);
    assert_eq!(row.details.long_description, "Line one.\nLine two.");
    assert_eq!(
        row.details.files,
        vec![
            DetailFile::plain("Custom/.data/local.txt"),
            DetailFile::plain("Custom/main.lua")
        ]
    );

    write(
        zip.with_extension("kdl"),
        "name \"Über Mine\"\nversion \"3.1\"\nrelease 1\npath \"Custom\"\n",
    );
    refresh(&shared, &env.api).await.unwrap();
    assert_eq!(outline(&shared)[1], "Mine: Update available / Update");
    assert_eq!(shared.write_or_recover().rows()[0].note, "its config file has changed");
    update_all(&shared, &env.api).await.unwrap();
    assert_eq!(outline(&shared)[1], "Über Mine: Up to date / Reinstall");
    assert_eq!(shared.write_or_recover().rows()[0].version, "3.1");
    write(&zip, make_zip(&[("MyAddon-v4/main.lua", "return { v = 4 }")]));
    update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Custom/main.lua"), "return { v = 4 }");
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Everything is up to date."
    );
    let (info, _) = read_local_zip(&zip).unwrap();
    let synced_only = Outcome {
        zip: None,
        synced_written: 1,
        synced_removed: 0,
    };
    assert_eq!(synced_only.describe(&info, &env.addons), "Über Mine: synced 1 file.");
    let installed = Outcome {
        zip: Some(None),
        ..Default::default()
    };
    assert!(installed
        .describe(&info, &env.addons)
        .starts_with("Installed Über Mine 3.1 into "));

    let other = env.tmp.path().join("elsewhere/My Addon.zip");
    write(&other, make_zip(&[("Other/main.lua", "return { other = true }")]));
    let err = install_local(&shared, &env.api, other.to_str().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("already installed"), "{err}");

    std::fs::remove_file(&zip).unwrap();
    refresh(&shared, &env.api).await.unwrap();
    assert!(
        outline(&shared)[1].starts_with("Über Mine: Zip not readable"),
        "{:?}",
        outline(&shared)
    );
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Everything is up to date."
    );
    assert_eq!(env.read_addon("Custom/main.lua"), "return { v = 4 }");

    assert_eq!(remove(&shared, "My-Addon").await.unwrap(), "Removed Über Mine.");
    assert!(!env.addons.join("Custom").exists());
    assert_eq!(env.read_addon("addons.txt"), "");
    assert!(outline(&shared).is_empty());

    let bad = env.tmp.path().join("downloads/bad.zip");
    write(&bad, make_zip(&[("../escape.txt", "x")]));
    for p in [bad.to_str().unwrap(), "relative.zip", "/no/such/file.zip"] {
        assert!(install_local(&shared, &env.api, p).await.is_err(), "{p}");
    }
}

#[test]
fn preselects_an_addon_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let (app, _) = App::open(tmp.path().join("s.kdl"));
    assert_eq!(app.settings.default_install_dir, suggested_install_dir());
    assert!(app.settings.auto_detect_install_dir);
    assert!(app.settings.auto_update);
    assert!(!app.settings.allow_http && !app.settings.allow_unsigned);
    assert_eq!(app.settings.sources.len(), 1);
    assert_eq!(app.settings.sources[0].url, crate::api::CLASSIC_CATALOG_URL);
    assert_eq!(app.settings.sources[0].kind, SourceKind::Classic);
}

#[tokio::test]
async fn unreachable_server_and_missing_folder_give_clear_errors() {
    let env = TestEnv::new();
    let shared = env.shared_for("http://127.0.0.1:9");
    let err = format!("{:#}", refresh(&shared, &env.api).await.unwrap_err());
    assert!(err.contains("could not reach"), "{err}");

    write(env.served.join("x.zip"), make_zip(&[("x.txt", "x")]));
    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    shared.write_or_recover().settings.default_install_dir = None;
    refresh(&shared, &env.api).await.unwrap();
    let err = install(&shared, &env.api, &url, "x").await.unwrap_err().to_string();
    assert!(err.contains("Choose an addon folder"), "{err}");
}

#[tokio::test]
async fn remove_keeps_the_record_when_the_folder_is_missing() {
    let env = TestEnv::new();
    let shared = env.shared_for("http://127.0.0.1:9");
    shared.write_or_recover().settings.upsert_addon(ManagedAddon {
        name: "Gone".into(),
        files: vec!["Gone/a.txt".into()],
        ..managed(
            "gone",
            "Gone",
            src("Test", "http://127.0.0.1:9"),
            &env.tmp.path().join("unplugged-drive"),
        )
    });
    let err = remove(&shared, "gone").await.unwrap_err().to_string();
    assert!(err.contains("is not there"), "{err}");
    assert!(shared.write_or_recover().settings.addon("gone").is_some());
}

#[test]
fn broken_settings_are_kept_aside() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("settings.kdl");
    write(&path, "addon {{{ nope");
    let (app, msg) = App::open(path.clone());
    assert!(msg.unwrap().contains("Started fresh"));
    assert_eq!(app.settings, Settings::first_run());
    assert_eq!(
        std::fs::read_to_string(path.with_extension("kdl.broken")).unwrap(),
        "addon {{{ nope"
    );
}

#[test]
fn sizes() {
    assert_eq!(human_size(10), "10 bytes");
    assert_eq!(human_size(1536), "1.5 KB");
    assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
}

#[tokio::test]
async fn classic_catalog_install_dependencies_sort_and_update() {
    let mock = ClassicMockServer::start(
        serde_json::json!([
            {"name": "AppAddon", "alias": "App Addon", "dependencies": ["MidLib"], "tags": ["ui"]},
            {"name": "MidLib", "alias": "Mid Lib", "dependencies": ["CoreLib"], "library": true},
            {"name": "CoreLib", "alias": "", "dependencies": [], "library": true}
        ]),
        vec![
            (
                "CoreLib",
                ClassicMockRelease::new(
                    "v1.0",
                    "2026-10-01T00:00:00Z",
                    make_zip(&[("CoreLib-v1/main.lua", "return { core = true }")]),
                ),
            ),
            (
                "MidLib",
                ClassicMockRelease::new(
                    "v1.0",
                    "2026-10-01T00:00:00Z",
                    make_zip(&[("MidLib-v1/main.lua", "return { mid = true }")]),
                ),
            ),
            (
                "AppAddon",
                ClassicMockRelease::new(
                    "v1.0",
                    "2026-10-01T00:00:00Z",
                    make_zip(&[("AppAddon-v1/main.lua", "return { app = 1 }")]),
                ),
            ),
        ],
        None,
    )
    .await;

    let env = TestEnv::new();
    let shared = env.shared(vec![], true, false);

    let msg = add_source(&shared, &env.api, "ArcheAge Classic", &mock.url, "")
        .await
        .unwrap();
    assert!(msg.contains("Classic Addon Manager catalog"), "{msg}");
    assert_eq!(shared.write_or_recover().settings.sources[0].kind, SourceKind::Classic);

    refresh(&shared, &env.api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows().len(), 3);

    let msg = install(&shared, &env.api, &mock.url, "AppAddon").await.unwrap();
    assert!(msg.contains("also installed 2 dependencies"), "{msg}");
    assert_eq!(env.read_addon("CoreLib/main.lua"), "return { core = true }");
    assert_eq!(env.read_addon("MidLib/main.lua"), "return { mid = true }");
    assert_eq!(env.read_addon("AppAddon/main.lua"), "return { app = 1 }");
    assert_eq!(env.read_addon("addons.txt"), "CoreLib\nMidLib\nAppAddon");

    write(env.addons.join("AppAddon/.data/prefs.txt"), "keep");
    mock.set_release(
        "AppAddon",
        ClassicMockRelease::new(
            "v2.0",
            "2026-10-02T00:00:00Z",
            make_zip(&[("AppAddon-v2/main.lua", "return { app = 2 }")]),
        ),
    );
    let msg = update_all(&shared, &env.api).await.unwrap();
    assert!(msg.contains("Updated App Addon from v1.0 to v2.0"), "{msg}");
    assert_eq!(env.read_addon("AppAddon/main.lua"), "return { app = 2 }");
    assert_eq!(env.read_addon("AppAddon/.data/prefs.txt"), "keep");
    assert_eq!(env.read_addon("addons.txt"), "CoreLib\nMidLib\nAppAddon");

    remove(&shared, "AppAddon").await.unwrap();
    assert!(!env.addons.join("AppAddon").exists());
    assert_eq!(env.read_addon("addons.txt"), "CoreLib\nMidLib");
}

#[tokio::test]
async fn detects_manual_and_official_cam_installed_addons_and_files() {
    let same_zip = make_zip(&[("UpToDate/main.lua", "return { v = 1 }")]);
    let mock = ClassicMockServer::start(
        serde_json::json!([
            {"name": "CamAddon", "alias": "CAM Addon", "description": "From official CAM"},
            {"name": "UpToDate", "alias": "Up To Date", "description": "Already current"},
            {"name": "MatchedManual", "alias": "Matched Manual", "description": "On disk manually"}
        ]),
        vec![
            (
                "CamAddon",
                ClassicMockRelease::new(
                    "v2.0",
                    "2026-10-05T00:00:00Z",
                    make_zip(&[("CamAddon-v2/main.lua", "return { cam = 2 }")]),
                ),
            ),
            (
                "UpToDate",
                ClassicMockRelease::new("v1.0", "2026-10-01T00:00:00Z", same_zip.clone()),
            ),
            (
                "MatchedManual",
                ClassicMockRelease::new("v1.0", "2026-10-01T00:00:00Z", same_zip),
            ),
        ],
        None,
    )
    .await;

    let env = TestEnv::new();
    write(env.addons.join("CamAddon/main.lua"), "cam v1");
    write(env.addons.join("CamAddon/.data/prefs.lua"), "keep me");
    write(env.addons.join("UpToDate/main.lua"), "v1");
    write(env.addons.join("MatchedManual/main.lua"), "manual");
    write(env.addons.join("Private_Addon/main.lua"), "private");
    write(env.addons.join("Private_Addon/lib.lua"), "helper");
    write(
        env.addons.join("addons.txt"),
        "CamAddon\nUpToDate\nMatchedManual\nPrivate_Addon\n",
    );

    let cam_json = env.tmp.path().join("managed_addons.json");
    write(
        &cam_json,
        r#"{
            "version": 1,
            "addons": [
                {"name": "CamAddon", "alias": "CAM Addon", "version": "v1.0", "isManaged": true, "updatedAt": "2026-10-01T00:00:00Z"},
                {"name": "UpToDate", "alias": "Up To Date", "version": "v1.0", "isManaged": true, "updatedAt": "2026-10-01T00:00:00Z"}
            ]
        }"#,
    );

    let shared = env.shared(vec![classic_src("ArcheAge Classic", &mock.url)], true, true);
    shared.write_or_recover().cam_managed_path = Some(cam_json);
    refresh(&shared, &env.api).await.unwrap();

    let rows = shared.write_or_recover().rows();
    let find = |id: &str| rows.iter().find(|r| r.id == id).unwrap();
    let private = find("Private_Addon");
    assert!(private.installed);
    assert_eq!(private.status, "Installed manually");
    assert_eq!(
        private.details.files,
        vec![
            DetailFile::plain("Private_Addon/lib.lua"),
            DetailFile::plain("Private_Addon/main.lua"),
        ]
    );

    let cam_row = find("CamAddon");
    assert!(cam_row.installed);
    assert_eq!(
        (cam_row.status.as_str(), cam_row.action.as_str()),
        ("Update available", "Update")
    );
    assert_eq!(cam_row.version, "v1.0 → v2.0");
    assert_eq!(
        cam_row.details.files,
        vec![
            DetailFile::plain("CamAddon/.data/prefs.lua"),
            DetailFile::plain("CamAddon/main.lua"),
        ]
    );

    let current = find("UpToDate");
    assert!(current.installed);
    assert_eq!(
        (current.status.as_str(), current.action.as_str()),
        ("Up to date", "Reinstall")
    );

    let manual = find("MatchedManual");
    assert!(manual.installed);
    assert_eq!(
        (manual.status.as_str(), manual.action.as_str()),
        ("Installed manually", "Replace")
    );

    install(&shared, &env.api, &mock.url, "CamAddon").await.unwrap();
    assert_eq!(env.read_addon("CamAddon/main.lua"), "return { cam = 2 }");
    assert_eq!(env.read_addon("CamAddon/.data/prefs.lua"), "keep me");
    assert!(shared.write_or_recover().settings.addon("CamAddon").is_some());

    assert_eq!(
        remove(&shared, "Private_Addon").await.unwrap(),
        "Removed Private Addon."
    );
    assert!(!env.addons.join("Private_Addon").exists());
    assert!(!env.read_addon("addons.txt").contains("Private_Addon"));
    assert!(shared.write_or_recover().rows().iter().all(|r| r.id != "Private_Addon"));
}

#[tokio::test]
async fn self_update_verifies_applies_and_enforces_hardening() {
    let env = TestEnv::new();
    let client_dir = env.served.join(addon_server::CLIENT_DIR);
    let target = addon_shared::current_target();
    let key = SigningKey::from_bytes(&[77u8; 32]);
    let attacker_key = SigningKey::from_bytes(&[92u8; 32]);
    let client_pub = addon_shared::format_public_key(&key.verifying_key());
    let attacker_pub = addon_shared::format_public_key(&attacker_key.verifying_key());
    async fn sign_client(dir: &Path, key: &SigningKey, expires: &str) {
        addon_server::sign_client_release_with_options(
            dir,
            key,
            &addon_server::SignOptions {
                dedicated_client_key: true,
                expires_at: Some(expires.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    write(client_dir.join("addon-manager-new"), b"PK\x03\x04not-an-exe");
    write(
        client_dir.join(addon_server::CLIENT_RELEASE_FILE),
        format!(
            "version \"9.9.9\"\nrelease 5\nnotes \"Self-update works!\"\ntarget \"{target}\" \"addon-manager-new\"\n"
        ),
    );
    sign_client(&env.served, &key, "2099-01-01T00:00:00Z").await;

    let url = env.start_server().await;
    let shared = env.shared_for(&url);

    let http_err = configure_self_update(&shared, &env.api, "http://updates.evil.example", &client_pub)
        .await
        .unwrap_err()
        .to_string();
    assert!(http_err.contains("https://"), "{http_err}");

    shared.write_or_recover().baked_update_keys = vec![client_pub.clone()];
    assert!(shared.write_or_recover().snapshot().app_update_key_locked);
    let lock_err = configure_self_update(&shared, &env.api, &url, &attacker_pub)
        .await
        .unwrap_err()
        .to_string();
    assert!(lock_err.contains("compiled into this binary"), "{lock_err}");

    let msg = configure_self_update(&shared, &env.api, &url, "").await.unwrap();
    assert!(msg.contains("ed25519:"), "{msg}");
    assert_eq!(shared.write_or_recover().effective_self_update_keys(), vec![client_pub]);
    assert!(shared.write_or_recover().app_update_check_due_with(&env.api));

    let fake_exe = env.tmp.path().join("addon-manager-live");
    write(&fake_exe, b"OLD-BINARY");
    let fmt_err = apply_app_update(&shared, &env.api, fake_exe.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(fmt_err.contains("not a valid"), "{fmt_err}");
    assert_eq!(std::fs::read(&fake_exe).unwrap(), b"OLD-BINARY");

    let new_bin_bytes = self_update::minimal_valid_binary(&target, b"NEW-ADDON-MANAGER-BINARY-V9");
    write(client_dir.join("addon-manager-new"), &new_bin_bytes);
    sign_client(&env.served, &key, "2099-01-01T00:00:00Z").await;

    let msg = check_app_update(&shared, &env.api).await.unwrap();
    assert!(msg.contains("9.9.9"), "{msg}");
    let snap = shared.write_or_recover().snapshot();
    assert!(snap.app_update_banner);
    assert_eq!(snap.app_update_version, "9.9.9");
    assert_eq!(snap.app_update_notes, "Self-update works!");

    let (replaced, expected_sha, apply_msg) = apply_app_update(&shared, &env.api, fake_exe).await.unwrap();
    assert!(apply_msg.contains("9.9.9"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_bin_bytes);
    self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.write_or_recover().settings.self_update.min_release, 5);

    let err = check_app_update(&shared, &env.api).await.unwrap_err().to_string();
    assert!(err.contains("rollback"), "{err}");

    write(client_dir.join("addon-manager-new"), b"TAMPERED-BINARY");
    let err = check_app_update(&shared, &env.api).await.unwrap_err().to_string();
    assert!(err.contains("signature"), "{err}");

    sign_client(&env.served, &key, "2020-01-01T00:00:00Z").await;
    let exp_err = check_app_update(&shared, &env.api).await.unwrap_err().to_string();
    assert!(exp_err.contains("expired"), "{exp_err}");
}

#[tokio::test]
async fn loads_github_and_local_readmes_for_details() {
    use axum::{routing::get, Router};

    let env = TestEnv::new();
    let png = make_png(155, 155);
    write(env.addons.join("LocalReadme/main.lua"), "-- local");
    write(env.addons.join("LocalReadme/shot.png"), &png);
    write(
        env.addons.join("LocalReadme/README.md"),
        "# Local Addon\n\n![Local shot](shot.png)\n\n- Works offline\n",
    );

    let png_remote = png.clone();
    let extra = Router::new()
        .route(
            "/author/remote-addon/refs/heads/develop/README.md",
            get(|| async { "# Remote Addon\n\nLoaded from **GitHub**!\n\n![Preview](docs/preview.png)\n" }),
        )
        .route(
            "/author/remote-addon/refs/heads/develop/docs/preview.png",
            get(move || {
                let body = png_remote.clone();
                async move { body }
            }),
        );
    let mock = ClassicMockServer::start(
        serde_json::json!([{
            "name": "RemoteAddon",
            "alias": "Remote Addon",
            "description": "Short summary",
            "repo": "author/remote-addon",
            "branch": "develop",
            "tags": ["ui"]
        }]),
        vec![],
        Some(extra),
    )
    .await;

    let shared = env.shared(vec![classic_src("Classic", &mock.url)], true, false);
    shared.write_or_recover().github_raw_url = mock.url.clone();

    refresh(&shared, &env.api).await.unwrap();

    let local = row_by_id(&shared, "LocalReadme");
    assert_eq!(local.details.readme_source, "Local README.md");
    assert_eq!(local.details.readme_blocks[0].kind, "h1");
    assert_eq!(local.details.readme_blocks[0].text, "Local Addon");
    let local_imgs = begin_image_fetches(&shared, local.details.readme_images);
    assert_eq!(local_imgs.len(), 1);
    finish_image_fetch(&shared, &env.api, local_imgs[0].clone()).await;
    let local = row_by_id(&shared, "LocalReadme");
    let local_img = local.details.readme_blocks[1].image.as_ref().unwrap();
    assert_eq!((local_img.width, local_img.height), (155, 155));

    let remote = row_by_id(&shared, "RemoteAddon");
    assert_eq!(remote.details.readme_repo, "author/remote-addon");
    assert_eq!(remote.details.readme_branch, "develop");

    let (raw, repo, branch) =
        begin_readme_fetch(&shared, &remote.details.readme_repo, &remote.details.readme_branch).unwrap();
    assert!(row_by_id(&shared, "RemoteAddon").details.readme_loading);
    assert!(begin_readme_fetch(&shared, &repo, &branch).is_none());

    finish_readme_fetch(&shared, &env.api, &raw, &repo, &branch).await;
    let remote = row_by_id(&shared, "RemoteAddon");
    assert!(!remote.details.readme_loading);
    assert_eq!(remote.details.readme_source, "README.md · author/remote-addon");
    assert_eq!(remote.details.readme_blocks[0].text, "Remote Addon");
    assert_eq!(remote.details.readme_blocks[1].text, "Loaded from GitHub!");
    assert_eq!(remote.details.readme_blocks[2].kind, "image");
    let remote_imgs = begin_image_fetches(&shared, remote.details.readme_images);
    assert_eq!(remote_imgs.len(), 1);
    finish_image_fetch(&shared, &env.api, remote_imgs[0].clone()).await;
    let remote = row_by_id(&shared, "RemoteAddon");
    let remote_img = remote.details.readme_blocks[2].image.as_ref().unwrap();
    assert_eq!((remote_img.width, remote_img.height), (155, 155));
}

#[tokio::test]
async fn removes_manual_addon_when_catalog_id_differs_from_folder() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "hello-world",
        &[("HelloWorld/main.lua", "-- hi")],
        "id \"hello-world\"\nname \"Hello World\"\nversion \"1.0.0\"\npath \"HelloWorld\"\n",
    );
    write(env.addons.join("HelloWorld/main.lua"), "-- manual");
    write(env.addons.join("addons.txt"), "HelloWorld\n");

    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();

    let row = row_by_id(&shared, "hello-world");
    assert!(row.installed);
    assert_eq!(row.status, "Installed manually");

    remove(&shared, "hello-world").await.unwrap();
    assert!(!env.addons.join("HelloWorld").exists());
    assert!(!env.read_addon("addons.txt").contains("HelloWorld"));
    assert!(expand_tilde("~/Downloads/a.zip").unwrap().is_absolute());
    assert!(expand_tilde(r"~\Downloads\a.zip").unwrap().is_absolute());
}

#[tokio::test]
async fn signed_kdl_full_aac_metadata_dependencies_search_and_icon() {
    let env = TestEnv::new();
    let png = make_png(155, 155);
    let (icon_origin, _icon_task) = spawn_router(axum::Router::new().route(
        "/icon.png",
        axum::routing::get(move || {
            let body = png.clone();
            async move { body }
        }),
    ))
    .await;
    let icon_url = format!("{icon_origin}/icon.png");

    write_addon(
        &env.served,
        "core-lib",
        &[("CoreLib/main.lua", "return { name = 'Core Lib' }")],
        "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.0.0\"\nrelease 1\npath \"CoreLib\"\nlibrary #true\nauthor \"LibAuthor\"\n",
    );
    write_addon(
        &env.served,
        "hud-pro",
        &[("HudPro/main.lua", "return { name = 'HUD Pro' }")],
        &format!(
            r#"
                id "hud-pro"
                name "HUD Pro"
                alias "HP"
                version "2.1.0"
                release 2
                description "Better combat HUD."
                path "HudPro"
                tags "ui" "combat"
                author "JaneDev"
                repo "janedev/hud-pro"
                branch "release"
                icon "{icon_url}"
                dependencies "CoreLib"
                keywords "raid frames" "health bar"
                warning "Requires CoreLib 1.0+"
                library #false
                kofi "janedev"
                added-at "2026-09-21T10:00:00Z"
                published-at "2026-10-01T12:00:00Z"
                commit "abcdef1234567890"
                downloads 4200
                like-percentage 96
                votes 50
            "#
        ),
    );

    let key = SigningKey::from_bytes(&[11; 32]);
    sign(&env.served, &key).await;
    let url = env.start_server().await;
    let shared = env.signed_shared(&url, &key);
    shared.write_or_recover().github_raw_url = icon_origin;

    refresh(&shared, &env.api).await.unwrap();

    {
        let mut app = shared.write_or_recover();
        let hud = app.rows().into_iter().find(|r| r.id == "hud-pro").unwrap();
        assert_eq!(hud.author, "JaneDev");
        assert_eq!(hud.warning, "Requires CoreLib 1.0+");
        assert!(!hud.library);
        assert!(hud.icon_source.is_some());
        assert_eq!(hud.details.readme_repo, "janedev/hud-pro");
        assert_eq!(hud.details.readme_branch, "release");
        let fact = |k: &str| hud.details.facts.iter().find(|f| f.label == k);
        for (k, val, link) in [
            ("Author", "JaneDev", None),
            (
                "Repository",
                "https://github.com/janedev/hud-pro (release)",
                Some("https://github.com/janedev/hud-pro"),
            ),
            ("Ko-fi", "https://ko-fi.com/janedev", Some("https://ko-fi.com/janedev")),
            ("Downloads", "4,200", None),
            ("Rating", "96% positive (50 votes)", None),
            ("Dependencies", "CoreLib", None),
            ("Keywords", "health bar, raid frames", None),
            ("Commit", "abcdef12", None),
            ("Updated", "2026-10-01", None),
            ("Added", "2026-09-21", None),
        ] {
            let f = fact(k).unwrap_or_else(|| panic!("missing fact {k}"));
            assert_eq!(f.value, val, "fact {k}");
            if let Some(expected_link) = link {
                assert_eq!(f.link.as_deref(), Some(expected_link), "link {k}");
            }
        }
        assert!(app.rows().into_iter().find(|r| r.id == "core-lib").unwrap().library);

        for q in ["janedev", "raid frames"] {
            app.query = q.into();
            assert_eq!(
                app.rows().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                vec!["hud-pro"]
            );
        }
        app.query.clear();
    }

    shared.write_or_recover().toggle_section(&url);
    let targets = icon_targets(&shared);
    assert_eq!(targets.len(), 1);
    let jobs = begin_image_fetches(&shared, targets);
    finish_image_fetch(&shared, &env.api, jobs[0].clone()).await;
    assert_eq!(
        row_by_id(&shared, "hud-pro").icon.as_ref().map(|i| (i.width, i.height)),
        Some((155, 155))
    );

    let msg = install(&shared, &env.api, &url, "hud-pro").await.unwrap();
    assert!(msg.contains("Core Lib"), "{msg}");
    assert!(env.addons.join("CoreLib/main.lua").is_file());
    assert!(env.addons.join("HudPro/main.lua").is_file());
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["CoreLib", "HudPro"]);

    let (reopened, err) = App::open(env.settings_path);
    assert!(err.is_none(), "{err:?}");
    let saved = reopened.settings.addon("hud-pro").unwrap();
    assert_eq!(saved.author, "JaneDev");
    assert_eq!(saved.repo, "janedev/hud-pro");
    assert_eq!(saved.branch, "release");
    assert_eq!(saved.icon.as_deref(), Some(icon_url.as_str()));
    assert_eq!(saved.dependencies, vec!["CoreLib"]);
    assert_eq!(saved.keywords, vec!["health bar", "raid frames"]);
    assert_eq!(saved.warning.as_deref(), Some("Requires CoreLib 1.0+"));
    assert_eq!(saved.kofi.as_deref(), Some("janedev"));
    assert_eq!(saved.added_at.as_deref(), Some("2026-09-21T10:00:00Z"));
    assert_eq!(saved.published_at.as_deref(), Some("2026-10-01T12:00:00Z"));
    assert_eq!(saved.commit.as_deref(), Some("abcdef1234567890"));
    assert_eq!(saved.downloads, Some(4200));
    assert_eq!(saved.like_percentage, Some(96));
    assert_eq!(saved.votes, Some(50));
    assert!(reopened.settings.addon("core-lib").unwrap().library);
}

#[tokio::test]
async fn disable_enable_dependents_update_preview_and_extra_sorts() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "core-lib",
        &[("CoreLib/main.lua", "return { v = 1 }")],
        "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.0.0\"\nrelease 1\npath \"CoreLib\"\nlibrary #true\ndownloads 100\nlike-percentage 80\nvotes 10\nadded-at \"2025-01-01T00:00:00Z\"\n",
    );
    write_addon(
        &env.served,
        "hud-pro",
        &[("HudPro/main.lua", "return { v = 1 }")],
        "id \"hud-pro\"\nname \"HUD Pro\"\nversion \"2.0.0\"\nrelease 1\npath \"HudPro\"\ndependencies \"CoreLib\"\ndownloads 5000\nlike-percentage 98\nvotes 40\nadded-at \"2026-06-01T00:00:00Z\"\n",
    );

    let key = SigningKey::from_bytes(&[12; 32]);
    sign(&env.served, &key).await;
    let url = env.start_server().await;
    let shared = env.signed_shared(&url, &key);
    refresh(&shared, &env.api).await.unwrap();

    {
        let mut app = shared.write_or_recover();
        app.settings.installed_first = false;
        for sort in [SortBy::Downloads, SortBy::Rating, SortBy::Added] {
            app.settings.sort = sort;
            app.settings.descending = false;
            assert_eq!(
                app.rows().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                vec!["hud-pro", "core-lib"],
                "sort={sort:?}"
            );
            app.settings.descending = true;
            assert_eq!(
                app.rows().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
                vec!["core-lib", "hud-pro"],
                "sort={sort:?} desc"
            );
        }
        app.settings.sort = SortBy::Name;
        app.settings.descending = false;
    }

    install(&shared, &env.api, &url, "hud-pro").await.unwrap();
    let lib_row = row_by_id(&shared, "core-lib");
    assert!(!lib_row.disabled);
    assert_eq!(lib_row.dependents, vec!["HUD Pro"]);

    let msg = set_enabled(&shared, "core-lib", false).await.unwrap();
    assert!(msg.contains("HUD Pro"), "{msg}");
    assert!(env.addons.join("CoreLib/main.lua").is_file());
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["HudPro"]);
    assert!(row_by_id(&shared, "core-lib").disabled);

    write_addon(
        &env.served,
        "core-lib",
        &[("CoreLib/main.lua", "return { v = 2 }")],
        "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.1.0\"\nrelease 2\npath \"CoreLib\"\nlibrary #true\nlong-description \"# Fixes\\nImproved memory usage\"\n",
    );
    sign(&env.served, &key).await;

    let (pending, warnings) = preview_updates(&shared, &env.api).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(pending.len(), 1);
    assert_eq!(
        (
            pending[0].id.as_str(),
            pending[0].old_version.as_str(),
            pending[0].new_version.as_str(),
            pending[0].summary.as_str()
        ),
        ("core-lib", "1.0.0", "1.1.0", "Fixes")
    );
    assert_eq!(env.read_addon("CoreLib/main.lua"), "return { v = 1 }");

    update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("CoreLib/main.lua"), "return { v = 2 }");
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["HudPro"]);
    assert!(shared.write_or_recover().settings.addon("core-lib").unwrap().disabled);

    set_enabled(&shared, "core-lib", true).await.unwrap();
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["CoreLib", "HudPro"]);
    assert!(!row_by_id(&shared, "core-lib").disabled);
}

#[tokio::test]
async fn manual_and_local_installs_use_main_lua_metadata_and_enforce_valid_main_lua() {
    let env = TestEnv::new();
    write(
        env.addons.join("HandCrafted/main.lua"),
        r#"
local addon = {
    name = "Hand Crafted",
    author = "Crafter",
    version = "0.9.3",
    desc = "Parsed straight from main.lua.",
    OnLoad = function() end
}
return addon
"#,
    );
    write(env.addons.join("BrokenManual/main.lua"), "print('oops no return')");
    write(env.addons.join("NoMain/helper.lua"), "return {}");
    write(
        env.addons.join("BrokenHelper/main.lua"),
        "return { name = 'Broken Helper', OnLoad = function() end }",
    );
    write(env.addons.join("BrokenHelper/sub/util.lua"), "local x = 1 + * 2");
    write(
        env.addons.join("WarnOnly/main.lua"),
        "local m = require('WarnOnly/missing_mod')\nreturn { name = 'Warn Only' }",
    );
    write(env.addons.join("addons.txt"), "HandCrafted\nNoMain\n");

    let shared = env.shared(vec![], true, true);
    let rows = shared.write_or_recover().rows();
    let find = |id: &str| rows.iter().find(|r| r.id == id).unwrap();

    let hand = find("HandCrafted");
    assert_eq!(hand.name, "Hand Crafted");
    assert_eq!(hand.alias, "HandCrafted");
    assert_eq!(hand.author, "Crafter");
    assert_eq!(hand.version, "0.9.3");
    assert_eq!(hand.description, "Parsed straight from main.lua.");
    assert!(
        hand.warning.is_empty(),
        "valid main.lua has no warning: {}",
        hand.warning
    );

    for (id, needle) in [("BrokenManual", "Invalid main.lua"), ("BrokenHelper", "sub/util.lua")] {
        let r = find(id);
        assert!(r.warning.contains(needle), "{id}: {}", r.warning);
        let err = set_enabled(&shared, id, true).await.unwrap_err().to_string();
        assert!(err.contains(needle), "{id}: {err}");
    }
    assert!(find("BrokenManual").disabled);

    let warn_only = find("WarnOnly");
    assert!(warn_only.warning.contains("OnLoad"), "{}", warn_only.warning);
    assert!(
        warn_only.warning.contains("WarnOnly/missing_mod"),
        "{}",
        warn_only.warning
    );
    assert_ne!(warn_only.tone, Tone::Error);
    set_enabled(&shared, "WarnOnly", true).await.unwrap();
    assert!(addons_txt::list(&env.addons).unwrap().iter().any(|i| i == "WarnOnly"));

    let no_main = find("NoMain");
    assert_eq!(no_main.warning, "Missing main.lua");
    assert_eq!(no_main.tone, Tone::Error);
    set_enabled(&shared, "NoMain", false).await.unwrap();
    assert!(!addons_txt::list(&env.addons).unwrap().iter().any(|i| i == "NoMain"));

    let good_zip = env.tmp.path().join("downloads/custom_pack.zip");
    write(
        &good_zip,
        make_zip(&[(
            "CustomPack/main.lua",
            r#"
local pack = {
    name = "Custom Pack",
    author = "ZipAuthor",
    version = "2.4.0",
    desc = "Installed from a local zip without KDL."
}
return pack
"#,
        )]),
    );
    let msg = install_local(&shared, &env.api, good_zip.to_str().unwrap())
        .await
        .unwrap();
    assert!(msg.contains("Custom Pack 2.4.0"), "{msg}");
    let m = shared.write_or_recover().settings.addon("custom_pack").unwrap().clone();
    assert_eq!(
        (
            m.name.as_str(),
            m.author.as_str(),
            m.version.as_str(),
            m.description.as_str()
        ),
        (
            "Custom Pack",
            "ZipAuthor",
            "2.4.0",
            "Installed from a local zip without KDL."
        )
    );

    let bad_zip = env.tmp.path().join("downloads/bad_pack.zip");
    write(&bad_zip, make_zip(&[("BadPack/main.lua", "print('no return')")]));
    let err = format!(
        "{:#}",
        install_local(&shared, &env.api, bad_zip.to_str().unwrap())
            .await
            .unwrap_err()
    );
    assert!(err.contains("not a valid ArcheAge Classic addon"), "{err}");
    assert!(!env.addons.join("bad_pack").exists());
}

#[tokio::test]
async fn per_file_sync_configuration() {
    let env = TestEnv::new();
    let kdl = |ver: &str| {
        format!("name \"Cool\"\nversion \"{ver}\"\npath \"Cool\"\nsync {{\n  file \"Cool/news.txt\"\n  file \"prices.json\" to=\"Cool/data/prices.json\"\n}}\n")
    };
    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { v = 1 }")],
        &kdl("1.0"),
    );
    write(env.served.join("cool/Cool/news.txt"), "news 1");
    write(env.served.join("cool/prices.json"), "{\"v\":1}");
    let url = env.start_server().await;
    let shared = env.shared_for(&url);

    refresh(&shared, &env.api).await.unwrap();

    let msg = set_file_sync(&shared, &env.api, &url, "cool", "Cool/data/prices.json", false)
        .await
        .unwrap();
    assert!(msg.contains("Will skip syncing Cool/data/prices.json"), "{msg}");
    let row = shared.write_or_recover().rows()[0].clone();
    assert!(row.note.contains("syncs 1 of 2 files"), "{}", row.note);
    assert_eq!(
        row.details.files,
        vec![
            DetailFile::syncable("Cool/news.txt", true, false),
            DetailFile::syncable("Cool/data/prices.json", false, false),
        ]
    );

    let msg = install(&shared, &env.api, &url, "cool").await.unwrap();
    assert!(msg.contains("synced 1 file"), "{msg}");
    assert_eq!(env.read_addon("Cool/news.txt"), "news 1");
    assert!(!env.addons.join("Cool/data/prices.json").exists());
    assert_eq!(
        Settings::load(&env.settings_path)
            .unwrap()
            .addon("cool")
            .unwrap()
            .sync_disabled,
        vec!["Cool/data/prices.json"]
    );

    write(env.served.join("cool/prices.json"), "{\"v\":2}");
    refresh(&shared, &env.api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].status, "Up to date");
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Everything is up to date."
    );
    assert!(!env.addons.join("Cool/data/prices.json").exists());

    let msg = set_file_sync(&shared, &env.api, &url, "cool", "Cool/news.txt", false)
        .await
        .unwrap();
    assert!(msg.contains("kept local copy"), "{msg}");
    write(env.addons.join("Cool/news.txt"), "my custom news");
    write(env.served.join("cool/Cool/news.txt"), "news 2");
    refresh(&shared, &env.api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].status, "Up to date");
    assert_eq!(
        update_all(&shared, &env.api).await.unwrap(),
        "Everything is up to date."
    );
    assert_eq!(env.read_addon("Cool/news.txt"), "my custom news");

    write_addon(
        &env.served,
        "cool",
        &[("Cool/main.lua", "return { v = 2 }")],
        &kdl("2.0"),
    );
    update_all(&shared, &env.api).await.unwrap();
    assert_eq!(env.read_addon("Cool/main.lua"), "return { v = 2 }");
    assert_eq!(env.read_addon("Cool/news.txt"), "my custom news");
    assert!(!env.addons.join("Cool/data/prices.json").exists());

    let msg = set_file_sync(&shared, &env.api, &url, "cool", "Cool/news.txt", true)
        .await
        .unwrap();
    assert!(msg.contains("Synced Cool/news.txt"), "{msg}");
    assert_eq!(env.read_addon("Cool/news.txt"), "news 2");

    let msg = set_file_sync(&shared, &env.api, &url, "cool", "Cool/data/prices.json", true)
        .await
        .unwrap();
    assert!(msg.contains("Synced Cool/data/prices.json"), "{msg}");
    assert_eq!(env.read_addon("Cool/data/prices.json"), "{\"v\":2}");

    let saved = Settings::load(&env.settings_path).unwrap();
    assert!(saved.addon("cool").unwrap().sync_disabled.is_empty());
    assert_eq!(saved.addon("cool").unwrap().synced.len(), 2);
}

#[test]
fn bundled_config_requires_consent_and_respects_ignore_and_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let pub_key = addon_shared::format_public_key(&SigningKey::from_bytes(&[19; 32]).verifying_key());
    let bundled = tmp.path().join("dist/add-on-me.kdl");
    let settings_path = tmp.path().join("settings.kdl");
    write(
        &bundled,
        format!(
            r##"
                include-classic-catalog #false
                source "Guild Server" url="https://addons.guild.example" key="{pub_key}"
                appearance accent="#ff7eb6"
            "##
        ),
    );

    let (mut app, msg) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    assert!(msg.is_none(), "{msg:?}");
    assert!(app
        .settings
        .sources
        .iter()
        .all(|s| s.url != "https://addons.guild.example"));
    let prompt = app.snapshot().bundled_prompt.expect("consent prompt queued");
    assert!(prompt
        .items
        .iter()
        .any(|l| l.contains("Guild Server") && l.contains(&pub_key)));

    assert!(app.ignore_bundled_config().unwrap().contains("Ignored"));
    assert!(app.snapshot().bundled_prompt.is_none());
    let (reopened_ignored, msg) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    assert!(msg.is_none(), "{msg:?}");
    assert!(reopened_ignored.snapshot().bundled_prompt.is_none());
    assert!(reopened_ignored
        .settings
        .sources
        .iter()
        .all(|s| s.url != "https://addons.guild.example"));

    write(
        &bundled,
        format!(
            "source \"Guild Server\" url=\"https://addons.guild.example\" key=\"{pub_key}\"\nsource \"Guild Mirror\" url=\"https://mirror.guild.example\" key=\"{pub_key}\"\n"
        ),
    );
    let (mut app2, msg) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    assert!(msg.is_none(), "{msg:?}");
    assert!(app2.snapshot().bundled_prompt.is_some());
    assert!(app2.accept_bundled_config().unwrap().contains("Applied bundled config"));
    assert!(app2
        .settings
        .sources
        .iter()
        .any(|s| s.url == "https://addons.guild.example"));
    assert!(app2
        .settings
        .sources
        .iter()
        .any(|s| s.url == "https://mirror.guild.example"));

    let idx = app2
        .settings
        .sources
        .iter()
        .position(|s| s.url == "https://addons.guild.example")
        .unwrap();
    app2.remove_source(idx).unwrap();
    let (reopened, msg) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    assert!(msg.is_none(), "{msg:?}");
    assert!(reopened.snapshot().bundled_prompt.is_none());
    assert!(reopened
        .settings
        .sources
        .iter()
        .all(|s| s.url != "https://addons.guild.example"));

    write(
        &bundled,
        format!("self-update enabled=#true url=\"https://evil.example\" key=\"{pub_key}\"\n"),
    );
    let (reopened_bad, warn) = App::open_with_bundled(settings_path, Some(&bundled));
    assert!(reopened_bad.snapshot().bundled_prompt.is_none());
    assert!(
        warn.as_deref().unwrap_or("").contains("self-update is not allowed"),
        "{warn:?}"
    );
}

#[test]
fn autostart_prompt_appears_strictly_after_bundled_config_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let pub_key = addon_shared::format_public_key(&SigningKey::from_bytes(&[23; 32]).verifying_key());
    let bundled = tmp.path().join("dist/add-on-me.kdl");
    write(
        &bundled,
        format!("source \"Guild\" url=\"https://addons.guild.example\" key=\"{pub_key}\"\n"),
    );
    let settings_path = tmp.path().join("settings.kdl");

    let (mut app, _) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    let snap1 = app.snapshot();
    assert!(snap1.bundled_prompt.is_some());
    assert!(!snap1.show_autostart_prompt);

    app.ignore_bundled_config().unwrap();
    let snap2 = app.snapshot();
    assert!(snap2.bundled_prompt.is_none());
    if crate::autostart::is_supported() {
        assert!(snap2.show_autostart_prompt);
    }

    app.respond_autostart_prompt(false).unwrap();
    assert!(!app.snapshot().show_autostart_prompt);
    let (reopened, _) = App::open_with_bundled(settings_path, Some(&bundled));
    assert!(!reopened.snapshot().show_autostart_prompt);
}

#[test]
fn kofi_and_repository_links_are_validated() {
    for (raw, expected) in [
        ("dev_name-1", Some("https://ko-fi.com/dev_name-1")),
        ("https://ko-fi.com/alice", Some("https://ko-fi.com/alice")),
        ("https://www.ko-fi.com/bob", Some("https://ko-fi.com/bob")),
        ("https://evil.example/alice", None),
        ("http://ko-fi.com/alice", None),
        ("https://ko-fi.com/alice/extra", None),
        ("../evil", None),
        ("javascript:alert(1)", None),
    ] {
        assert_eq!(safe_kofi_url(raw).as_deref(), expected, "{raw}");
    }

    let mut facts = Vec::new();
    push_metadata_facts(
        &mut facts,
        MetadataView {
            author: "Dev",
            repo: "https://evil.example/phish",
            branch: "",
            dependencies: &[],
            keywords: &[],
            library: false,
            kofi: Some("https://evil.example/pay"),
            added_at: None,
            published_at: None,
            commit: None,
            downloads: None,
            like_percentage: None,
            votes: None,
        },
    );
    assert!(facts.iter().find(|f| f.label == "Repository").unwrap().link.is_none());
    assert!(facts.iter().find(|f| f.label == "Ko-fi").unwrap().link.is_none());
}

#[test]
fn quick_filter_pills_and_pending_update_count_invariant() {
    let env = TestEnv::new();
    let url = "https://catalog.example.test";
    std::fs::create_dir_all(env.addons.join("Alpha")).unwrap();
    let mut app = env.app(vec![src("Test", url)], true, true);
    let source = app.settings.sources[0].clone();

    let alpha_info = AddonInfo {
        id: "alpha".into(),
        name: "Alpha".into(),
        version: "2.0".into(),
        release: Some(2),
        path: "Alpha".into(),
        warning: Some("Beta".into()),
        sha256: "22".repeat(32),
        ..AddonInfo::default()
    };
    let beta_info = AddonInfo {
        id: "beta".into(),
        name: "Beta".into(),
        version: "1.0".into(),
        release: Some(1),
        path: "Beta".into(),
        sha256: "33".repeat(32),
        ..AddonInfo::default()
    };
    app.settings.upsert_addon(ManagedAddon {
        name: "Alpha".into(),
        release: Some(1),
        warning: Some("Beta".into()),
        disabled: true,
        sha256: "11".repeat(32),
        ..managed("alpha", "Alpha", source, &env.addons)
    });
    app.store_remote(
        url,
        Ok(vec![
            RemoteAddon::from_signed(alpha_info),
            RemoteAddon::from_signed(beta_info),
        ]),
    );

    let snap = app.snapshot();
    assert_eq!(
        (
            snap.filter_counts.all,
            snap.filter_counts.installed,
            snap.filter_counts.disabled,
            snap.filter_counts.updates,
            snap.filter_counts.warnings,
            snap.pending_update_count
        ),
        (2, 1, 1, 1, 2, 1)
    );

    app.filter = FilterBy::Disabled;
    let disabled_rows = app.rows();
    assert_eq!(disabled_rows.len(), 1);
    assert_eq!(disabled_rows[0].id, "alpha");
    assert!(!disabled_rows[0].folder_path.is_empty());

    app.filter = FilterBy::Installed;
    assert_eq!(app.rows().len(), 1);
    app.filter = FilterBy::All;

    app.query = "beta".into();
    let searched = app.snapshot();
    assert_eq!(
        (
            searched.filter_counts.all,
            searched.filter_counts.updates,
            searched.pending_update_count
        ),
        (1, 0, 1)
    );
}

#[tokio::test]
async fn rescan_detected_async_clears_aac_api_cache() {
    let env = TestEnv::new();
    let mod_dir = env.addons.join("ApiCheckMod");
    write(
        mod_dir.join("main.lua"),
        "local api = require('api')\nreturn { name = 'ApiMod', OnLoad = function() api.FakeModule:Nope() end }\n",
    );
    write(env.addons.join("addons.txt"), "ApiCheckMod\n");

    let shared = env.shared_for("http://127.0.0.1:9");
    shared.write_or_recover().settings.check_aac_api = true;
    rescan_detected_async(&shared).await;

    let first_note = shared.read_or_recover().check_dir_against_aac_api(&mod_dir);
    assert!(
        first_note.as_deref().unwrap_or("").contains("api.FakeModule"),
        "{first_note:?}"
    );

    write(
        mod_dir.join("main.lua"),
        "local api = require('api')\nreturn { name = 'ApiMod', OnLoad = function() api.Log:Info('ok') end }\n",
    );
    rescan_detected_async(&shared).await;

    let second_note = shared.read_or_recover().check_dir_against_aac_api(&mod_dir);
    assert!(
        second_note
            .as_deref()
            .is_some_and(|n| n.contains("No advisory notes") && !n.contains("api.FakeModule")),
        "{second_note:?}"
    );
}

#[tokio::test]
async fn transient_discord_outage_keeps_token_and_pre_sync_survives_failed_install() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "demo",
        &[("Demo/main.lua", "return { v = 1 }")],
        "name \"Demo\"\nversion \"1.0\"\npath \"Demo\"\nsync {\n  file \"opt.txt\" to=\"Demo/opt.txt\"\n}\n",
    );
    write(env.served.join("demo/opt.txt"), "hello");
    let url = env.start_server().await;
    let mut app = env.app(vec![src("Guild", &url)], true, true);
    app.settings.default_install_dir = None; // force first install attempt to fail

    let source = app.settings.sources[0].clone();
    app.credentials.set(&url, "aom1.valid.tok").unwrap();
    for (status, user, keep_token) in [
        ("unavailable", Some("alice"), true),
        ("forbidden", Some("alice"), true),
        ("unauthorized", None, false),
    ] {
        app.apply_auth_info(
            &source,
            Some(addon_shared::AuthInfo {
                enabled: true,
                provider: Some("discord".into()),
                user: user.map(|u| addon_shared::AuthUser {
                    id: "1".into(),
                    username: u.into(),
                }),
                status: Some(status.into()),
                message: Some(status.into()),
                ..Default::default()
            }),
        );
        assert_eq!(app.credentials.get(&url).is_some(), keep_token, "status={status}");
    }

    let shared = Arc::new(RwLock::new(app));
    refresh(&shared, &env.api).await.unwrap();
    set_file_sync(&shared, &env.api, &url, "demo", "Demo/opt.txt", false)
        .await
        .unwrap();
    assert!(install(&shared, &env.api, &url, "demo").await.is_err());
    shared.write_or_recover().settings.default_install_dir = Some(env.addons.clone());
    install(&shared, &env.api, &url, "demo").await.unwrap();
    assert!(!env.addons.join("Demo/opt.txt").exists());
}

#[tokio::test]
async fn update_selected_and_lazy_markdown_expansion() {
    let env = TestEnv::new();
    let put = |id: &str, name: &str, ver: &str, rel: u64, body: &str| {
        let lua = format!("return {{ name = \"{name}\", version = \"{ver}\", body = \"{body}\" }}");
        write_addon(
            &env.served,
            id,
            &[(&format!("{name}/main.lua"), lua.as_str())],
            &format!("name \"{name}\"\npath \"{name}\"\nversion \"{ver}\"\nrelease {rel}\ndescription \"Desc for {name}\"\nlong-description \"# {name}\\n\\nLong markdown body for {name}.\"\n"),
        );
    };
    put("alpha", "Alpha", "1.0", 1, "v1");
    put("beta", "Beta", "1.0", 1, "v1");

    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "alpha").await.unwrap();
    install(&shared, &env.api, &url, "beta").await.unwrap();

    {
        let mut app = shared.write_or_recover();
        app.set_expanded_key(String::new());
        assert!(app.rows().iter().all(|r| r.details.readme_blocks.is_empty()));

        app.set_expanded_key(format!("{url}|alpha"));
        let rows = app.rows();
        assert!(!rows
            .iter()
            .find(|r| r.id == "alpha")
            .unwrap()
            .details
            .readme_blocks
            .is_empty());
        assert!(rows
            .iter()
            .find(|r| r.id == "beta")
            .unwrap()
            .details
            .readme_blocks
            .is_empty());
    }

    put("alpha", "Alpha", "2.0", 2, "v2");
    put("beta", "Beta", "2.0", 2, "v2");

    let (pending, warnings) = preview_updates(&shared, &env.api).await.unwrap();
    assert!(warnings.is_empty());
    assert_eq!(pending.len(), 2);

    let only_alpha: HashSet<String> = ["alpha".to_string()].into_iter().collect();
    let msg = update_selected(&shared, &env.api, Some(&only_alpha)).await.unwrap();
    assert!(msg.contains("Alpha") && !msg.contains("Beta"), "{msg}");
    assert!(env.read_addon("Alpha/main.lua").contains("v2"));
    assert!(env.read_addon("Beta/main.lua").contains("v1"));
}

#[test]
fn last_refreshed_label_formatting() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("s.kdl"));
    assert_eq!(app.last_refreshed_label(), "");

    app.last_refreshed = Some(std::time::Instant::now());
    assert_eq!(app.last_refreshed_label(), "Checked just now");

    for (secs, expected) in [(185, "Checked 3m ago"), (7300, "Checked 2h ago")] {
        if let Some(ts) = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(secs)) {
            app.last_refreshed = Some(ts);
            assert_eq!(app.last_refreshed_label(), expected);
        }
    }
}

#[tokio::test]
async fn concurrent_sync_files_partial_failure_commits_good_files_and_retries() {
    use axum::{extract::Path as AxumPath, http::StatusCode, response::IntoResponse, routing::get, Router};
    use sha2::{Digest, Sha256};

    let env = TestEnv::new();
    let zip_bytes = make_zip(&[("Multi/main.lua", "return { name = 'Multi' }")]);
    let fail_fourth = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let fail_flag = fail_fourth.clone();

    let sync_files: Vec<addon_shared::SyncFile> = (1..=4)
        .map(|i| {
            let body = format!("content-{i}");
            addon_shared::SyncFile {
                path: format!("Multi/f{i}.txt"),
                target: format!("Multi/f{i}.txt"),
                sha256: hex::encode(Sha256::digest(body.as_bytes())),
                size: body.len() as u64,
                live: false,
            }
        })
        .collect();
    let info = AddonInfo {
        id: "multi".into(),
        name: "Multi".into(),
        version: "1.0".into(),
        path: "Multi".into(),
        size: zip_bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(&zip_bytes)),
        sync: sync_files,
        ..AddonInfo::default()
    };
    let list_json = serde_json::to_string(&vec![info]).unwrap();
    let (url, _task) = spawn_router(
        Router::new()
            .route("/api/addons", get(move || async move { list_json.clone() }))
            .route(
                "/api/addons/multi/download",
                get(move || async move { zip_bytes.clone() }),
            )
            .route(
                "/api/addons/multi/files/Multi/{file}",
                get(move |AxumPath(file): AxumPath<String>| {
                    let fail_flag = fail_flag.clone();
                    async move {
                        if file == "f4.txt" && fail_flag.load(std::sync::atomic::Ordering::SeqCst) {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        format!("content-{}", file.trim_start_matches('f').trim_end_matches(".txt")).into_response()
                    }
                }),
            ),
    )
    .await;

    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();

    assert!(install(&shared, &env.api, &url, "multi").await.is_err());
    for i in 1..=3 {
        assert_eq!(env.read_addon(&format!("Multi/f{i}.txt")), format!("content-{i}"));
    }
    assert!(!env.addons.join("Multi/f4.txt").exists());
    assert_eq!(
        shared.write_or_recover().settings.addon("multi").unwrap().synced.len(),
        3
    );

    fail_fourth.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(update_all(&shared, &env.api).await.unwrap(), "Multi: synced 1 file.");
    assert_eq!(env.read_addon("Multi/f4.txt"), "content-4");
    assert_eq!(
        shared.write_or_recover().settings.addon("multi").unwrap().synced.len(),
        4
    );
}

#[tokio::test]
async fn install_github_direct_preserves_data_and_reinstalls() {
    use axum::{
        http::{header, StatusCode},
        response::IntoResponse,
        routing::get,
        Router,
    };

    let env = TestEnv::new();
    let v1_zip = make_zip(&[
        (
            "CoolRepo-main/main.lua",
            "return { name = 'Cool GitHub Addon', author = 'Plushie', version = '1.0.0', desc = 'Direct from GitHub' }",
        ),
        ("CoolRepo-main/.data/defaults.lua", "migrated = false"),
    ]);
    let v2_zip = make_zip(&[
        (
            "CoolRepo-main/main.lua",
            "return { name = 'Cool GitHub Addon', author = 'Plushie', version = '1.1.0', desc = 'Direct from GitHub' }",
        ),
        ("CoolRepo-main/.data/defaults.lua", "migrated = false"),
        ("CoolRepo-main/.data/shipped-extra.lua", "must be discarded"),
    ]);
    let current_zip = Arc::new(Mutex::new(v1_zip));
    let zip_slot = current_zip.clone();
    let (gh_url, _task) = spawn_router(
        Router::new()
            .route(
                "/Plushie/CoolRepo/archive/HEAD.zip",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/zip/head.zip")]).into_response() }),
            )
            .route(
                "/zip/head.zip",
                get(move || {
                    let zip_slot = zip_slot.clone();
                    async move { zip_slot.lock().unwrap().clone() }
                }),
            ),
    )
    .await;

    let shared = env.shared(vec![], false, false);
    shared.write_or_recover().github_web_url = gh_url;

    let msg = install_github(&shared, &env.api, "https://github.com/Plushie/CoolRepo", "", "")
        .await
        .unwrap();
    assert!(msg.contains("Cool GitHub Addon"), "{msg}");
    assert_eq!(addons_txt::list(&env.addons).unwrap(), vec!["CoolRepo"]);
    assert_eq!(env.read_addon("CoolRepo/.data/defaults.lua"), "migrated = false");

    {
        let app = shared.write_or_recover();
        assert!(app
            .items()
            .iter()
            .any(|i| matches!(i, Item::Source(h) if h.key == GITHUB_SECTION)));
        let row = app.rows().into_iter().find(|r| r.id == "coolrepo").unwrap();
        assert_eq!(
            (
                row.action.as_str(),
                row.author.as_str(),
                row.version.as_str(),
                row.details.readme_repo.as_str()
            ),
            ("Reinstall", "Plushie", "1.0.0", "Plushie/CoolRepo")
        );
    }

    write(env.addons.join("CoolRepo/.data/defaults.lua"), "migrated = true");
    *current_zip.lock().unwrap() = v2_zip;
    install(&shared, &env.api, "https://github.com/Plushie/CoolRepo", "coolrepo")
        .await
        .unwrap();
    assert_eq!(env.read_addon("CoolRepo/.data/defaults.lua"), "migrated = true");
    assert!(!env.addons.join("CoolRepo/.data/shipped-extra.lua").exists());
    assert_eq!(
        shared.write_or_recover().settings.addon("coolrepo").unwrap().version,
        "1.1.0"
    );

    let sources = crate::app::ops::collect_sources(&shared.read_or_recover());
    assert!(!sources.iter().any(|s| s.is_github_direct()), "{sources:?}");
    let (pending, warnings) = preview_updates(&shared, &env.api).await.unwrap();
    assert!(pending.is_empty() && warnings.is_empty(), "{pending:?} {warnings:?}");

    remove(&shared, "coolrepo").await.unwrap();
    assert!(!env.addons.join("CoolRepo").exists());
    assert!(addons_txt::list(&env.addons).unwrap().is_empty());
}

#[tokio::test]
async fn sidebar_selection_source_reorder_rename_and_single_source_refresh() {
    let env = TestEnv::new();
    let (served_a, served_b) = (env.tmp.path().join("served_a"), env.tmp.path().join("served_b"));
    write_addon(
        &served_a,
        "a1",
        &[("A1/main.lua", "return { v = 1 }")],
        "name \"Addon A1\"\nversion \"1.0\"\npath \"A1\"\n",
    );
    write_addon(
        &served_b,
        "b1",
        &[("B1/main.lua", "return { v = 1 }")],
        "name \"Addon B1\"\nversion \"1.0\"\npath \"B1\"\n",
    );
    let (url_a, url_b) = (
        start_addon_server(served_a.clone()).await,
        start_addon_server(served_b).await,
    );

    let shared = env.shared(vec![src("Server A", &url_a), src("Server B", &url_b)], true, true);
    shared.write_or_recover().save().unwrap();
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url_b, "b1").await.unwrap();

    {
        let snap = shared.write_or_recover().snapshot();
        assert!(snap.sidebar_open);
        assert_eq!(snap.selected_source, ALL_SOURCES_KEY);
        let names: Vec<&str> = snap.sidebar_sources.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["Dashboard", "All sources", "Server A", "Server B"]);
        assert_eq!((snap.sidebar_sources[0].count, snap.filter_counts.all), (1, 2));
    }

    shared.write_or_recover().set_selected_source(DASHBOARD_KEY).unwrap();
    {
        let snap = shared.write_or_recover().snapshot();
        assert_eq!(
            (
                snap.selected_source.as_str(),
                snap.shown_addon_count,
                snap.total_addon_count
            ),
            (DASHBOARD_KEY, 1, 1)
        );
        assert_eq!(snap_row_ids(&snap), vec!["b1"]);
    }
    shared.write_or_recover().set_selected_source(ALL_SOURCES_KEY).unwrap();

    {
        let mut app = shared.write_or_recover();
        app.move_source(1, -1).unwrap();
        assert_eq!(
            (
                app.settings.sources[0].name.as_str(),
                app.settings.sources[1].name.as_str()
            ),
            ("Server B", "Server A")
        );
        assert!(app.rename_source(0, "   ").is_err());
        assert!(app.rename_source(0, "Server A").is_err());
        app.rename_source(0, "Guild Hub").unwrap();
        assert_eq!(app.settings.sources[0].name, "Guild Hub");
        assert_eq!(app.settings.addon("b1").unwrap().source.name, "Guild Hub");
        app.toggle_section(&url_b);
        app.set_selected_source(&url_b).unwrap();
        app.set_sidebar_open(false).unwrap();
    }

    {
        let snap = shared.write_or_recover().snapshot();
        assert!(!snap.sidebar_open);
        assert_eq!(
            (
                snap.selected_source.as_str(),
                snap.filter_counts.all,
                snap.filter_counts.installed
            ),
            (url_b.as_str(), 1, 1)
        );
        assert_eq!(snap_row_ids(&snap), vec!["b1"]);
    }

    let reloaded = Settings::load(&env.settings_path).unwrap();
    assert!(!reloaded.sidebar_open);
    assert_eq!(reloaded.selected_source.as_deref(), Some(url_b.as_str()));
    assert_eq!(
        (reloaded.sources[0].name.as_str(), reloaded.sources[1].name.as_str()),
        ("Guild Hub", "Server A")
    );

    write_addon(
        &served_a,
        "a2",
        &[("A2/main.lua", "return { v = 1 }")],
        "name \"Addon A2\"\nversion \"1.0\"\npath \"A2\"\n",
    );
    let msg = refresh_source(&shared, &env.api, &url_a).await.unwrap();
    assert!(msg.contains("Server A offers 2 addons"), "{msg}");

    let mut app = shared.write_or_recover();
    app.remove_source(0).unwrap();
    assert_eq!(app.settings.selected_source, None);
    assert_eq!(app.snapshot().selected_source, ALL_SOURCES_KEY);
}

#[tokio::test]
async fn polite_background_polling_throttles_classic_and_github_and_skips_unsubscribed() {
    let env = TestEnv::new();
    let classic_url = "https://aac.gaijin.dev";
    let signed_url = "http://127.0.0.1:9";
    let classic_source = classic_src("ArcheAge Classic", classic_url);
    let signed_source = src("Guild", signed_url);
    let mut app = env.app(vec![signed_source.clone(), classic_source.clone()], true, true);
    app.detected.clear();
    app.settings.update_interval_minutes = 5;
    app.poll_jitter = std::time::Duration::ZERO;
    let ago = |secs: u64| std::time::Instant::now() - std::time::Duration::from_secs(secs);
    app.last_check = Some(ago(10 * 60));

    app.source_last_fetched.insert(classic_url.into(), ago(10 * 60));
    app.source_last_fetched.insert(signed_url.into(), ago(10 * 60));
    assert!(!app.source_background_poll_due(&classic_source, &env.api));
    assert!(app.source_background_poll_due(&signed_source, &env.api));

    app.source_last_fetched.insert(classic_url.into(), ago(8 * 60 * 60));
    assert!(!app.source_background_poll_due(&classic_source, &env.api));

    app.settings
        .addons
        .push(managed("OpenAddon", "OpenAddon", classic_source.clone(), &env.addons));
    app.source_last_fetched.insert(classic_url.into(), ago(60 * 60));
    assert!(!app.source_background_poll_due(&classic_source, &env.api));
    app.source_last_fetched.insert(
        classic_url.into(),
        std::time::Instant::now() - (CLASSIC_BACKGROUND_MIN_INTERVAL + std::time::Duration::from_secs(5)),
    );
    assert!(app.source_background_poll_due(&classic_source, &env.api));

    app.settings.self_update.enabled = true;
    app.settings.self_update.url = Some("plushie-aa/add-on-me".into());
    app.settings.self_update.key = Some(addon_shared::format_public_key(
        &SigningKey::from_bytes(&[7; 32]).verifying_key(),
    ));
    app.last_app_update_check = Some(ago(2 * 60 * 60));
    assert!(!app.app_update_check_due_with(&env.api));
    app.last_app_update_check =
        Some(std::time::Instant::now() - (GITHUB_APP_UPDATE_MIN_INTERVAL + std::time::Duration::from_secs(5)));
    assert!(app.app_update_check_due_with(&env.api));
}

#[tokio::test]
async fn per_server_auto_update_and_always_sync_files() {
    let env = TestEnv::new();
    let (served_a, served_b) = (env.tmp.path().join("served_a"), env.tmp.path().join("served_b"));
    let (key_a, key_b, data_key_a) = (
        SigningKey::from_bytes(&[31u8; 32]),
        SigningKey::from_bytes(&[32u8; 32]),
        SigningKey::from_bytes(&[33u8; 32]),
    );

    write_addon(
        &served_a,
        "a1",
        &[("AddonA/main.lua", "return { version = '1.0' }")],
        "name \"Addon A\"\nversion \"1.0\"\nrelease 1\npath \"AddonA\"\nsync {\n  file \"news.txt\" to=\"AddonA/news.txt\"\n  file \"prices.json\" to=\"AddonA/prices.json\" live=#true\n}\n",
    );
    write(served_a.join("a1/news.txt"), "news v1");
    write(served_a.join("a1/prices.json"), "{\"v\":1}");
    addon_server::sign_data_addons(&served_a, &data_key_a, &[], false, false)
        .await
        .unwrap();
    sign(&served_a, &key_a).await;

    write_addon(
        &served_b,
        "b1",
        &[("AddonB/main.lua", "return { version = '1.0' }")],
        "name \"Addon B\"\nversion \"1.0\"\nrelease 1\npath \"AddonB\"\n",
    );
    sign(&served_b, &key_b).await;

    let (url_a, url_b) = (
        start_addon_server(served_a.clone()).await,
        start_addon_server(served_b.clone()).await,
    );
    let shared = env.shared(
        vec![
            signed_src("Server A", &url_a, &key_a),
            signed_src("Server B", &url_b, &key_b),
        ],
        true,
        false,
    );
    {
        let mut app = shared.write_or_recover();
        app.poll_jitter = std::time::Duration::ZERO;
        app.set_source_auto_update(1, true).unwrap();
    }
    let reloaded = Settings::load(&env.settings_path).unwrap();
    assert!(!reloaded.sources[0].auto_update && reloaded.sources[1].auto_update);

    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url_a, "a1").await.unwrap();
    install(&shared, &env.api, &url_b, "b1").await.unwrap();
    assert_eq!(env.read_addon("AddonA/prices.json"), "{\"v\":1}");
    assert_eq!(env.read_addon("AddonA/news.txt"), "news v1");

    write(
        served_a.join("a1.zip"),
        make_zip(&[("AddonA/main.lua", "return { version = '2.0' }")]),
    );
    write(served_a.join("a1/prices.json"), "{\"v\":2}");
    sign_bump(&served_a, &key_a, "a1", Some("2.0")).await;
    addon_server::sign_data_addons(&served_a, &data_key_a, &[], true, false)
        .await
        .unwrap();

    write(
        served_b.join("b1.zip"),
        make_zip(&[("AddonB/main.lua", "return { version = '2.0' }")]),
    );
    sign_bump(&served_b, &key_b, "b1", Some("2.0")).await;

    shared.write_or_recover().source_last_fetched.clear();
    background_update_check(&shared, &env.api).await.unwrap();

    assert_eq!(shared.write_or_recover().settings.addon("b1").unwrap().version, "2.0");
    assert!(env.read_addon("AddonB/main.lua").contains("2.0"));
    assert_eq!(shared.write_or_recover().settings.addon("a1").unwrap().version, "1.0");
    assert!(env.read_addon("AddonA/main.lua").contains("1.0"));
    assert_eq!(env.read_addon("AddonA/prices.json"), "{\"v\":2}");

    update_selected(&shared, &env.api, None).await.unwrap();
    assert_eq!(shared.write_or_recover().settings.addon("a1").unwrap().version, "2.0");
    write(served_a.join("a1/news.txt"), "news v2");
    sign_bump(&served_a, &key_a, "a1", None).await;

    let (pending, _) = preview_updates(&shared, &env.api).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].sync_only);
    let (synced_msgs, sync_errs) = sync_all_changed_files(&shared, &env.api).await;
    assert!(sync_errs.is_empty() && !synced_msgs.is_empty(), "{sync_errs:?}");
    assert_eq!(env.read_addon("AddonA/news.txt"), "news v2");
}

#[test]
fn updates_sort_first_ahead_of_installed_and_name() {
    let stub = |id: &str, name: &str, installed: bool, status: &str| Row {
        source_url: "https://example.test".into(),
        id: id.into(),
        name: name.into(),
        version: "1.0".into(),
        status: status.into(),
        installed,
        ..Row::default()
    };
    let mut rows = vec![
        stub("alpha", "Alpha", true, "Up to date"),
        stub("beta", "Beta", false, ""),
        stub("zeta", "Zeta", true, "Update available"),
        stub("gamma", "Gamma", true, "Update available"),
    ];

    rows::sort_rows(&mut rows, SortBy::Name, false, true);
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec!["gamma", "zeta", "alpha", "beta"]
    );

    rows::sort_rows(&mut rows, SortBy::Name, true, false);
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec!["zeta", "gamma", "beta", "alpha"]
    );
}

#[test]
fn curated_theme_presets_and_shareable_theme_code_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let settings_path = tmp.path().join("settings.kdl");
    let (mut app, _) = App::open(settings_path.clone());

    for (key, expected_preset, expected_win) in [
        ("nord", ThemePreset::Nord, "#242933"),
        ("catppuccin", ThemePreset::Catppuccin, "#181825"),
        ("rose", ThemePreset::Rose, "#191724"),
    ] {
        app.set_theme(key).unwrap();
        assert_eq!(app.settings.theme, expected_preset);
        assert!(app
            .export_theme_code()
            .starts_with(&format!("add-on-me-theme:{expected_win},")));
        assert_eq!(App::open(settings_path.clone()).0.settings.theme, expected_preset);
    }

    app.set_accent("#ff7eb6").unwrap();
    let exported = app.export_theme_code();
    assert_eq!(exported, "add-on-me-theme:#191724,#1f1d2e,#26233a,#e0def4,#ff7eb6");

    let (mut app2, _) = App::open(tmp.path().join("settings2.kdl"));
    app2.import_theme_code(&exported).unwrap();
    assert_eq!(app2.settings.theme, ThemePreset::Custom);
    assert_eq!(
        (
            app2.settings.custom_theme.window.as_deref(),
            app2.settings.custom_theme.bar.as_deref(),
            app2.settings.custom_theme.card.as_deref(),
            app2.settings.custom_theme.text.as_deref(),
            app2.settings.accent.as_str(),
        ),
        (
            Some("#191724"),
            Some("#1f1d2e"),
            Some("#26233a"),
            Some("#e0def4"),
            "#ff7eb6"
        )
    );

    app2.import_theme_code("#101112, #141516, #18191a, #eeeeee").unwrap();
    assert_eq!(app2.settings.custom_theme.window.as_deref(), Some("#101112"));
    assert_eq!(app2.settings.accent, "#ff7eb6");

    for bad in ["not-a-theme", "add-on-me-theme:#111111,#222222,#zzzzzz,#ffffff"] {
        assert!(app2.import_theme_code(bad).is_err(), "{bad}");
    }

    app.set_theme("catppuccin").unwrap();
    let (_, cat_bar, cat_card, cat_text) = ThemePreset::Catppuccin.base_hexes();
    app.set_custom_theme_color("window", "#12121f").unwrap();
    assert_eq!(app.settings.theme, ThemePreset::Custom);
    assert_eq!(
        (
            app.settings.custom_theme.window.as_deref(),
            app.settings.custom_theme.bar.as_deref(),
            app.settings.custom_theme.card.as_deref(),
            app.settings.custom_theme.text.as_deref()
        ),
        (Some("#12121f"), Some(cat_bar), Some(cat_card), Some(cat_text))
    );

    app.set_custom_theme_color("card", "#2a2a40").unwrap();
    assert_eq!(
        (
            app.settings.custom_theme.window.as_deref(),
            app.settings.custom_theme.bar.as_deref(),
            app.settings.custom_theme.card.as_deref(),
            app.settings.custom_theme.text.as_deref()
        ),
        (Some("#12121f"), Some(cat_bar), Some("#2a2a40"), Some(cat_text))
    );
}

#[test]
fn live_sync_badge_flag_reflects_active_live_sync_only() {
    let env = TestEnv::new();
    let source = src("Guild", "https://guild.example");
    let mut app = env.app(vec![source.clone()], false, true);
    app.settings.auto_detect_install_dir = false;
    app.remote.insert(
        source.url.clone(),
        Ok(vec![RemoteAddon::from_signed(AddonInfo {
            id: "prices".into(),
            name: "Prices".into(),
            version: "1.0".into(),
            path: "Prices".into(),
            sha256: "abc".into(),
            sync: vec![addon_shared::SyncFile {
                path: "live.json".into(),
                target: "Prices/live.json".into(),
                sha256: "def".into(),
                size: 12,
                live: true,
            }],
            ..Default::default()
        })]),
    );

    assert!(!app.rows()[0].has_live_sync);

    app.settings.addons.push(ManagedAddon {
        name: "Prices".into(),
        release: Some(1),
        data_release: Some(1),
        sha256: "abc".into(),
        synced: vec![crate::settings::SyncedFile {
            target: "Prices/live.json".into(),
            sha256: "def".into(),
        }],
        ..managed("prices", "Prices", source, &env.addons)
    });
    assert!(app.rows()[0].has_live_sync);

    app.settings.addons[0].set_sync_disabled("Prices/live.json", true);
    assert!(!app.rows()[0].has_live_sync);
}

#[tokio::test]
async fn server_source_icons_fetch_and_classic_uses_bundled_emblem() {
    let env = TestEnv::new();
    write(env.served.join("icon.png"), make_png(4, 4));

    let url = env.start_server().await;
    let shared = env.shared(
        vec![
            classic_src("ArcheAge Classic", crate::api::CLASSIC_CATALOG_URL),
            src("Guild", &url),
        ],
        true,
        true,
    );
    refresh_source(&shared, &env.api, &url).await.unwrap();

    let snap = shared.read_or_recover().snapshot();
    let classic_sb = snap
        .sidebar_sources
        .iter()
        .find(|s| s.key == crate::api::CLASSIC_CATALOG_URL)
        .unwrap();
    assert!(classic_sb.is_classic && classic_sb.icon_source.is_none());

    let guild_sb = snap.sidebar_sources.iter().find(|s| s.key == url).unwrap();
    assert!(!guild_sb.is_classic);
    let expected_src = guild_sb.icon_source.clone().expect("guild server icon");
    assert!(snap.icon_targets.contains(&expected_src));

    let to_fetch = begin_image_fetches(&shared, snap.icon_targets);
    assert!(to_fetch.contains(&expected_src));
    finish_icon_fetch(&shared, &env.api, expected_src).await;

    let snap2 = shared.read_or_recover().snapshot();
    assert!(snap2.source_icons.contains_key(&url));
    assert!(snap2
        .sidebar_sources
        .iter()
        .find(|s| s.key == url)
        .unwrap()
        .icon
        .is_some());
    assert!(snap2
        .items
        .iter()
        .any(|it| matches!(it, Item::Source(h) if h.key == url && h.icon.is_some())));
    assert!(snap2
        .items
        .iter()
        .any(|it| matches!(it, Item::Source(h) if h.key == crate::api::CLASSIC_CATALOG_URL && h.is_classic)));
}

#[test]
fn installed_filter_count_matches_dashboard_and_default_landing_prefers_dashboard() {
    let env = TestEnv::new();
    let src_a = src("Server A", "https://a.example");
    let src_b = src("Server B", "https://b.example");
    let mut app = env.app(vec![src_a.clone(), src_b.clone()], false, true);
    app.settings.auto_detect_install_dir = false;

    let shared_addon = RemoteAddon::from_signed(AddonInfo {
        id: "shared_hud".into(),
        name: "Shared HUD".into(),
        version: "1.0".into(),
        path: "SharedHUD".into(),
        sha256: "abc".into(),
        ..Default::default()
    });
    app.remote.insert(src_a.url.clone(), Ok(vec![shared_addon.clone()]));
    app.remote.insert(src_b.url.clone(), Ok(vec![shared_addon]));

    app.apply_default_landing_source();
    assert_eq!(app.snapshot().selected_source, ALL_SOURCES_KEY);

    app.settings.addons.push(ManagedAddon {
        name: "Shared HUD".into(),
        release: Some(1),
        sha256: "abc".into(),
        ..managed("shared_hud", "SharedHUD", src_a, &env.addons)
    });

    let snap_all = app.snapshot();
    let dashboard_count = snap_all
        .sidebar_sources
        .iter()
        .find(|s| s.key == DASHBOARD_KEY)
        .unwrap()
        .count;
    assert_eq!(dashboard_count, 1);
    assert_eq!(snap_all.filter_counts.installed, dashboard_count);

    app.apply_default_landing_source();
    assert_eq!(app.snapshot().selected_source, DASHBOARD_KEY);

    app.set_selected_source(ALL_SOURCES_KEY).unwrap();
    app.apply_default_landing_source();
    assert_eq!(app.snapshot().selected_source, ALL_SOURCES_KEY);
}

#[test]
fn security_and_bug_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));

    assert!(app.import_theme_code("🎨🎨🎨🎨🎨🎨").is_err());

    let origin = crate::markdown::AllowedOrigin::from_url("http://127.0.0.1:8080").unwrap();
    for (raw, ok) in [
        ("http://127.0.0.1:8080/api/icon", true),
        ("http://127.0.0.1:6379/api/icon", false),
        ("http://github.com/icon.png", false),
    ] {
        let u = reqwest::Url::parse(raw).unwrap();
        assert_eq!(
            crate::markdown::is_safe_image_url(&u, std::slice::from_ref(&origin), true),
            ok,
            "{raw}"
        );
    }

    let sub_url = "https://guild.example/sub";
    app.settings.sources = vec![src("Guild", sub_url)];
    for bad in [
        "//evil.example/icon.png",
        "https://evil.example/icon.png",
        "/../api/icon",
        "/api/addons/foo/icon",
        "/api/icon/../secret",
    ] {
        app.source_auth.insert(
            sub_url.into(),
            addon_shared::AuthInfo {
                server_icon: Some(bad.into()),
                ..Default::default()
            },
        );
        let sb = app
            .snapshot()
            .sidebar_sources
            .into_iter()
            .find(|s| s.key == sub_url)
            .unwrap();
        assert!(sb.icon_source.is_none(), "bad server_icon {bad:?} must be rejected");
    }

    app.remote.insert(
        sub_url.into(),
        Ok(vec![
            RemoteAddon::from_signed(AddonInfo {
                id: "rel_addon".into(),
                name: "Rel".into(),
                version: "1.0".into(),
                path: "Rel".into(),
                sha256: "aaa".into(),
                icon: Some("/api/addons/rel_addon/icon".into()),
                ..Default::default()
            }),
            RemoteAddon::from_signed(AddonInfo {
                id: "abs_addon".into(),
                name: "Abs".into(),
                version: "1.0".into(),
                path: "Abs".into(),
                sha256: "bbb".into(),
                icon: Some("https://guild.example/sub/api/addons/abs_addon/icon".into()),
                ..Default::default()
            }),
        ]),
    );
    let (_, _, rel_icon, _) = app.single_card_readme_targets(sub_url, "rel_addon");
    assert!(matches!(rel_icon, Some(ImageSource::SourceIcon { .. })), "{rel_icon:?}");
    let (_, _, abs_icon, _) = app.single_card_readme_targets(sub_url, "abs_addon");
    assert!(matches!(abs_icon, Some(ImageSource::Remote(_))), "{abs_icon:?}");

    #[cfg(unix)]
    {
        let target = tmp.path().join("real.kdl");
        write(&target, "");
        let link = tmp.path().join("link.kdl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Settings::load(&link).is_err());
    }

    let preview_dir = tempfile::tempdir().unwrap();
    let preview = App::open_preview(preview_dir.path());
    assert!(preview.settings.sources.is_empty() && preview.settings.addons.is_empty());
    assert!(!preview.settings.auto_detect_install_dir && preview.settings.autostart_prompted);
    assert!(!preview.settings.auto_update && !preview.settings.self_update.enabled);
    assert!(preview.cam_managed_path.is_none() && preview.pending_bundled.is_none() && preview.detected.is_empty());
    assert_eq!(
        preview.settings.default_install_dir,
        Some(preview_dir.path().join("AddOns"))
    );

    app.source_auth.insert(
        sub_url.into(),
        addon_shared::AuthInfo {
            enabled: true,
            user: Some(addon_shared::AuthUser {
                id: "123".into(),
                username: "mod".into(),
            }),
            is_reviewer: true,
            pending_reviews: 4,
            status: Some("ok".into()),
            message: Some("signed in".into()),
            ..Default::default()
        },
    );
    app.sign_out_source(sub_url).unwrap();
    let after = app.source_auth.get(sub_url).unwrap();
    assert!(
        after.user.is_none()
            && !after.is_reviewer
            && after.pending_reviews == 0
            && after.status.is_none()
            && after.message.is_none()
    );

    let files = vec!["日本/icon.png".to_string(), "ab/icon.png".to_string()];
    assert_eq!(crate::detected::local_icon_rel(&files, "ab"), Some("icon.png"));
    assert_eq!(crate::detected::local_icon_rel(&["🎨🎨🎨🎨".to_string()], "a"), None);
}

#[test]
fn media_cache_enforces_lru_byte_budgets_and_trim_for_idle() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));

    for i in 0..12 {
        let src = ImageSource::Remote(format!("https://img.example/{i}.png"));
        let img = Arc::new(DecodedImage::from_rgba(1024, 512, vec![0u8; 2 * 1024 * 1024]));
        app.media
            .write_or_recover()
            .insert_image(src, ImageState::Loaded(Some(img)), false);
    }
    {
        let media = app.media.read_or_recover();
        assert!(media.image_bytes() <= MAX_CACHED_IMAGE_BYTES);
        assert!(media.images.len() <= 8);
        assert!(!media
            .images
            .contains_key(&ImageSource::Remote("https://img.example/0.png".into())));
        assert!(media
            .images
            .contains_key(&ImageSource::Remote("https://img.example/11.png".into())));
    }

    {
        let mut media = app.media.write_or_recover();
        media.clear_for_idle();
        let tiny = Arc::new(DecodedImage::from_rgba(2, 2, vec![0xff; 16]));
        for i in 0..MAX_CACHED_IMAGES {
            media.insert_image(
                ImageSource::Remote(format!("https://icon.example/{i}.png")),
                ImageState::Loaded(Some(tiny.clone())),
                true,
            );
        }
        assert_eq!(media.images.len(), MAX_CACHED_IMAGES);
        let extra = ImageSource::Remote("https://icon.example/extra.png".into());
        assert!(media.begin_image_slot(extra.clone()));
        assert_eq!(media.images.len(), MAX_CACHED_IMAGES);
        assert!(matches!(media.images.get(&extra), Some(ImageState::Loading)));
        media.cancel_loading_image(&extra);
        assert!(!media.images.contains_key(&extra));

        let failed = ImageSource::Remote("https://icon.example/failed.png".into());
        media.insert_image(failed.clone(), ImageState::Loaded(None), true);
        media.clear_failed_images();
        assert!(!media.images.contains_key(&failed));
    }

    for i in 0..20 {
        app.media.write_or_recover().insert_readme(
            (format!("owner/repo-{i}"), "main".into()),
            ReadmeState::Loaded(Some(format!("# Readme {i}\nBody text"))),
        );
    }
    assert!(app.media.read_or_recover().readmes.len() <= MAX_CACHED_READMES);
    assert!(app.media.read_or_recover().readme_bytes() <= MAX_CACHED_README_BYTES);

    let _ = app.cached_markdown_blocks("# Heading\n\nParagraph");
    app.publish_status.insert(
        "https://guild.example".into(),
        addon_shared::publish::PublishStatus::default(),
    );
    app.trim_for_idle();

    let media = app.media.read_or_recover();
    assert!(
        media.images.is_empty() && media.readmes.is_empty() && media.image_bytes() == 0 && media.readme_bytes() == 0
    );
    drop(media);
    assert!(app.parsed_readmes.lock_or_recover().is_empty());
    assert!(app.publish_status.is_empty());
}

#[test]
fn discovery_updated_sort_top_tags_and_shelf() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(dir.path().join("settings.kdl"));
    let url = "https://aac.gaijin.dev";
    app.settings.sources.clear();
    app.settings.sources.push(Source {
        name: "ArcheAge Classic".into(),
        url: url.into(),
        kind: SourceKind::Classic,
        ..Source::default()
    });
    app.settings.selected_source = Some(url.into());
    app.settings.installed_first = false;

    let make = |id: &str,
                name: &str,
                tags: &[&str],
                downloads: u64,
                like: Option<u8>,
                added: Option<&str>,
                published: Option<&str>| RemoteAddon {
        info: AddonInfo {
            id: id.into(),
            name: name.into(),
            version: "1.0.0".into(),
            path: id.into(),
            tags: tags.iter().map(|s| (*s).into()).collect(),
            downloads: Some(downloads),
            like_percentage: like,
            votes: like.map(|_| 50),
            added_at: added.map(Into::into),
            published_at: published.map(Into::into),
            ..AddonInfo::default()
        },
        has_release: true,
    };

    app.remote.insert(
        url.into(),
        Ok(vec![
            make(
                "old-pop",
                "Old Popular",
                &["ui", "hud"],
                9_000,
                Some(99),
                Some("2025-01-01T00:00:00Z"),
                Some("2025-02-01T00:00:00Z"),
            ),
            make(
                "fresh-upd",
                "Fresh Update",
                &["ui", "combat"],
                300,
                Some(92),
                Some("2025-03-01T00:00:00Z"),
                Some("2026-12-10T00:00:00Z"),
            ),
            make(
                "brand-new",
                "Brand New",
                &["ui", "trade"],
                50,
                None,
                Some("2026-12-09T00:00:00Z"),
                None,
            ),
            make(
                "mid-pop",
                "Mid Popular",
                &["combat", "raid"],
                4_500,
                Some(95),
                Some("2025-06-01T00:00:00Z"),
                Some("2025-06-01T00:00:00Z"),
            ),
            make(
                "already-in",
                "Already Installed",
                &["combat"],
                50_000,
                Some(100),
                Some("2026-12-11T00:00:00Z"),
                Some("2026-12-11T00:00:00Z"),
            ),
        ]),
    );
    app.settings.addons.push(ManagedAddon {
        id: "already-in".into(),
        name: "Already Installed".into(),
        path: "already-in".into(),
        version: "1.0.0".into(),
        source: app.settings.sources[0].clone(),
        install_dir: dir.path().to_path_buf(),
        ..ManagedAddon::default()
    });

    // 1. SortBy::Updated uses published_at falling back to added_at (newest first).
    app.settings.sort = SortBy::Updated;
    app.settings.descending = false;
    let ids: Vec<String> = app.rows().into_iter().map(|r| r.id).collect();
    assert_eq!(ids, vec!["already-in", "fresh-upd", "brand-new", "mid-pop", "old-pop"]);
    app.settings.descending = true;
    let ids_rev: Vec<String> = app.rows().into_iter().map(|r| r.id).collect();
    assert_eq!(
        ids_rev,
        vec!["old-pop", "mid-pop", "brand-new", "fresh-upd", "already-in"]
    );
    app.settings.descending = false;

    // 2. Top tags + discovery shelf on selected catalog source.
    let snap = app.snapshot();
    assert_eq!(
        snap.top_tags,
        vec![
            ("combat".into(), 3),
            ("ui".into(), 3),
            ("hud".into(), 1),
            ("raid".into(), 1),
            ("trade".into(), 1),
        ]
    );
    // Discovery excludes already-installed addon, picks top 2 recent + top 2 popular.
    let disc_ids: Vec<&str> = snap.discovery_items.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(disc_ids, vec!["fresh-upd", "brand-new", "old-pop", "mid-pop"]);
    assert_eq!(snap.discovery_items[0].badge, "Updated");
    assert_eq!(snap.discovery_items[1].badge, "New");
    assert_eq!(snap.discovery_items[2].badge, "99% · 9.0k");
    assert!(snap.discovery_items[2].has_rating);

    // 3. Searching keeps top_tags stable while hiding the discovery shelf.
    app.query = "#ui".into();
    let filtered = app.snapshot();
    assert_eq!(filtered.top_tags, snap.top_tags);
    assert!(filtered.discovery_items.is_empty());

    // 4. Dashboard and All sources do not show the catalog discovery shelf.
    app.query.clear();
    app.settings.selected_source = Some(DASHBOARD_KEY.into());
    assert!(app.snapshot().discovery_items.is_empty());
    app.settings.selected_source = Some(ALL_SOURCES_KEY.into());
    assert!(app.snapshot().discovery_items.is_empty());
}

#[test]
fn bundled_config_discord_onboarding_modal_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let pub_key = addon_shared::format_public_key(&SigningKey::from_bytes(&[29; 32]).verifying_key());
    let guild_url = "https://guild.example";
    let bundled = tmp.path().join("dist/add-on-me.kdl");
    write(
        &bundled,
        format!("source \"Guild Hub\" url=\"{guild_url}\" key=\"{pub_key}\"\n"),
    );

    // 1. Auto-detected Discord requirement after accepting bundled config.
    let (mut app, _) = App::open_with_bundled(tmp.path().join("settings.kdl"), Some(&bundled));
    assert!(app.snapshot().bundled_prompt.is_some());
    assert!(app.snapshot().bundled_discord_prompt.is_none());

    app.accept_bundled_config().unwrap();
    // While awaiting the initial /api/auth/info check, autostart stays suppressed.
    let mid = app.snapshot();
    assert!(mid.bundled_prompt.is_none());
    assert!(mid.bundled_discord_prompt.is_none());
    assert!(!mid.show_autostart_prompt);

    let src = app.source_by_url(guild_url).unwrap().clone();
    app.apply_auth_info(
        &src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            required: true,
            provider: Some("discord".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    app.finish_bundled_auth_check_for(std::slice::from_ref(&src));

    let prompt = app
        .snapshot()
        .bundled_discord_prompt
        .expect("Discord onboarding modal should open immediately");
    assert_eq!(prompt.source_url, guild_url);
    assert_eq!(prompt.source_name, "Guild Hub");
    assert_eq!((prompt.step, prompt.total), (1, 1));
    assert!(!app.snapshot().show_autostart_prompt);

    // Signed in without required role: modal stays open with forbidden status.
    app.apply_auth_info(
        &src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            required: true,
            provider: Some("discord".into()),
            user: Some(addon_shared::AuthUser {
                id: "1".into(),
                username: "altuser".into(),
            }),
            status: Some("forbidden".into()),
            message: Some("Need Raider role.".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    let forbidden = app
        .snapshot()
        .bundled_discord_prompt
        .expect("forbidden user stays in onboarding modal");
    assert_eq!(forbidden.auth_status, "forbidden");
    assert_eq!(forbidden.auth_user, "altuser");
    assert_eq!(forbidden.auth_message, "Need Raider role.");

    // Sign out keeps the modal open so user can switch Discord accounts.
    app.sign_out_source(guild_url).unwrap();
    let after_out = app
        .snapshot()
        .bundled_discord_prompt
        .expect("modal remains open after sign-out");
    assert!(after_out.auth_user.is_empty());
    assert!(after_out.auth_status.is_empty());

    // Successful sign-in dismisses the modal, selects the guild source, and unblocks autostart.
    app.apply_auth_info(
        &src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            required: true,
            provider: Some("discord".into()),
            user: Some(addon_shared::AuthUser {
                id: "2".into(),
                username: "mainuser".into(),
            }),
            status: Some("ok".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    let done = app.snapshot();
    assert!(done.bundled_discord_prompt.is_none());
    assert_eq!(done.selected_source, guild_url);
    if crate::autostart::is_supported() {
        assert!(done.show_autostart_prompt);
    }

    // 2. Explicit `require-discord=#true` in bundled config opens modal immediately (multi-server).
    let bundled2 = tmp.path().join("dist2/add-on-me.kdl");
    write(
        &bundled2,
        format!(
            "source \"One\" url=\"https://one.example\" key=\"{pub_key}\" require-discord=#true\n\
             source \"Two\" url=\"https://two.example\" key=\"{pub_key}\" require-discord=#true\n"
        ),
    );
    let (mut app2, _) = App::open_with_bundled(tmp.path().join("settings2.kdl"), Some(&bundled2));
    app2.accept_bundled_config().unwrap();
    let p1 = app2
        .snapshot()
        .bundled_discord_prompt
        .expect("hinted server opens modal immediately");
    assert_eq!((p1.source_name.as_str(), p1.step, p1.total), ("One", 1, 2));
    app2.skip_bundled_discord_prompt();
    let p2 = app2
        .snapshot()
        .bundled_discord_prompt
        .expect("second server advances to step 2");
    assert_eq!((p2.source_name.as_str(), p2.step, p2.total), ("Two", 2, 2));
    app2.skip_bundled_discord_prompt();
    assert!(app2.snapshot().bundled_discord_prompt.is_none());
}

#[tokio::test]
async fn bundled_onboarding_welcome_inline_autostart_and_install_all_banner() {
    let env = TestEnv::new();
    let served = env.tmp.path().join("served_guild");
    write_addon(
        &served,
        "raid_hud",
        &[("RaidHud/main.lua", "return { v = 1 }")],
        "name \"Raid HUD\"\nversion \"1.0\"\npath \"RaidHud\"\n",
    );
    write_addon(
        &served,
        "loot_track",
        &[("LootTrack/main.lua", "return { v = 1 }")],
        "name \"Loot Track\"\nversion \"1.0\"\npath \"LootTrack\"\n",
    );
    let url = start_addon_server(served).await;

    let key = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
    let pub_key = addon_shared::format_public_key(&key.verifying_key());
    let bundled = env.tmp.path().join("dist/add-on-me.kdl");
    write(
        &bundled,
        format!(
            "welcome \"Welcome to House of Mantis!\"\n\
             appearance accent=\"#ff7eb6\"\n\
             source \"House of Mantis\" url=\"https://mantis.example\" key=\"{pub_key}\" require-discord=#true\n"
        ),
    );

    let (mut app, _) = App::open_with_bundled(env.tmp.path().join("settings_onboard.kdl"), Some(&bundled));
    app.settings.default_install_dir = Some(env.tmp.path().join("missing/addons"));
    assert!(
        !app.snapshot()
            .bundled_prompt
            .expect("bundled prompt should open")
            .install_dir_detected
    );
    std::fs::create_dir_all(&env.addons).unwrap();
    app.settings.default_install_dir = Some(env.addons.clone());
    let prompt = app.snapshot().bundled_prompt.expect("bundled prompt should open");
    assert_eq!(prompt.filename, "add-on-me.kdl");
    assert_eq!(prompt.welcome, "Welcome to House of Mantis!");
    assert_eq!(prompt.servers.len(), 1);
    assert_eq!(prompt.servers[0].name, "House of Mantis");
    assert_eq!(prompt.servers[0].key, pub_key);
    assert!(prompt.servers[0].key_short.starts_with("ed25519:"));
    assert!(prompt.servers[0].key_short.len() < pub_key.len());
    assert!(prompt.servers[0].require_discord);
    assert!(prompt.install_dir_detected);
    assert_eq!(prompt.show_autostart_option, crate::autostart::is_supported());
    assert!(prompt.preferences.iter().any(|p| p.contains("#ff7eb6")));

    // Accepting with an inline autostart decision suppresses any separate autostart modal later.
    app.accept_bundled_config_with_autostart(Some(false)).unwrap();
    assert!(app.settings.autostart_prompted);
    app.skip_bundled_discord_prompt();
    assert!(!app.snapshot().show_autostart_prompt);

    // Starter "Install all" banner appears on the newly onboarded bundled server when 0 addons are installed,
    // installs all trusted addons in one click, and disappears afterwards.
    let shared = env.shared(vec![src("Guild Pack", &url)], true, true);
    {
        let mut a = shared.write_or_recover();
        a.settings.selected_source = Some(url.clone());
        a.bundled_install_banner_url = Some(url.clone());
        a.save().unwrap();
    }
    refresh(&shared, &env.api).await.unwrap();
    {
        let snap = shared.read_or_recover().snapshot();
        let banner = snap.bundled_install_banner.expect("starter banner should show");
        assert_eq!(
            (banner.source_url.as_str(), banner.source_name.as_str(), banner.count),
            (url.as_str(), "Guild Pack", 2)
        );
    }

    // Filtering hides the banner temporarily without permanently dismissing it.
    {
        let mut a = shared.write_or_recover();
        a.query = "Raid".into();
        assert!(a.snapshot().bundled_install_banner.is_none());
        a.query.clear();
        assert!(a.snapshot().bundled_install_banner.is_some());
    }

    let summary = install_all_from_source(&shared, &env.api, &url).await.unwrap();
    assert!(summary.contains("Installed 2 addons"), "{summary}");
    assert!(env.addons.join("RaidHud/main.lua").exists());
    assert!(env.addons.join("LootTrack/main.lua").exists());
    assert!(shared.read_or_recover().snapshot().bundled_install_banner.is_none());

    // Manually added signed sources (and profile-imported sources) also open the guided Discord
    // sign-in modal when `/api/auth/info` reports required Discord authentication, and stay quiet
    // when authentication is optional.
    let (mut manual_app, _) = App::open(env.tmp.path().join("settings_manual.kdl"));
    manual_app
        .add_source_with_kind(
            "Private Guild",
            "https://private.guild.example",
            SourceKind::Signed,
            Some(pub_key.clone()),
        )
        .unwrap();
    manual_app
        .add_source_with_kind(
            "Public Guild",
            "https://public.guild.example",
            SourceKind::Signed,
            Some(pub_key),
        )
        .unwrap();
    let priv_src = manual_app
        .source_by_url("https://private.guild.example")
        .unwrap()
        .clone();
    let pub_src = manual_app
        .source_by_url("https://public.guild.example")
        .unwrap()
        .clone();
    manual_app.apply_auth_info(
        &pub_src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            required: false,
            provider: Some("discord".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    manual_app.apply_auth_info(
        &priv_src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            required: true,
            provider: Some("discord".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    manual_app.finish_bundled_auth_check_for(&[priv_src, pub_src]);
    let manual_prompt = manual_app
        .snapshot()
        .bundled_discord_prompt
        .expect("manually added required-Discord server should open guided sign-in modal");
    assert_eq!(manual_prompt.source_url, "https://private.guild.example");
    assert_eq!((manual_prompt.step, manual_prompt.total), (1, 1));
    manual_app.skip_bundled_discord_prompt();
    assert!(manual_app.snapshot().bundled_discord_prompt.is_none());
}

#[test]
fn accept_bundled_preserves_state_on_error_and_queues_only_new_sources() {
    let env = TestEnv::new();
    let pub_key = addon_shared::format_public_key(&SigningKey::from_bytes(&[33; 32]).verifying_key());
    let bundled_path = env.tmp.path().join("add-on-me.kdl");
    std::fs::write(
        &bundled_path,
        format!(
            r#"
                source "Existing Guild" url="https://existing.guild.example" key="{pub_key}" require-discord=#true
                source "Fresh Guild" url="https://fresh.guild.example" key="{pub_key}" require-discord=#true
            "#
        ),
    )
    .unwrap();

    // Seed settings with "Existing Guild" already configured before opening with bundled config.
    let mut initial = Settings::first_run();
    initial.sources.push(Source {
        name: "Existing Guild".into(),
        url: "https://existing.guild.example".into(),
        key: Some(pub_key.clone()),
        ..Source::default()
    });
    initial.save(&env.settings_path).unwrap();

    let (mut app, _) = App::open_with_bundled(env.settings_path.clone(), Some(&bundled_path));
    assert!(app.pending_bundled.is_some());

    // When save_blocked is set, accept fails without losing pending_bundled or mutating settings.
    app.save_blocked = Some("settings file is broken".into());
    assert!(app.accept_bundled_config_with_autostart(Some(false)).is_err());
    assert!(app.pending_bundled.is_some());
    assert!(!app.settings.autostart_prompted);
    assert!(app.source_by_url("https://fresh.guild.example").is_none());
    assert!(app.bundled_discord_queue.is_empty());
    assert!(app.bundled_install_banner_url.is_none());

    // Clearing save_blocked lets the retry succeed and queues only the newly added source.
    app.save_blocked = None;
    app.accept_bundled_config_with_autostart(Some(false)).unwrap();
    assert!(app.pending_bundled.is_none());
    assert!(app.source_by_url("https://fresh.guild.example").is_some());
    assert_eq!(app.bundled_discord_queue, vec!["https://fresh.guild.example"]);
    assert_eq!(
        app.bundled_install_banner_url.as_deref(),
        Some("https://fresh.guild.example")
    );
}

#[tokio::test]
async fn install_all_preflights_skips_unmanaged_and_counts_dependencies() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "zzz_core_lib",
        &[("CoreLib/main.lua", "return { lib = true }")],
        "name \"Core Lib\"\nversion \"1.0\"\npath \"CoreLib\"\n",
    );
    write_addon(
        &env.served,
        "aaa_raid_ui",
        &[("RaidUi/main.lua", "return { ui = true }")],
        "name \"Raid UI\"\nversion \"1.0\"\npath \"RaidUi\"\ndependencies \"zzz_core_lib\"\n",
    );
    write_addon(
        &env.served,
        "manual_pack",
        &[("ManualPack/main.lua", "return { from_server = true }")],
        "name \"Manual Pack\"\nversion \"1.0\"\npath \"ManualPack\"\n",
    );
    let url = env.start_server().await;
    // Place an unmanaged on-disk folder for ManualPack before scanning.
    write(env.addons.join("ManualPack/main.lua"), "return { manual = true }");

    let shared = env.shared(vec![src("Guild", &url)], true, true);
    refresh(&shared, &env.api).await.unwrap();
    {
        let mut a = shared.write_or_recover();
        a.bundled_install_banner_url = Some(url.clone());
        // Duplicate an entry in remote to ensure install_all deduplicates IDs.
        if let Some(Ok(list)) = a.remote.get_mut(&url) {
            if let Some(first) = list.first().cloned() {
                list.push(first);
            }
        }
        // Preflight check 1: save_blocked fails without dismissing the banner.
        a.save_blocked = Some("blocked".into());
    }
    assert!(install_all_from_source(&shared, &env.api, &url).await.is_err());
    assert_eq!(
        shared.read_or_recover().bundled_install_banner_url.as_deref(),
        Some(url.as_str())
    );

    // Preflight check 2: missing default_install_dir fails without dismissing the banner.
    {
        let mut a = shared.write_or_recover();
        a.save_blocked = None;
        a.settings.default_install_dir = None;
    }
    assert!(install_all_from_source(&shared, &env.api, &url).await.is_err());
    assert_eq!(
        shared.read_or_recover().bundled_install_banner_url.as_deref(),
        Some(url.as_str())
    );

    // Preflight check 3: disallowed plain HTTP fails without dismissing the banner.
    {
        let mut a = shared.write_or_recover();
        a.settings.default_install_dir = Some(env.addons.clone());
        a.settings.allow_http = false;
    }
    assert!(install_all_from_source(&shared, &env.api, &url).await.is_err());
    assert_eq!(
        shared.read_or_recover().bundled_install_banner_url.as_deref(),
        Some(url.as_str())
    );

    // With preflight passing: installs raid_ui + core_lib (2 total), skips ManualPack on disk.
    shared.write_or_recover().settings.allow_http = true;
    let summary = install_all_from_source(&shared, &env.api, &url).await.unwrap();
    assert!(summary.contains("Installed 2 addons"), "{summary}");
    assert_eq!(env.read_addon("ManualPack/main.lua"), "return { manual = true }");
    assert!(env.addons.join("RaidUi/main.lua").exists());
    assert!(env.addons.join("CoreLib/main.lua").exists());
    assert!(shared.read_or_recover().bundled_install_banner_url.is_none());
}

#[test]
fn bundled_install_banner_deduplicates_multi_tag_addons_under_sort_by_tag() {
    let env = TestEnv::new();
    let url = "https://guild.example";
    let mut app = env.app(vec![src("Guild", url)], false, true);
    app.settings.selected_source = Some(url.into());
    app.settings.sort = SortBy::Tag;
    app.bundled_install_banner_url = Some(url.into());
    app.remote.insert(
        url.into(),
        Ok(vec![RemoteAddon::from_signed(AddonInfo {
            id: "multi".into(),
            name: "Multi Tag".into(),
            version: "1.0".into(),
            path: "MultiTag".into(),
            tags: vec!["ui".into(), "raid".into(), "combat".into()],
            ..AddonInfo::default()
        })]),
    );
    let snap = app.snapshot();
    let banner = snap.bundled_install_banner.expect("banner should appear");
    assert_eq!(banner.count, 1);
}

#[test]
fn remote_tag_and_trust_caches_detect_middle_element_mutations() {
    let env = TestEnv::new();
    let key = SigningKey::from_bytes(&[44; 32]);
    let url = "https://signed.example";
    let source = signed_src("Signed", url, &key);
    let mut app = env.app(vec![source.clone()], false, false);
    app.settings.selected_source = Some(url.into());

    let make_signed = |id: &str, tag: &str| {
        let mut info = AddonInfo {
            id: id.into(),
            name: id.into(),
            version: "1.0".into(),
            release: Some(1),
            path: id.into(),
            tags: vec![tag.into()],
            sha256: "ab".repeat(32),
            ..AddonInfo::default()
        };
        info.signature = Some(addon_shared::sign(&info, &key));
        RemoteAddon::from_signed(info)
    };

    // 5 elements: index 1 is not 0, len/2 (2), or len-1 (4), so old 3-element sampling missed it.
    let list = vec![
        make_signed("a0", "alpha"),
        make_signed("a1", "beta"),
        make_signed("a2", "gamma"),
        make_signed("a3", "delta"),
        make_signed("a4", "epsilon"),
    ];
    app.remote.insert(url.into(), Ok(list));

    // Warm both caches.
    let trusts1 = app.trust_for_list(&source, app.remote.get(url).unwrap().as_ref().unwrap());
    assert!(trusts1.iter().all(|t| *t == Trust::Signed));
    let snap1 = app.snapshot();
    assert!(snap1.top_tags.iter().any(|(t, _)| t == "beta"));

    // Mutate unsampled index 1 in place: tamper with its tag and invalidate its signature.
    if let Some(Ok(list)) = app.remote.get_mut(url) {
        list[1].info.tags = vec!["mutated".into()];
    }
    let trusts2 = app.trust_for_list(&source, app.remote.get(url).unwrap().as_ref().unwrap());
    assert!(matches!(trusts2[1], Trust::Rejected(_)), "{trusts2:?}");
    let snap2 = app.snapshot();
    assert!(
        snap2.top_tags.iter().any(|(t, _)| t == "mutated"),
        "{:?}",
        snap2.top_tags
    );
    assert!(!snap2.top_tags.iter().any(|(t, _)| t == "beta"), "{:?}", snap2.top_tags);
}

#[cfg(unix)]
#[tokio::test]
async fn case_only_folder_rename_migrates_data_and_removes_old_dir_on_unix() {
    let env = TestEnv::new();
    write_addon(
        &env.served,
        "cool",
        &[("CoolAddon/main.lua", "return { v = 1 }")],
        "name \"Cool Addon\"\nversion \"1.0\"\npath \"CoolAddon\"\n",
    );
    let url = env.start_server().await;
    let shared = env.shared_for(&url);
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "cool").await.unwrap();
    write(env.addons.join("CoolAddon/.data/prefs.lua"), "keep_prefs = true");

    // Rename folder differing only by ASCII case.
    write_addon(
        &env.served,
        "cool",
        &[("cooladdon/main.lua", "return { v = 2 }")],
        "name \"Cool Addon\"\nversion \"2.0\"\npath \"cooladdon\"\n",
    );
    refresh(&shared, &env.api).await.unwrap();
    install(&shared, &env.api, &url, "cool").await.unwrap();

    assert_eq!(env.read_addon("cooladdon/main.lua"), "return { v = 2 }");
    assert_eq!(env.read_addon("cooladdon/.data/prefs.lua"), "keep_prefs = true");
    // On case-sensitive filesystems (Linux), the old-cased folder must not be left orphaned.
    let probe = env.addons.join("CaseProbe_A");
    std::fs::create_dir(&probe).unwrap();
    let case_sensitive = !env.addons.join("caseprobe_a").exists();
    let _ = std::fs::remove_dir(&probe);
    if case_sensitive {
        assert!(!env.addons.join("CoolAddon").exists());
    }
}

#[test]
fn top_tags_includes_orphaned_installed_rows_and_dedups_non_ascii_pair() {
    let env = TestEnv::new();
    let url = "https://guild.example";
    let source = src("Guild", url);
    let mut app = env.app(vec![source.clone()], false, true);
    app.settings.selected_source = Some(url.into());

    // Online catalog has one addon with 2 non-ASCII case-equivalent tags ("ÜI" and "üi").
    app.remote.insert(
        url.into(),
        Ok(vec![RemoteAddon::from_signed(AddonInfo {
            id: "live_one".into(),
            name: "Live One".into(),
            version: "1.0".into(),
            path: "LiveOne".into(),
            tags: vec!["ÜI".into(), "üi".into()],
            ..AddonInfo::default()
        })]),
    );
    // Also an installed addon from the same source that is no longer offered by the catalog.
    let mut retired = managed("retired", "Retired", source, &env.addons);
    retired.tags = vec!["legacy".into()];
    app.settings.upsert_addon(retired);

    let snap = app.snapshot();
    assert!(
        snap.top_tags.contains(&("legacy".into(), 1)),
        "expected orphaned addon tag in top_tags: {:?}",
        snap.top_tags
    );
    assert!(
        snap.top_tags.contains(&("üi".into(), 1)),
        "expected non-ASCII 2-tag pair counted once, got: {:?}",
        snap.top_tags
    );
}

#[tokio::test]
async fn set_file_sync_checks_save_blocked_before_mutating() {
    let env = TestEnv::new();
    let url = "https://guild.example";
    let source = src("Guild", url);
    let shared = env.shared(vec![source.clone()], false, true);
    {
        let mut a = shared.write_or_recover();
        let mut m = managed("cool", "Cool", source, &env.addons);
        m.synced = vec![crate::settings::SyncedFile {
            target: "Cool/data.json".into(),
            sha256: "ab".repeat(32),
        }];
        a.settings.upsert_addon(m);
        a.save().unwrap();
        a.save_blocked = Some("settings unreadable".into());
    }

    let err = set_file_sync(&shared, &env.api, url, "cool", "Cool/data.json", false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("settings unreadable"), "{err:#}");
    let app = shared.read_or_recover();
    let m = app.settings.addon("cool").unwrap();
    assert!(!m.is_sync_disabled("Cool/data.json"));
    assert_eq!(m.synced.len(), 1);
}

#[test]
fn cancel_readme_fetch_clears_loading_without_clearing_loaded() {
    let env = TestEnv::new();
    let shared = env.shared(vec![], false, false);

    assert!(begin_readme_fetch(&shared, "owner/repo", "main").is_some());
    // While Loading, a second begin returns None.
    assert!(begin_readme_fetch(&shared, "owner/repo", "main").is_none());

    // Cancelling clears the Loading slot so a retry can begin.
    cancel_readme_fetch(&shared, "owner/repo", "main");
    assert!(begin_readme_fetch(&shared, "owner/repo", "main").is_some());

    // Once Loaded, cancel_readme_fetch must not remove the cached README.
    {
        let media = Arc::clone(&shared.read_or_recover().media);
        media.write_or_recover().insert_readme(
            ("owner/repo".into(), "main".into()),
            ReadmeState::Loaded(Some("# Hello".into())),
        );
    }
    cancel_readme_fetch(&shared, "owner/repo", "main");
    let media = Arc::clone(&shared.read_or_recover().media);
    assert_eq!(
        media
            .read_or_recover()
            .readmes
            .get(&("owner/repo".into(), "main".into())),
        Some(&ReadmeState::Loaded(Some("# Hello".into())))
    );
}

#[tokio::test]
async fn removed_source_is_forgotten_during_updates_and_polls() {
    let env = TestEnv::new();
    let http_url = "http://127.0.0.1:3000";
    let source = src("Local dev", http_url);
    let mut app = env.app(vec![source.clone()], true, true);
    app.settings.auto_update = true;
    app.settings
        .upsert_addon(managed("devaddon", "Dev Addon", source, &env.addons));
    app.source_last_fetched
        .insert(http_url.into(), std::time::Instant::now());
    app.expanded_sections.insert(http_url.into());
    app.expanded_key = Some(format!("{http_url}|devaddon"));
    app.save().unwrap();

    // Removing the source forgets all per-source state and disables plain http safely.
    app.remove_source(0).unwrap();
    app.settings.allow_http = false;
    app.last_check = Some(std::time::Instant::now());
    app.save().unwrap();
    assert!(!app.source_last_fetched.contains_key(http_url));
    assert!(!app.expanded_sections.contains(http_url));
    assert!(app.expanded_key.is_none());
    assert!(crate::app::ops::collect_sources(&app).is_empty());
    assert!(!app.background_update_due(&env.api));

    let shared = Arc::new(RwLock::new(app));
    let (pending, warnings) = preview_updates(&shared, &env.api).await.unwrap();
    assert!(pending.is_empty() && warnings.is_empty(), "{pending:?} {warnings:?}");
    let msg = update_all(&shared, &env.api).await.unwrap();
    assert_eq!(msg, "Everything is up to date.");
}
