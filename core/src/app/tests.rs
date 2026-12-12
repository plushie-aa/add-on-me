use super::{
    rows::{push_metadata_facts, MetadataView},
    *,
};
use crate::{addons_txt, api::Api, installer::tests::make_zip};
use ed25519_dalek::SigningKey;

async fn start_server(dir: PathBuf) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(addon_server::serve(listener, dir));
    format!("http://{addr}")
}

fn app_with(settings_path: PathBuf, url: &str, install_dir: &Path) -> Shared {
    let (mut app, msg) = App::open(settings_path);
    assert!(msg.is_none(), "{msg:?}");
    app.settings.sources = vec![Source {
        name: "Test".into(),
        url: url.into(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    }];
    app.settings.default_install_dir = Some(install_dir.to_path_buf());
    app.settings.allow_http = true;
    app.settings.allow_unsigned = true;
    app.cam_managed_path = None;
    app.rescan_detected();
    Arc::new(std::sync::RwLock::new(app))
}

fn signed_app(settings_path: PathBuf, url: &str, install_dir: &Path, key: &SigningKey) -> Shared {
    let shared = app_with(settings_path, url, install_dir);
    {
        let mut app = shared.write_or_recover();
        app.settings.allow_unsigned = false;
        app.settings.sources[0].key = Some(addon_shared::format_public_key(&key.verifying_key()));
    }
    shared
}

async fn sign(dir: &Path, key: &SigningKey) {
    addon_server::sign_addons(dir, key, &[], false).await.unwrap();
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[tokio::test]
async fn install_update_remove_against_real_server() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("game/AddOns");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool-v1/main.lua", "return { v = 1 }"), ("Cool-v1/old.lua", "-- old")]),
    )
    .unwrap();
    write(
        served.join("cool.kdl"),
        "name \"Cool Addon\"\nversion \"1.0\"\npath \"Cool\"\n",
    );
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = app_with(settings_path.clone(), &url, &addons);
    let api = Api::new().unwrap();

    assert_eq!(refresh(&shared, &api).await.unwrap(), "Test offers 1 addon.");
    assert_eq!(shared.write_or_recover().rows()[0].action, "Install");

    let msg = install(&shared, &api, &url, "cool").await.unwrap();
    assert!(msg.starts_with("Installed Cool Addon 1.0"), "{msg}");
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/main.lua")).unwrap(),
        "return { v = 1 }"
    );
    assert_eq!(std::fs::read_to_string(addons.join("addons.txt")).unwrap(), "Cool");
    assert_eq!(shared.write_or_recover().rows()[0].status, "Up to date");

    write(addons.join("Cool/.data/state.lua"), "keep me");

    let saved = Settings::load(&settings_path).unwrap();
    let m = saved.addon("cool").unwrap();
    assert_eq!(m.install_dir, addons);
    assert_eq!(m.path, "Cool");
    assert_eq!(m.source.url, url);
    assert_eq!(m.files, vec!["Cool/main.lua", "Cool/old.lua"]);

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool-v2/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    write(
        served.join("cool.kdl"),
        "name \"Cool Addon\"\nversion \"2.0\"\npath \"Cool\"\n",
    );
    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].action, "Update");
    let msg = install(&shared, &api, &url, "cool").await.unwrap();
    assert_eq!(msg, "Updated Cool Addon from 1.0 to 2.0.");
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/main.lua")).unwrap(),
        "return { v = 2 }"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/.data/state.lua")).unwrap(),
        "keep me"
    );
    assert!(!addons.join("Cool/old.lua").exists());
    assert_eq!(std::fs::read_to_string(addons.join("addons.txt")).unwrap(), "Cool");

    assert_eq!(remove(&shared, "cool").await.unwrap(), "Removed Cool Addon.");
    assert!(!addons.join("Cool").exists());
    assert_eq!(std::fs::read_to_string(addons.join("addons.txt")).unwrap(), "");
    assert!(Settings::load(&settings_path).unwrap().addons.is_empty());
}

#[tokio::test]
async fn signed_releases_are_checked_and_never_go_backwards() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    let key = SigningKey::from_bytes(&[3; 32]);
    let config = |release: u32, version: &str| {
        format!("name \"Cool\"\nalias \"CL\"\nversion \"{version}\"\nrelease {release}\npath \"Cool\"\ntags \"ui\" \"fun\"\nsync {{\n  file \"Cool/news.txt\"\n}}\n")
    };
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(served.join("cool/Cool/news.txt"), "news 1");
    write(served.join("cool.kdl"), &config(1, "1.0"));
    sign(&served, &key).await;
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("s.kdl");
    let shared = signed_app(settings_path.clone(), &url, &addons, &key);
    let api = Api::new().unwrap();
    let read = |p: &str| std::fs::read_to_string(addons.join(p)).unwrap();

    refresh(&shared, &api).await.unwrap();
    let row = shared.write_or_recover().rows()[0].clone();
    assert_eq!((row.action.as_str(), row.unsigned), ("Install", false));
    assert_eq!(row.alias, "CL");
    assert_eq!(row.tags, vec!["fun", "ui"]);
    install(&shared, &api, &url, "cool").await.unwrap();
    assert_eq!(read("Cool/news.txt"), "news 1");
    assert_eq!(
        Settings::load(&settings_path).unwrap().addon("cool").unwrap().release,
        Some(1)
    );

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { evil = true }")]),
    )
    .unwrap();
    refresh(&shared, &api).await.unwrap();
    let row = shared.write_or_recover().rows()[0].clone();
    assert_eq!((row.status.as_str(), row.action.as_str()), ("Not trusted", ""));
    let err = update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("not trusted"), "{err}");
    assert_eq!(read("Cool/main.lua"), "return { v = 1 }");

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    write(served.join("cool/Cool/news.txt"), "news 2");
    write(served.join("cool.kdl"), &config(2, "2.0"));
    sign(&served, &key).await;
    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].action, "Update");
    assert_eq!(
        update_all(&shared, &api).await.unwrap(),
        "Updated Cool from 1.0 to 2.0, synced 1 file."
    );
    assert_eq!(read("Cool/main.lua"), "return { v = 2 }");
    assert_eq!(read("Cool/news.txt"), "news 2");

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(served.join("cool/Cool/news.txt"), "news 1");
    write(served.join("cool.kdl"), &config(1, "1.0"));
    sign(&served, &key).await;
    refresh(&shared, &api).await.unwrap();
    let row = shared.write_or_recover().rows()[0].clone();
    assert_eq!(
        (row.status.as_str(), row.action.as_str()),
        ("Server has an older release", "")
    );
    let err = update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("downgrades are not installed"), "{err}");
    let err = install(&shared, &api, &url, "cool").await.unwrap_err().to_string();
    assert!(err.contains("downgrades"), "{err}");
    assert_eq!(read("Cool/main.lua"), "return { v = 2 }");

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 20 }")]),
    )
    .unwrap();
    write(served.join("cool/Cool/news.txt"), "news 2");
    write(served.join("cool.kdl"), &config(2, "2.0"));
    sign(&served, &key).await;
    refresh(&shared, &api).await.unwrap();
    assert_eq!(
        shared.write_or_recover().rows()[0].status,
        "Changed without a new release"
    );
    assert!(update_all(&shared, &api).await.is_err());
    assert_eq!(read("Cool/main.lua"), "return { v = 2 }");

    let other = SigningKey::from_bytes(&[4; 32]);
    std::fs::remove_file(served.join("publisher.pub")).unwrap();
    write(served.join("cool.kdl"), &config(3, "3.0"));
    sign(&served, &other).await;
    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].status, "Not trusted");
}

#[tokio::test]
async fn a_source_with_a_key_never_accepts_unsigned_even_in_development_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    let key = SigningKey::from_bytes(&[6; 32]);
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(served.join("cool.kdl"), "path \"Cool\"\nrelease 5\n");
    sign(&served, &key).await;
    let url = start_server(served.clone()).await;
    let shared = signed_app(tmp.path().join("s.kdl"), &url, &addons, &key);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url, "cool").await.unwrap();

    std::fs::remove_file(served.join("cool.sig")).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { evil = true }")]),
    )
    .unwrap();
    shared.write_or_recover().settings.allow_unsigned = true;
    assert!(update_all(&shared, &api).await.is_err());
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/main.lua")).unwrap(),
        "return { v = 1 }"
    );
}

#[tokio::test]
async fn no_downgrade_through_another_source_of_the_same_publisher() {
    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let (new_dir, old_dir) = (tmp.path().join("new"), tmp.path().join("old"));
    for (dir, release, body) in [(&new_dir, 5, "return { v = 5 }"), (&old_dir, 1, "return { v = 1 }")] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("cool.zip"), make_zip(&[("Cool/main.lua", body)])).unwrap();
        write(dir.join("cool.kdl"), &format!("path \"Cool\"\nrelease {release}\n"));
        sign(dir, &key).await;
    }
    let (new_url, old_url) = (start_server(new_dir).await, start_server(old_dir).await);
    let addons = tmp.path().join("AddOns");
    let shared = signed_app(tmp.path().join("s.kdl"), &new_url, &addons, &key);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &new_url, "cool").await.unwrap();
    {
        let mut app = shared.write_or_recover();
        let mut other = app.settings.sources[0].clone();
        other.name = "Mirror".into();
        other.url = old_url.clone();
        app.settings.sources.push(other);
    }
    refresh(&shared, &api).await.unwrap();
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
    let err = install(&shared, &api, &old_url, "cool").await.unwrap_err().to_string();
    assert!(err.contains("downgrades"), "{err}");
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/main.lua")).unwrap(),
        "return { v = 5 }"
    );
}

#[tokio::test]
async fn a_failed_sync_is_retried_as_an_update() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    let key = SigningKey::from_bytes(&[8; 32]);
    let config = |release: u32| format!("path \"Cool\"\nrelease {release}\nsync {{\n  file \"Cool/news.txt\"\n}}\n");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(served.join("cool/Cool/news.txt"), "n1");
    write(served.join("cool.kdl"), &config(1));
    sign(&served, &key).await;
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("s.kdl");
    let shared = signed_app(settings_path.clone(), &url, &addons, &key);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url, "cool").await.unwrap();

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    write(served.join("cool/Cool/news.txt"), "n2");
    write(served.join("cool.kdl"), &config(2));
    sign(&served, &key).await;
    refresh(&shared, &api).await.unwrap();
    write(served.join("cool/Cool/news.txt"), "tampered!");
    assert!(install(&shared, &api, &url, "cool").await.is_err());
    assert_eq!(
        Settings::load(&settings_path).unwrap().addon("cool").unwrap().release,
        Some(1)
    );

    write(served.join("cool/Cool/news.txt"), "n2");
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Cool: synced 1 file.");
    assert_eq!(
        Settings::load(&settings_path).unwrap().addon("cool").unwrap().release,
        Some(2)
    );
    assert_eq!(std::fs::read_to_string(addons.join("Cool/news.txt")).unwrap(), "n2");
}

#[test]
fn a_signed_release_without_a_folder_is_not_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[9; 32]);
    let shared = signed_app(tmp.path().join("s.kdl"), "http://127.0.0.1:9", tmp.path(), &key);
    let app = shared.write_or_recover();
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
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(served.join("x.zip"), make_zip(&[("X/main.lua", "return {}")])).unwrap();
    write(served.join("x.kdl"), "path \"X\"\n");
    let url = start_server(served).await;
    let shared = app_with(tmp.path().join("s.kdl"), &url, tmp.path());
    let api = Api::new().unwrap();

    {
        let mut app = shared.write_or_recover();
        app.settings.allow_http = false;
        assert!(app.check_url_allowed("HTTP://127.0.0.1:9").is_err());
        assert!(app.check_url_allowed("ftp://x").is_err());
        assert!(app.check_url_allowed("HTTPS://example.org").is_ok());
    }
    let err = refresh(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("plain http"), "{err}");
    let err = add_source(&shared, &api, "", "http://example.org", "")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("plain http"), "{err}");

    {
        let mut app = shared.write_or_recover();
        app.settings.allow_http = true;
        app.settings.allow_unsigned = false;
    }
    let msg = refresh(&shared, &api).await.unwrap();
    assert!(msg.contains("can't be trusted"), "{msg}");
    let row = shared.write_or_recover().rows()[0].clone();
    assert_eq!((row.status.as_str(), row.action.as_str()), ("Not trusted", ""));
    assert!(install(&shared, &api, &url, "x").await.is_err());

    shared.write_or_recover().settings.allow_unsigned = true;
    refresh(&shared, &api).await.unwrap();
    let row = shared.write_or_recover().rows()[0].clone();
    assert!(row.unsigned);
    install(&shared, &api, &url, "x").await.unwrap();
}

#[tokio::test]
async fn adding_a_source_pins_the_servers_key() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(served.join("x.zip"), make_zip(&[("X/main.lua", "x")])).unwrap();
    write(served.join("x.kdl"), "path \"X\"\nrelease 1\n");
    let key = SigningKey::from_bytes(&[5; 32]);
    sign(&served, &key).await;
    let url = start_server(served).await;
    let shared = app_with(tmp.path().join("s.kdl"), &url, tmp.path());
    {
        let mut app = shared.write_or_recover();
        app.settings.sources.clear();
        app.settings.allow_unsigned = false;
    }
    let api = Api::new().unwrap();
    let expected = addon_shared::format_public_key(&key.verifying_key());
    let msg = add_source(&shared, &api, "Mine", &url, "").await.unwrap();
    assert!(msg.contains(&expected), "{msg}");
    assert_eq!(
        shared.write_or_recover().settings.sources[0].key.as_deref(),
        Some(expected.as_str())
    );
    let err = add_source(&shared, &api, "Other", "http://127.0.0.1:9", "ed25519:bad")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not a publisher key"), "{err}");
}

#[test]
fn search_and_installed_first() {
    let tmp = tempfile::tempdir().unwrap();
    let shared = app_with(tmp.path().join("s.kdl"), "http://127.0.0.1:9", tmp.path());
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
    let mut app = shared.write_or_recover();
    app.remote.insert(
        "http://127.0.0.1:9".into(),
        Ok(vec![
            RemoteAddon::from_signed(info("a", "Alpha", "", &["ui"])),
            RemoteAddon::from_signed(info("b", "Bravo", "BR", &["combat"])),
            RemoteAddon::from_signed(info("z", "Zülü", "", &["ui", "maps"])),
        ]),
    );
    let zulu = info("z", "Zülü", "", &["ui", "maps"]);
    let source = app.settings.sources[0].clone();
    app.settings.upsert_addon(ManagedAddon {
        id: "z".into(),
        name: "Zülü".into(),
        alias: String::new(),
        description: String::new(),
        long_description: String::new(),
        version: "1".into(),
        release: None,
        data_release: None,
        published_at: None,
        added_at: None,
        commit: None,
        path: "Zulu".into(),
        tags: zulu.tags.clone(),
        keywords: vec![],
        dependencies: vec![],
        author: String::new(),
        repo: String::new(),
        branch: String::new(),
        icon: None,
        warning: None,
        library: false,
        kofi: None,
        downloads: None,
        like_percentage: None,
        votes: None,
        disabled: false,
        sha256: "00".into(),
        source,
        install_dir: tmp.path().to_path_buf(),
        files: vec!["Zulu/z.lua".into()],
        synced: vec![],
        sync_disabled: vec![],
    });
    let names = |app: &App| app.rows().iter().map(|r| r.name.clone()).collect::<Vec<_>>();
    assert_eq!(
        names(&app),
        vec!["Zülü", "Alpha", "Bravo"],
        "installed first, then by name"
    );
    app.query = "ui".into();
    assert_eq!(names(&app), vec!["Zülü", "Alpha"]);
    app.query = "#ui maps".into();
    assert_eq!(names(&app), vec!["Zülü"]);
    app.query = "ZÜLÜ".into();
    assert_eq!(names(&app), vec!["Zülü"], "Unicode case-insensitive search");
    app.query = "br".into();
    assert_eq!(names(&app), vec!["Bravo"], "alias matches");
    app.query = "nothing".into();
    assert!(names(&app).is_empty());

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
    assert_eq!(
        names(&app),
        vec!["Zülü", "Alpha", "Bravo"],
        "installed (up to date) before not installed"
    );
    app.settings.sort = SortBy::Name;
    app.settings.descending = true;
    assert_eq!(names(&app), vec!["Zülü", "Bravo", "Alpha"]);
    app.settings.installed_first = true;
    app.settings.sort = SortBy::Tag;
    app.settings.descending = false;
    assert_eq!(
        names(&app),
        vec!["Bravo", "Zülü", "Zülü", "Alpha"],
        "installed first within each tag"
    );

    app.settings.sort = SortBy::Name;
    app.settings.sources.push(Source {
        name: "Second".into(),
        url: "http://127.0.0.1:8".into(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    });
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
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(served.join("cool/Cool")).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { code = 1 }")]),
    )
    .unwrap();
    let config = |extra: &str| {
        format!("name \"Cool\"\nversion \"1\"\npath \"Cool\"\nsync {{\n  file \"Cool/news.txt\"\n{extra}}}\n")
    };
    write(
        served.join("cool.kdl"),
        &config("  file \"prices.json\" to=\"Cool/data/prices.json\"\n"),
    );
    std::fs::write(served.join("cool/Cool/news.txt"), "news 1").unwrap();
    std::fs::write(served.join("cool/prices.json"), "{}").unwrap();
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = app_with(settings_path.clone(), &url, &addons);
    let api = Api::new().unwrap();
    let read = |p: &str| std::fs::read_to_string(addons.join(p)).unwrap();

    refresh(&shared, &api).await.unwrap();
    assert!(shared.write_or_recover().rows()[0].note.contains("syncs 2 files"));
    let msg = install(&shared, &api, &url, "cool").await.unwrap();
    assert!(msg.contains("synced 2 files"), "{msg}");
    assert_eq!(read("Cool/news.txt"), "news 1");
    assert_eq!(read("Cool/data/prices.json"), "{}");
    let saved = Settings::load(&settings_path).unwrap();
    assert_eq!(saved.addon("cool").unwrap().synced.len(), 2);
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
        .any(|f| f.label == "Folder" && std::path::Path::new(&f.value) == addons.join("Cool")));

    std::fs::write(served.join("cool/Cool/news.txt"), "news 2").unwrap();
    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].action, "Update");
    let msg = update_all(&shared, &api).await.unwrap();
    assert_eq!(msg, "Cool: synced 1 file.");
    assert_eq!(read("Cool/news.txt"), "news 2");
    assert_eq!(read("Cool/main.lua"), "return { code = 1 }", "zip untouched");

    std::fs::write(addons.join("Cool/news.txt"), "edited").unwrap();
    update_all(&shared, &api).await.unwrap();
    assert_eq!(read("Cool/news.txt"), "news 2");
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Everything is up to date.");

    write(served.join("cool.kdl"), &config(""));
    let msg = update_all(&shared, &api).await.unwrap();
    assert!(msg.contains("removed 1 file no longer synced"), "{msg}");
    assert!(!addons.join("Cool/data").exists());

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { code = 2 }")]),
    )
    .unwrap();
    write(
        served.join("cool.kdl"),
        &config("").replace("version \"1\"", "version \"2\""),
    );
    let msg = update_all(&shared, &api).await.unwrap();
    assert_eq!(msg, "Updated Cool from 1 to 2.");
    assert_eq!(read("Cool/main.lua"), "return { code = 2 }");
    assert_eq!(read("Cool/news.txt"), "news 2");

    remove(&shared, "cool").await.unwrap();
    assert!(!addons.join("Cool").exists());
}

#[tokio::test]
async fn replaces_unmanaged_folder_preserving_data_and_protects_sync_only_user_files() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(served.join("cool/Cool")).unwrap();
    std::fs::create_dir_all(addons.join("Cool/.data")).unwrap();
    std::fs::write(addons.join("Cool/main.lua"), "manual").unwrap();
    std::fs::write(addons.join("Cool/extra.lua"), "old manual").unwrap();
    std::fs::write(addons.join("Cool/.data/prefs.lua"), "mine").unwrap();
    std::fs::write(addons.join("addons.txt"), "OtherManual\n").unwrap();

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool-v1/main.lua", "return { code = 1 }")]),
    )
    .unwrap();
    write(served.join("cool.kdl"), "path \"Cool\"\n");
    let url = start_server(served.clone()).await;
    let shared = app_with(tmp.path().join("s.kdl"), &url, &addons);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();

    install(&shared, &api, &url, "cool").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/main.lua")).unwrap(),
        "return { code = 1 }"
    );
    assert!(!addons.join("Cool/extra.lua").exists());
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/.data/prefs.lua")).unwrap(),
        "mine"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("addons.txt")).unwrap(),
        "OtherManual\nCool"
    );

    std::fs::write(addons.join("Cool/notes.txt"), "user notes").unwrap();
    std::fs::write(served.join("cool/Cool/notes.txt"), "server").unwrap();
    write(
        served.join("cool.kdl"),
        "path \"Cool\"\nsync {\n  file \"Cool/notes.txt\"\n}\n",
    );
    refresh(&shared, &api).await.unwrap();
    let err = format!("{:#}", update_all(&shared, &api).await.unwrap_err());
    assert!(err.contains("notes.txt"), "{err}");
    assert_eq!(
        std::fs::read_to_string(addons.join("Cool/notes.txt")).unwrap(),
        "user notes"
    );
}

#[tokio::test]
async fn unreadable_addons_txt_fails_before_touching_addon_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::create_dir_all(addons.join("Cool")).unwrap();
    std::fs::write(addons.join("Cool/main.lua"), "keep").unwrap();
    std::fs::create_dir_all(addons.join("addons.txt")).unwrap();
    std::fs::write(served.join("cool.zip"), make_zip(&[("Cool/main.lua", "return {}")])).unwrap();
    write(served.join("cool.kdl"), "path \"Cool\"\n");
    let url = start_server(served).await;
    let shared = app_with(tmp.path().join("s.kdl"), &url, &addons);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();

    assert!(install(&shared, &api, &url, "cool").await.is_err());
    assert_eq!(std::fs::read_to_string(addons.join("Cool/main.lua")).unwrap(), "keep");
}

#[tokio::test]
async fn no_update_into_a_missing_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(served.join("cool/Cool")).unwrap();
    std::fs::write(served.join("cool.zip"), make_zip(&[("Cool/main.lua", "return {}")])).unwrap();
    write(
        served.join("cool.kdl"),
        "path \"Cool\"\nsync {\n  file \"Cool/notes.txt\"\n}\n",
    );
    std::fs::write(served.join("cool/Cool/notes.txt"), "server").unwrap();
    let url = start_server(served).await;
    let shared = app_with(tmp.path().join("s.kdl"), &url, &addons);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url, "cool").await.unwrap();
    std::fs::remove_dir_all(&addons).unwrap(); // "unplugged"
    let err = update_all(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("is not there"), "{err}");
    assert!(!addons.exists());
}

#[tokio::test]
async fn addons_cannot_share_or_enter_each_others_folders() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(
        served.join("trusted.zip"),
        make_zip(&[("Trusted/main.lua", "return { ok = true }")]),
    )
    .unwrap();
    write(served.join("trusted.kdl"), "path \"Trusted\"\n");
    std::fs::write(
        served.join("evil.zip"),
        make_zip(&[
            ("Trusted/main.lua", "return { evil = true }"),
            ("Trusted/patch.lua", "-- evil"),
        ]),
    )
    .unwrap();
    write(served.join("evil.kdl"), "path \"Evil\"\n");
    std::fs::write(served.join("squat.zip"), make_zip(&[("Squat/main.lua", "return {}")])).unwrap();
    write(served.join("squat.kdl"), "path \"Trusted\"\n");
    let url = start_server(served).await;
    let settings_path = tmp.path().join("s.kdl");
    let shared = app_with(settings_path.clone(), &url, &addons);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url, "trusted").await.unwrap();
    install(&shared, &api, &url, "evil").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("Trusted/main.lua")).unwrap(),
        "return { ok = true }"
    );
    assert!(!addons.join("Trusted/patch.lua").exists());
    assert!(addons.join("Evil/patch.lua").exists());
    let err = format!("{:#}", install(&shared, &api, &url, "squat").await.unwrap_err());
    assert!(err.contains("overlaps"), "{err}");
}

#[tokio::test]
async fn install_update_and_remove_from_a_local_zip() {
    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    let zip = tmp.path().join("downloads/My Addon.zip");
    std::fs::create_dir_all(zip.parent().unwrap()).unwrap();
    std::fs::write(
        &zip,
        make_zip(&[
            ("MyAddon-v1/main.lua", "return { v = 1 }"),
            ("MyAddon-v1/old.lua", "-- old"),
        ]),
    )
    .unwrap();
    let settings_path = tmp.path().join("s.kdl");
    let shared = app_with(settings_path.clone(), "http://127.0.0.1:9", &addons);
    {
        let mut app = shared.write_or_recover();
        app.settings.sources.clear();
        app.settings.allow_http = false;
        app.settings.allow_unsigned = false;
    }
    let api = Api::new().unwrap();
    let read = |p: &str| std::fs::read_to_string(addons.join(p)).unwrap();

    let msg = install_local(&shared, &api, zip.to_str().unwrap()).await.unwrap();
    assert!(msg.starts_with("Installed My Addon"), "{msg}");
    assert_eq!(read("My Addon/main.lua"), "return { v = 1 }");
    assert_eq!(read("addons.txt"), "My Addon");
    let saved = Settings::load(&settings_path).unwrap();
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

    write(addons.join("My Addon/.data/local.txt"), "saved");

    std::fs::write(&zip, make_zip(&[("MyAddon-v2/main.lua", "return { v = 2 }")])).unwrap();
    assert_eq!(refresh(&shared, &api).await.unwrap(), "Checked 1 local addon.");
    assert_eq!(outline(&shared)[1], "My Addon: Update available / Update");
    let msg = update_all(&shared, &api).await.unwrap();
    assert!(msg.contains("My Addon"), "{msg}");
    assert_eq!(read("My Addon/main.lua"), "return { v = 2 }");
    assert_eq!(read("My Addon/.data/local.txt"), "saved");
    assert!(!addons.join("My Addon/old.lua").exists());
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Everything is up to date.");

    write(
            zip.with_extension("kdl"),
            "name \"Mine\"\nalias \"MA\"\nversion \"3.0\"\ntags \"ui\"\npath \"Custom\"\nlong-description \"Line one.\\nLine two.\"\n",
        );
    std::fs::write(&zip, make_zip(&[("MyAddon-v3/main.lua", "return { v = 3 }")])).unwrap();
    let url = format!("file://{}", zip.canonicalize().unwrap().display());
    install(&shared, &api, &url, "My-Addon").await.unwrap(); // the card's Update button
    assert_eq!(read("Custom/main.lua"), "return { v = 3 }");
    assert_eq!(read("Custom/.data/local.txt"), "saved");
    assert_eq!(read("addons.txt"), "Custom");
    assert!(!addons.join("My Addon").exists(), "the old folder is gone");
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
    refresh(&shared, &api).await.unwrap();
    assert_eq!(outline(&shared)[1], "Mine: Update available / Update");
    assert_eq!(shared.write_or_recover().rows()[0].note, "its config file has changed");
    update_all(&shared, &api).await.unwrap();
    assert_eq!(outline(&shared)[1], "Über Mine: Up to date / Reinstall");
    assert_eq!(shared.write_or_recover().rows()[0].version, "3.1");
    std::fs::write(&zip, make_zip(&[("MyAddon-v4/main.lua", "return { v = 4 }")])).unwrap();
    update_all(&shared, &api).await.unwrap();
    assert_eq!(read("Custom/main.lua"), "return { v = 4 }");
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Everything is up to date.");
    let (info, _) = read_local_zip(&zip).unwrap();
    let synced_only = Outcome {
        zip: None,
        synced_written: 1,
        synced_removed: 0,
    };
    assert_eq!(synced_only.describe(&info, &addons), "Über Mine: synced 1 file.");
    let installed = Outcome {
        zip: Some(None),
        ..Default::default()
    };
    assert!(installed
        .describe(&info, &addons)
        .starts_with("Installed Über Mine 3.1 into "));

    let other = tmp.path().join("elsewhere/My Addon.zip");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(&other, make_zip(&[("Other/main.lua", "return { other = true }")])).unwrap();
    let err = install_local(&shared, &api, other.to_str().unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("already installed"), "{err}");

    std::fs::remove_file(&zip).unwrap();
    refresh(&shared, &api).await.unwrap();
    assert!(
        outline(&shared)[1].starts_with("Über Mine: Zip not readable"),
        "{:?}",
        outline(&shared)
    );
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Everything is up to date.");
    assert_eq!(read("Custom/main.lua"), "return { v = 4 }");

    assert_eq!(remove(&shared, "My-Addon").await.unwrap(), "Removed Über Mine.");
    assert!(!addons.join("Custom").exists());
    assert_eq!(read("addons.txt"), "");
    assert!(outline(&shared).is_empty());

    let bad = tmp.path().join("downloads/bad.zip");
    std::fs::write(&bad, make_zip(&[("../escape.txt", "x")])).unwrap();
    assert!(install_local(&shared, &api, bad.to_str().unwrap()).await.is_err());
    assert!(install_local(&shared, &api, "relative.zip").await.is_err());
    assert!(install_local(&shared, &api, "/no/such/file.zip").await.is_err());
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
    let tmp = tempfile::tempdir().unwrap();
    let shared = app_with(tmp.path().join("s.kdl"), "http://127.0.0.1:9", tmp.path());
    let api = Api::new().unwrap();
    let err = format!("{:#}", refresh(&shared, &api).await.unwrap_err());
    assert!(err.contains("could not reach"), "{err}");

    let served = tmp.path().join("served");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::write(served.join("x.zip"), make_zip(&[("x.txt", "x")])).unwrap();
    let url = start_server(served).await;
    let shared = app_with(tmp.path().join("s2.kdl"), &url, tmp.path());
    shared.write_or_recover().settings.default_install_dir = None;
    refresh(&shared, &api).await.unwrap();
    let err = install(&shared, &api, &url, "x").await.unwrap_err().to_string();
    assert!(err.contains("Choose an addon folder"), "{err}");
}

#[tokio::test]
async fn remove_keeps_the_record_when_the_folder_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let shared = app_with(tmp.path().join("s.kdl"), "http://127.0.0.1:9", tmp.path());
    shared.write_or_recover().settings.upsert_addon(ManagedAddon {
        id: "gone".into(),
        name: "Gone".into(),
        alias: String::new(),
        description: String::new(),
        long_description: String::new(),
        version: "1".into(),
        release: None,
        data_release: None,
        published_at: None,
        added_at: None,
        commit: None,
        path: "Gone".into(),
        tags: vec![],
        keywords: vec![],
        dependencies: vec![],
        author: String::new(),
        repo: String::new(),
        branch: String::new(),
        icon: None,
        warning: None,
        library: false,
        kofi: None,
        downloads: None,
        like_percentage: None,
        votes: None,
        disabled: false,
        sha256: "00".into(),
        source: Source {
            name: "Test".into(),
            url: "http://127.0.0.1:9".into(),
            key: None,
            kind: SourceKind::Signed,
            auto_update: false,
        },
        install_dir: tmp.path().join("unplugged-drive"),
        files: vec!["Gone/a.txt".into()],
        synced: vec![],
        sync_disabled: vec![],
    });
    let err = remove(&shared, "gone").await.unwrap_err().to_string();
    assert!(err.contains("is not there"), "{err}");
    assert!(shared.write_or_recover().settings.addon("gone").is_some());
}

#[test]
fn broken_settings_are_kept_aside() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("settings.kdl");
    std::fs::write(&path, "addon {{{ nope").unwrap();
    let (app, msg) = App::open(path.clone());
    assert!(msg.unwrap().contains("Started fresh"));
    assert_eq!(app.settings, Settings::first_run());
    assert_eq!(
        std::fs::read_to_string(path.with_extension("kdl.broken")).unwrap(),
        "addon {{{ nope"
    );
}

#[test]
fn accent_and_development_settings() {
    let tmp = tempfile::tempdir().unwrap();
    let shared = app_with(tmp.path().join("s.kdl"), "http://127.0.0.1:9", tmp.path());
    let mut app = shared.write_or_recover();
    app.set_accent("#F80").unwrap();
    assert_eq!(app.settings.accent, "#ff8800");
    assert!(app.set_accent("orange").is_err());
    app.set_development(false, false).unwrap();
    let saved = Settings::load(&tmp.path().join("s.kdl")).unwrap();
    assert_eq!(saved.accent, "#ff8800");
    assert!(!saved.allow_http && !saved.allow_unsigned);
}

#[test]
fn sizes() {
    assert_eq!(human_size(10), "10 bytes");
    assert_eq!(human_size(1536), "1.5 KB");
    assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
}

#[tokio::test]
async fn classic_catalog_install_dependencies_sort_and_update() {
    use axum::{
        extract::{Path as AxumPath, Query},
        http::{header, StatusCode},
        response::IntoResponse,
        routing::{get, post},
    };
    use sha2::{Digest, Sha256};

    #[derive(Clone)]
    struct RelData {
        tag: String,
        published_at: String,
        zip: Vec<u8>,
        sha: String,
    }
    impl RelData {
        fn new(tag: &str, published_at: &str, zip: Vec<u8>) -> Self {
            let sha = hex::encode(Sha256::digest(&zip));
            Self {
                tag: tag.into(),
                published_at: published_at.into(),
                zip,
                sha,
            }
        }
    }

    let state: Arc<Mutex<HashMap<String, RelData>>> = Arc::new(Mutex::new(HashMap::from([
        (
            "CoreLib".into(),
            RelData::new(
                "v1.0",
                "2026-10-01T00:00:00Z",
                make_zip(&[("CoreLib-v1/main.lua", "return { core = true }")]),
            ),
        ),
        (
            "MidLib".into(),
            RelData::new(
                "v1.0",
                "2026-10-01T00:00:00Z",
                make_zip(&[("MidLib-v1/main.lua", "return { mid = true }")]),
            ),
        ),
        (
            "AppAddon".into(),
            RelData::new(
                "v1.0",
                "2026-10-01T00:00:00Z",
                make_zip(&[("AppAddon-v1/main.lua", "return { app = 1 }")]),
            ),
        ),
    ])));

    let asset_state = state.clone();
    let asset_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let asset_base = format!("http://{}", asset_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let router = axum::Router::new().route(
            "/dl/{name}",
            get(move |AxumPath(name): AxumPath<String>| {
                let s = asset_state.clone();
                async move { s.lock().unwrap().get(&name).map(|r| r.zip.clone()).unwrap_or_default() }
            }),
        );
        axum::serve(asset_listener, router).await.unwrap();
    });

    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", api_listener.local_addr().unwrap());
    let s_latest = state.clone();
    let s_rel = state.clone();
    let asset_for_redir = asset_base.clone();
    tokio::spawn(async move {
        let router = axum::Router::new()
            .route(
                "/addons",
                get(|| async {
                    axum::Json(serde_json::json!([
                        {"name": "AppAddon", "alias": "App Addon", "dependencies": ["MidLib"], "tags": ["ui"]},
                        {"name": "MidLib", "alias": "Mid Lib", "dependencies": ["CoreLib"], "library": true},
                        {"name": "CoreLib", "alias": "", "dependencies": [], "library": true}
                    ]))
                }),
            )
            .route(
                "/latest_releases",
                post(move || {
                    let s = s_latest.clone();
                    async move {
                        let map = s.lock().unwrap();
                        let mut data = serde_json::Map::new();
                        for (name, r) in map.iter() {
                            data.insert(
                                name.clone(),
                                serde_json::json!({
                                    "release": {
                                        "tag_name": r.tag,
                                        "published_at": r.published_at,
                                        "sha256": r.sha,
                                        "size_bytes": r.zip.len(),
                                    }
                                }),
                            );
                        }
                        axum::Json(serde_json::json!({ "status": true, "data": data }))
                    }
                }),
            )
            .route(
                "/addon/{name}/release/{version}",
                get(move |AxumPath((name, _version)): AxumPath<(String, String)>| {
                    let s = s_rel.clone();
                    async move {
                        let map = s.lock().unwrap();
                        let r = map.get(&name).unwrap();
                        axum::Json(serde_json::json!({
                            "status": true,
                            "data": {
                                "release": {
                                    "tag_name": r.tag,
                                    "published_at": r.published_at,
                                    "sha256": r.sha,
                                    "size_bytes": r.zip.len(),
                                }
                            }
                        }))
                    }
                }),
            )
            .route(
                "/addon/{name}/download",
                get(
                    move |AxumPath(name): AxumPath<String>, Query(_q): Query<HashMap<String, String>>| {
                        let base = asset_for_redir.clone();
                        async move {
                            let loc = format!("{base}/dl/{name}");
                            (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response()
                        }
                    },
                ),
            );
        axum::serve(api_listener, router).await.unwrap();
    });

    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    let settings_path = tmp.path().join("s.kdl");
    let shared = app_with(settings_path.clone(), &api_url, &addons);
    {
        let mut app = shared.write_or_recover();
        app.settings.sources.clear();
        app.settings.allow_unsigned = false;
    }
    let api = Api::new().unwrap();

    let msg = add_source(&shared, &api, "ArcheAge Classic", &api_url, "")
        .await
        .unwrap();
    assert!(msg.contains("Classic Addon Manager catalog"), "{msg}");
    assert_eq!(shared.write_or_recover().settings.sources[0].kind, SourceKind::Classic);

    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows().len(), 3);

    let msg = install(&shared, &api, &api_url, "AppAddon").await.unwrap();
    assert!(msg.contains("also installed 2 dependencies"), "{msg}");
    assert_eq!(
        std::fs::read_to_string(addons.join("CoreLib/main.lua")).unwrap(),
        "return { core = true }"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("MidLib/main.lua")).unwrap(),
        "return { mid = true }"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("AppAddon/main.lua")).unwrap(),
        "return { app = 1 }"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("addons.txt")).unwrap(),
        "CoreLib\nMidLib\nAppAddon"
    );

    write(addons.join("AppAddon/.data/prefs.txt"), "keep");
    state.lock().unwrap().insert(
        "AppAddon".into(),
        RelData::new(
            "v2.0",
            "2026-10-02T00:00:00Z",
            make_zip(&[("AppAddon-v2/main.lua", "return { app = 2 }")]),
        ),
    );
    let msg = update_all(&shared, &api).await.unwrap();
    assert!(msg.contains("Updated App Addon from v1.0 to v2.0"), "{msg}");
    assert_eq!(
        std::fs::read_to_string(addons.join("AppAddon/main.lua")).unwrap(),
        "return { app = 2 }"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("AppAddon/.data/prefs.txt")).unwrap(),
        "keep"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("addons.txt")).unwrap(),
        "CoreLib\nMidLib\nAppAddon"
    );

    remove(&shared, "AppAddon").await.unwrap();
    assert!(!addons.join("AppAddon").exists());
    assert_eq!(
        std::fs::read_to_string(addons.join("addons.txt")).unwrap(),
        "CoreLib\nMidLib"
    );
}

#[tokio::test]
async fn detects_manual_and_official_cam_installed_addons_and_files() {
    use axum::{
        extract::Path as AxumPath,
        routing::{get, post},
    };
    use sha2::{Digest, Sha256};

    let v2_zip = make_zip(&[("CamAddon-v2/main.lua", "return { cam = 2 }")]);
    let v2_sha = hex::encode(Sha256::digest(&v2_zip));
    let v2_size = v2_zip.len() as u64;
    let same_zip = make_zip(&[("UpToDate/main.lua", "return { v = 1 }")]);
    let same_sha = hex::encode(Sha256::digest(&same_zip));
    let same_size = same_zip.len() as u64;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let v2_for_dl = v2_zip.clone();
    let v2_sha_rel = v2_sha.clone();
    let v2_sha_latest = v2_sha.clone();
    let same_sha_latest = same_sha.clone();
    tokio::spawn(async move {
        let router = axum::Router::new()
                .route(
                    "/addons",
                    get(|| async {
                        axum::Json(serde_json::json!([
                            {"name": "CamAddon", "alias": "CAM Addon", "description": "From official CAM"},
                            {"name": "UpToDate", "alias": "Up To Date", "description": "Already current"},
                            {"name": "MatchedManual", "alias": "Matched Manual", "description": "On disk manually"}
                        ]))
                    }),
                )
                .route(
                    "/latest_releases",
                    post(move || {
                        let v2_sha = v2_sha_latest.clone();
                        let same_sha = same_sha_latest.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "status": true,
                                "data": {
                                    "CamAddon": { "release": { "tag_name": "v2.0", "published_at": "2026-10-05T00:00:00Z", "sha256": v2_sha, "size_bytes": v2_size } },
                                    "UpToDate": { "release": { "tag_name": "v1.0", "published_at": "2026-10-01T00:00:00Z", "sha256": same_sha, "size_bytes": same_size } },
                                    "MatchedManual": { "release": { "tag_name": "v1.0", "published_at": "2026-10-01T00:00:00Z", "sha256": same_sha, "size_bytes": same_size } }
                                }
                            }))
                        }
                    }),
                )
                .route(
                    "/addon/{name}/release/{version}",
                    get(move |AxumPath((name, _)): AxumPath<(String, String)>| {
                        let sha = v2_sha_rel.clone();
                        async move {
                            assert_eq!(name, "CamAddon");
                            axum::Json(serde_json::json!({
                                "status": true,
                                "data": { "release": { "tag_name": "v2.0", "published_at": "2026-10-05T00:00:00Z", "sha256": sha, "size_bytes": v2_size } }
                            }))
                        }
                    }),
                )
                .route(
                    "/addon/CamAddon/download",
                    get(move || {
                        let z = v2_for_dl.clone();
                        async move { z }
                    }),
                );
        axum::serve(listener, router).await.unwrap();
    });

    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("Addon");
    write(addons.join("CamAddon/main.lua"), "cam v1");
    write(addons.join("CamAddon/.data/prefs.lua"), "keep me");
    write(addons.join("UpToDate/main.lua"), "v1");
    write(addons.join("MatchedManual/main.lua"), "manual");
    write(addons.join("Private_Addon/main.lua"), "private");
    write(addons.join("Private_Addon/lib.lua"), "helper");
    write(
        addons.join("addons.txt"),
        "CamAddon\nUpToDate\nMatchedManual\nPrivate_Addon\n",
    );

    let cam_json = tmp.path().join("managed_addons.json");
    write(
        cam_json.clone(),
        r#"{
                "version": 1,
                "addons": [
                    {"name": "CamAddon", "alias": "CAM Addon", "version": "v1.0", "isManaged": true, "updatedAt": "2026-10-01T00:00:00Z"},
                    {"name": "UpToDate", "alias": "Up To Date", "version": "v1.0", "isManaged": true, "updatedAt": "2026-10-01T00:00:00Z"}
                ]
            }"#,
    );

    let shared = app_with(tmp.path().join("s.kdl"), &api_url, &addons);
    {
        let mut app = shared.write_or_recover();
        app.settings.sources = vec![Source {
            name: "ArcheAge Classic".into(),
            url: api_url.clone(),
            key: None,
            kind: SourceKind::Classic,
            auto_update: false,
        }];
        app.cam_managed_path = Some(cam_json);
    }
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();

    let rows = shared.write_or_recover().rows();
    let private = rows.iter().find(|r| r.id == "Private_Addon").unwrap();
    assert!(private.installed);
    assert_eq!(private.status, "Installed manually");
    assert_eq!(
        private.details.files,
        vec![
            DetailFile::plain("Private_Addon/lib.lua"),
            DetailFile::plain("Private_Addon/main.lua"),
        ]
    );

    let cam_row = rows.iter().find(|r| r.id == "CamAddon").unwrap();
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

    let current = rows.iter().find(|r| r.id == "UpToDate").unwrap();
    assert!(current.installed);
    assert_eq!(
        (current.status.as_str(), current.action.as_str()),
        ("Up to date", "Reinstall")
    );

    let manual = rows.iter().find(|r| r.id == "MatchedManual").unwrap();
    assert!(manual.installed);
    assert_eq!(
        (manual.status.as_str(), manual.action.as_str()),
        ("Installed manually", "Replace")
    );

    install(&shared, &api, &api_url, "CamAddon").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("CamAddon/main.lua")).unwrap(),
        "return { cam = 2 }"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("CamAddon/.data/prefs.lua")).unwrap(),
        "keep me"
    );
    assert!(shared.write_or_recover().settings.addon("CamAddon").is_some());

    assert_eq!(
        remove(&shared, "Private_Addon").await.unwrap(),
        "Removed Private Addon."
    );
    assert!(!addons.join("Private_Addon").exists());
    assert!(!std::fs::read_to_string(addons.join("addons.txt"))
        .unwrap()
        .contains("Private_Addon"));
    assert!(shared.write_or_recover().rows().iter().all(|r| r.id != "Private_Addon"));
}

#[tokio::test]
async fn self_update_verifies_applies_and_rejects_rollbacks() {
    let tmp = tempfile::tempdir().unwrap();
    let server_dir = tmp.path().join("server");
    let client_dir = server_dir.join(addon_server::CLIENT_DIR);
    std::fs::create_dir_all(&client_dir).unwrap();

    let target = addon_shared::current_target();
    let new_bin_bytes = self_update::minimal_valid_binary(&target, b"NEW-ADDON-MANAGER-BINARY-V9");
    std::fs::write(client_dir.join("addon-manager-new"), &new_bin_bytes).unwrap();
    std::fs::write(
        client_dir.join(addon_server::CLIENT_RELEASE_FILE),
        format!(
            "version \"9.9.9\"\nrelease 5\nnotes \"Self-update works!\"\ntarget \"{target}\" \"addon-manager-new\"\n"
        ),
    )
    .unwrap();

    let key = SigningKey::from_bytes(&[77u8; 32]);
    addon_server::sign_client_release(&server_dir, &key, false)
        .await
        .unwrap();

    let url = start_server(server_dir.clone()).await;
    let addons = tmp.path().join("addons");
    std::fs::create_dir_all(&addons).unwrap();
    let shared = app_with(tmp.path().join("settings.kdl"), &url, &addons);
    let api = Api::new().unwrap();

    let msg = configure_self_update(&shared, &api, &url, "").await.unwrap();
    assert!(msg.contains("ed25519:"), "{msg}");
    assert!(shared.write_or_recover().app_update_check_due_with(&api));

    let msg = check_app_update(&shared, &api).await.unwrap();
    assert!(msg.contains("9.9.9"), "{msg}");
    let snap = shared.write_or_recover().snapshot();
    assert!(snap.app_update_banner);
    assert_eq!(snap.app_update_version, "9.9.9");
    assert_eq!(snap.app_update_notes, "Self-update works!");

    let fake_exe = tmp.path().join("addon-manager-live");
    std::fs::write(&fake_exe, b"OLD-BINARY").unwrap();
    let (replaced, expected_sha, apply_msg) = apply_app_update(&shared, &api, fake_exe.clone()).await.unwrap();
    assert!(apply_msg.contains("9.9.9"), "{apply_msg}");
    assert_eq!(std::fs::read(&replaced).unwrap(), new_bin_bytes);
    self_update::verify_on_disk_sha256(&replaced, &expected_sha).unwrap();
    assert_eq!(shared.write_or_recover().settings.self_update.min_release, 5);

    let err = check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("rollback"), "{err}");

    std::fs::write(client_dir.join("addon-manager-new"), b"TAMPERED-BINARY").unwrap();
    let err = check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(err.contains("signature"), "{err}");
}

#[tokio::test]
async fn self_update_hardening_baked_keys_https_only_expiry_and_binary_header() {
    let tmp = tempfile::tempdir().unwrap();
    let server_dir = tmp.path().join("server");
    let client_dir = server_dir.join(addon_server::CLIENT_DIR);
    std::fs::create_dir_all(&client_dir).unwrap();

    let target = addon_shared::current_target();
    let client_key = SigningKey::from_bytes(&[91u8; 32]);
    let attacker_key = SigningKey::from_bytes(&[92u8; 32]);
    let client_pub = addon_shared::format_public_key(&client_key.verifying_key());
    let attacker_pub = addon_shared::format_public_key(&attacker_key.verifying_key());

    std::fs::write(client_dir.join("bad-bin"), b"PK\x03\x04not-an-exe").unwrap();
    std::fs::write(
        client_dir.join(addon_server::CLIENT_RELEASE_FILE),
        format!("version \"9.0.0\"\nrelease 1\ntarget \"{target}\" \"bad-bin\"\n"),
    )
    .unwrap();
    addon_server::sign_client_release_with_options(
        &server_dir,
        &client_key,
        &addon_server::SignOptions {
            dedicated_client_key: true,
            expires_at: Some("2099-01-01T00:00:00Z".into()),
            ..addon_server::SignOptions::default()
        },
    )
    .await
    .unwrap();

    let url = start_server(server_dir.clone()).await;
    let addons = tmp.path().join("addons");
    std::fs::create_dir_all(&addons).unwrap();
    let shared = app_with(tmp.path().join("settings.kdl"), &url, &addons);
    let api = Api::new().unwrap();

    let http_err = configure_self_update(&shared, &api, "http://updates.evil.example", &client_pub)
        .await
        .unwrap_err()
        .to_string();
    assert!(http_err.contains("https://"), "{http_err}");

    shared.write_or_recover().baked_update_keys = vec![client_pub.clone()];
    assert!(shared.write_or_recover().snapshot().app_update_key_locked);
    let lock_err = configure_self_update(&shared, &api, &url, &attacker_pub)
        .await
        .unwrap_err()
        .to_string();
    assert!(lock_err.contains("compiled into this binary"), "{lock_err}");

    configure_self_update(&shared, &api, &url, "").await.unwrap();
    assert_eq!(
        shared.write_or_recover().effective_self_update_keys(),
        vec![client_pub.clone()]
    );

    let fake_exe = tmp.path().join("live-bin");
    std::fs::write(&fake_exe, b"ORIGINAL-LIVE").unwrap();
    let fmt_err = apply_app_update(&shared, &api, fake_exe.clone())
        .await
        .unwrap_err()
        .to_string();
    assert!(fmt_err.contains("not a valid"), "{fmt_err}");
    assert_eq!(std::fs::read(&fake_exe).unwrap(), b"ORIGINAL-LIVE");

    addon_server::sign_client_release_with_options(
        &server_dir,
        &client_key,
        &addon_server::SignOptions {
            dedicated_client_key: true,
            expires_at: Some("2020-01-01T00:00:00Z".into()),
            ..addon_server::SignOptions::default()
        },
    )
    .await
    .unwrap();
    let exp_err = check_app_update(&shared, &api).await.unwrap_err().to_string();
    assert!(exp_err.contains("expired"), "{exp_err}");
}

#[tokio::test]
async fn loads_github_and_local_readmes_for_details() {
    use axum::{
        routing::{get, post},
        Json, Router,
    };

    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("addons");
    std::fs::create_dir_all(&addons).unwrap();

    std::fs::create_dir_all(addons.join("LocalReadme")).unwrap();
    std::fs::write(addons.join("LocalReadme/main.lua"), "-- local").unwrap();
    std::fs::write(
        addons.join("LocalReadme/shot.png"),
        include_bytes!("../../../client/assets/icon.png"),
    )
    .unwrap();
    std::fs::write(
        addons.join("LocalReadme/README.md"),
        "# Local Addon\n\n![Local shot](shot.png)\n\n- Works offline\n",
    )
    .unwrap();

    let router = Router::new()
        .route(
            "/addons",
            get(|| async {
                Json(serde_json::json!([
                    {
                        "name": "RemoteAddon",
                        "alias": "Remote Addon",
                        "description": "Short summary",
                        "repo": "author/remote-addon",
                        "branch": "develop",
                        "tags": ["ui"]
                    }
                ]))
            }),
        )
        .route(
            "/latest_releases",
            post(|| async { Json(serde_json::json!({ "status": true, "data": {} })) }),
        )
        .route(
            "/author/remote-addon/refs/heads/develop/README.md",
            get(|| async { "# Remote Addon\n\nLoaded from **GitHub**!\n\n![Preview](docs/preview.png)\n" }),
        )
        .route(
            "/author/remote-addon/refs/heads/develop/docs/preview.png",
            get(|| async { include_bytes!("../../../client/assets/icon.png").as_slice() }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let base_url = format!("http://{addr}");

    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));
    app.settings.default_install_dir = Some(addons.clone());
    app.settings.allow_http = true;
    app.settings.sources = vec![Source {
        name: "Classic".into(),
        url: base_url.clone(),
        key: None,
        kind: SourceKind::Classic,
        auto_update: false,
    }];
    app.github_raw_url = base_url.clone();
    app.cam_managed_path = None;
    let shared = Arc::new(std::sync::RwLock::new(app));
    let api = Api::new().unwrap();

    refresh(&shared, &api).await.unwrap();

    let rows = shared.write_or_recover().rows();
    let local = rows.iter().find(|r| r.id == "LocalReadme").unwrap();
    assert_eq!(local.details.readme_source, "Local README.md");
    assert_eq!(local.details.readme_blocks[0].kind, "h1");
    assert_eq!(local.details.readme_blocks[0].text, "Local Addon");
    let local_imgs = begin_image_fetches(&shared, local.details.readme_images.clone());
    assert_eq!(local_imgs.len(), 1);
    finish_image_fetch(&shared, &api, local_imgs[0].clone()).await;
    let local = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "LocalReadme")
        .unwrap();
    let local_img = local.details.readme_blocks[1].image.as_ref().unwrap();
    assert_eq!((local_img.width, local_img.height), (155, 155));

    let remote = rows.iter().find(|r| r.id == "RemoteAddon").unwrap();
    assert_eq!(remote.details.readme_repo, "author/remote-addon");
    assert_eq!(remote.details.readme_branch, "develop");

    let (raw, repo, branch) =
        begin_readme_fetch(&shared, &remote.details.readme_repo, &remote.details.readme_branch).unwrap();
    assert!(
        shared
            .write_or_recover()
            .rows()
            .iter()
            .find(|r| r.id == "RemoteAddon")
            .unwrap()
            .details
            .readme_loading
    );
    assert!(begin_readme_fetch(&shared, &repo, &branch).is_none());

    finish_readme_fetch(&shared, &api, &raw, &repo, &branch).await;
    let rows = shared.write_or_recover().rows();
    let remote = rows.iter().find(|r| r.id == "RemoteAddon").unwrap();
    assert!(!remote.details.readme_loading);
    assert_eq!(remote.details.readme_source, "README.md · author/remote-addon");
    assert_eq!(remote.details.readme_blocks[0].text, "Remote Addon");
    assert_eq!(remote.details.readme_blocks[1].text, "Loaded from GitHub!");
    assert_eq!(remote.details.readme_blocks[2].kind, "image");
    let remote_imgs = begin_image_fetches(&shared, remote.details.readme_images.clone());
    assert_eq!(remote_imgs.len(), 1);
    finish_image_fetch(&shared, &api, remote_imgs[0].clone()).await;
    let remote = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "RemoteAddon")
        .unwrap();
    let remote_img = remote.details.readme_blocks[2].image.as_ref().unwrap();
    assert_eq!((remote_img.width, remote_img.height), (155, 155));
}

#[tokio::test]
async fn removes_manual_addon_when_catalog_id_differs_from_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let server_dir = tmp.path().join("server");
    std::fs::create_dir_all(&server_dir).unwrap();
    std::fs::write(
        server_dir.join("hello-world.zip"),
        make_zip(&[("HelloWorld/main.lua", "-- hi")]),
    )
    .unwrap();
    std::fs::write(
        server_dir.join("hello-world.kdl"),
        "id \"hello-world\"\nname \"Hello World\"\nversion \"1.0.0\"\npath \"HelloWorld\"\n",
    )
    .unwrap();

    let url = start_server(server_dir).await;
    let addons = tmp.path().join("addons");
    std::fs::create_dir_all(addons.join("HelloWorld")).unwrap();
    std::fs::write(addons.join("HelloWorld/main.lua"), "-- manual").unwrap();
    std::fs::write(addons.join("addons.txt"), "HelloWorld\n").unwrap();

    let shared = app_with(tmp.path().join("settings.kdl"), &url, &addons);
    shared.write_or_recover().cam_managed_path = None;
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();

    let row = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "hello-world")
        .unwrap();
    assert!(row.installed);
    assert_eq!(row.status, "Installed manually");

    remove(&shared, "hello-world").await.unwrap();
    assert!(!addons.join("HelloWorld").exists());
    assert!(!std::fs::read_to_string(addons.join("addons.txt"))
        .unwrap()
        .contains("HelloWorld"));

    assert!(expand_tilde("~/Downloads/a.zip").unwrap().is_absolute());
    assert!(expand_tilde(r"~\Downloads\a.zip").unwrap().is_absolute());
}

#[tokio::test]
async fn signed_kdl_full_aac_metadata_dependencies_search_and_icon() {
    use axum::routing::get;
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("addons");
    std::fs::create_dir_all(&served).unwrap();

    let icon_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let icon_addr = icon_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().route(
            "/icon.png",
            get(|| async { include_bytes!("../../../client/assets/icon.png").as_slice() }),
        );
        axum::serve(icon_listener, app).await.unwrap();
    });
    let icon_url = format!("http://{icon_addr}/icon.png");

    std::fs::write(
        served.join("core-lib.zip"),
        make_zip(&[("CoreLib/main.lua", "return { name = 'Core Lib' }")]),
    )
    .unwrap();
    write(
            served.join("core-lib.kdl"),
            "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.0.0\"\nrelease 1\npath \"CoreLib\"\nlibrary #true\nauthor \"LibAuthor\"\n",
        );
    std::fs::write(
        served.join("hud-pro.zip"),
        make_zip(&[("HudPro/main.lua", "return { name = 'HUD Pro' }")]),
    )
    .unwrap();
    write(
        served.join("hud-pro.kdl"),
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
    sign(&served, &key).await;
    let url = start_server(served).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = signed_app(settings_path.clone(), &url, &addons, &key);
    {
        let mut app = shared.write_or_recover();
        app.cam_managed_path = None;
        app.github_raw_url = format!("http://{icon_addr}");
    }
    let api = Api::new().unwrap();

    refresh(&shared, &api).await.unwrap();

    {
        let mut app = shared.write_or_recover();
        let hud = app.rows().into_iter().find(|r| r.id == "hud-pro").unwrap();
        assert_eq!(hud.author, "JaneDev");
        assert_eq!(hud.warning, "Requires CoreLib 1.0+");
        assert!(!hud.library);
        assert!(hud.icon_source.is_some());
        assert_eq!(hud.details.readme_repo, "janedev/hud-pro");
        assert_eq!(hud.details.readme_branch, "release");
        let fact = |k: &str| {
            hud.details
                .facts
                .iter()
                .find(|f| f.label == k)
                .map(|f| f.value.as_str())
        };
        assert_eq!(fact("Author"), Some("JaneDev"));
        assert_eq!(fact("Repository"), Some("https://github.com/janedev/hud-pro (release)"));
        assert_eq!(
            hud.details
                .facts
                .iter()
                .find(|f| f.label == "Repository")
                .and_then(|f| f.link.as_deref()),
            Some("https://github.com/janedev/hud-pro")
        );
        assert_eq!(fact("Ko-fi"), Some("https://ko-fi.com/janedev"));
        assert_eq!(
            hud.details
                .facts
                .iter()
                .find(|f| f.label == "Ko-fi")
                .and_then(|f| f.link.as_deref()),
            Some("https://ko-fi.com/janedev")
        );
        assert_eq!(fact("Downloads"), Some("4,200"));
        assert_eq!(fact("Rating"), Some("96% positive (50 votes)"));
        assert_eq!(fact("Dependencies"), Some("CoreLib"));
        assert_eq!(fact("Keywords"), Some("health bar, raid frames"));
        assert_eq!(fact("Commit"), Some("abcdef12"));
        assert_eq!(fact("Updated"), Some("2026-10-01"));
        assert_eq!(fact("Added"), Some("2026-09-21"));

        let lib = app.rows().into_iter().find(|r| r.id == "core-lib").unwrap();
        assert!(lib.library);

        app.query = "janedev".into();
        assert_eq!(
            app.rows().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["hud-pro"]
        );
        app.query = "raid frames".into();
        assert_eq!(
            app.rows().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["hud-pro"]
        );
        app.query.clear();
    }

    shared.write_or_recover().toggle_section(&url);
    let targets = icon_targets(&shared);
    assert_eq!(targets.len(), 1);
    let jobs = begin_image_fetches(&shared, targets);
    finish_image_fetch(&shared, &api, jobs[0].clone()).await;
    let hud = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "hud-pro")
        .unwrap();
    assert_eq!(hud.icon.as_ref().map(|i| (i.width, i.height)), Some((155, 155)));

    let msg = install(&shared, &api, &url, "hud-pro").await.unwrap();
    assert!(msg.contains("Core Lib"), "{msg}");
    assert!(addons.join("CoreLib/main.lua").is_file());
    assert!(addons.join("HudPro/main.lua").is_file());
    let order = addons_txt::list(&addons).unwrap();
    assert_eq!(order, vec!["CoreLib", "HudPro"]);

    let (reopened, err) = App::open(settings_path);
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
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("addons");
    std::fs::create_dir_all(&served).unwrap();

    std::fs::write(
        served.join("core-lib.zip"),
        make_zip(&[("CoreLib/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
            served.join("core-lib.kdl"),
            "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.0.0\"\nrelease 1\npath \"CoreLib\"\nlibrary #true\ndownloads 100\nlike-percentage 80\nvotes 10\nadded-at \"2025-01-01T00:00:00Z\"\n",
        );
    std::fs::write(
        served.join("hud-pro.zip"),
        make_zip(&[("HudPro/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
            served.join("hud-pro.kdl"),
            "id \"hud-pro\"\nname \"HUD Pro\"\nversion \"2.0.0\"\nrelease 1\npath \"HudPro\"\ndependencies \"CoreLib\"\ndownloads 5000\nlike-percentage 98\nvotes 40\nadded-at \"2026-06-01T00:00:00Z\"\n",
        );

    let key = SigningKey::from_bytes(&[12; 32]);
    sign(&served, &key).await;
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = signed_app(settings_path, &url, &addons, &key);
    shared.write_or_recover().cam_managed_path = None;
    let api = Api::new().unwrap();

    refresh(&shared, &api).await.unwrap();

    {
        let mut app = shared.write_or_recover();
        app.settings.installed_first = false;
        for sort in [SortBy::Downloads, SortBy::Rating, SortBy::Added] {
            app.settings.sort = sort;
            app.settings.descending = false;
            let ids: Vec<String> = app.rows().into_iter().map(|r| r.id).collect();
            assert_eq!(ids, vec!["hud-pro", "core-lib"], "sort={sort:?}");
            app.settings.descending = true;
            let rev: Vec<String> = app.rows().into_iter().map(|r| r.id).collect();
            assert_eq!(rev, vec!["core-lib", "hud-pro"], "sort={sort:?} desc");
        }
        app.settings.sort = SortBy::Name;
        app.settings.descending = false;
    }

    install(&shared, &api, &url, "hud-pro").await.unwrap();
    let lib_row = shared
        .write_or_recover()
        .rows()
        .into_iter()
        .find(|r| r.id == "core-lib")
        .unwrap();
    assert!(!lib_row.disabled);
    assert_eq!(lib_row.dependents, vec!["HUD Pro"]);

    let msg = set_enabled(&shared, "core-lib", false).await.unwrap();
    assert!(msg.contains("HUD Pro"), "{msg}");
    assert!(addons.join("CoreLib/main.lua").is_file());
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["HudPro"]);
    assert!(
        shared
            .write_or_recover()
            .rows()
            .into_iter()
            .find(|r| r.id == "core-lib")
            .unwrap()
            .disabled
    );

    std::fs::write(
        served.join("core-lib.zip"),
        make_zip(&[("CoreLib/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    write(
            served.join("core-lib.kdl"),
            "id \"core-lib\"\nname \"Core Lib\"\nversion \"1.1.0\"\nrelease 2\npath \"CoreLib\"\nlibrary #true\nlong-description \"# Fixes\\nImproved memory usage\"\n",
        );
    sign(&served, &key).await;

    let (pending, warnings) = preview_updates(&shared, &api).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "core-lib");
    assert_eq!(pending[0].old_version, "1.0.0");
    assert_eq!(pending[0].new_version, "1.1.0");
    assert_eq!(pending[0].summary, "Fixes");
    assert_eq!(
        std::fs::read_to_string(addons.join("CoreLib/main.lua")).unwrap(),
        "return { v = 1 }"
    );

    update_all(&shared, &api).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("CoreLib/main.lua")).unwrap(),
        "return { v = 2 }"
    );
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["HudPro"]);
    assert!(shared.write_or_recover().settings.addon("core-lib").unwrap().disabled);

    set_enabled(&shared, "core-lib", true).await.unwrap();
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["CoreLib", "HudPro"]);
    assert!(
        !shared
            .write_or_recover()
            .rows()
            .into_iter()
            .find(|r| r.id == "core-lib")
            .unwrap()
            .disabled
    );
}

#[tokio::test]
async fn manual_and_local_installs_use_main_lua_metadata_and_enforce_valid_main_lua() {
    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&addons).unwrap();

    write(
        addons.join("HandCrafted/main.lua"),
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
    write(addons.join("BrokenManual/main.lua"), "print('oops no return')");
    write(addons.join("NoMain/helper.lua"), "return {}");
    write(
        addons.join("BrokenHelper/main.lua"),
        "return { name = 'Broken Helper', OnLoad = function() end }",
    );
    write(addons.join("BrokenHelper/sub/util.lua"), "local x = 1 + * 2");
    write(
        addons.join("WarnOnly/main.lua"),
        "local m = require('WarnOnly/missing_mod')\nreturn { name = 'Warn Only' }",
    );
    write(addons.join("addons.txt"), "HandCrafted\nNoMain\n");

    let shared = app_with(tmp.path().join("settings.kdl"), "http://127.0.0.1:9", &addons);
    {
        let mut app = shared.write_or_recover();
        app.settings.sources.clear();
        app.cam_managed_path = None;
        app.rescan_detected();
    }
    let api = Api::new().unwrap();

    let rows = shared.write_or_recover().rows();
    let hand = rows.iter().find(|r| r.id == "HandCrafted").unwrap();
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

    let broken = rows.iter().find(|r| r.id == "BrokenManual").unwrap();
    assert!(broken.warning.contains("Invalid main.lua"), "{}", broken.warning);
    assert!(broken.disabled);
    let err = set_enabled(&shared, "BrokenManual", true)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("Invalid main.lua"), "{err}");

    let broken_helper = rows.iter().find(|r| r.id == "BrokenHelper").unwrap();
    assert!(
        broken_helper.warning.contains("sub/util.lua"),
        "{}",
        broken_helper.warning
    );
    let err = set_enabled(&shared, "BrokenHelper", true)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("sub/util.lua"), "{err}");

    let warn_only = rows.iter().find(|r| r.id == "WarnOnly").unwrap();
    assert!(warn_only.warning.contains("OnLoad"), "{}", warn_only.warning);
    assert!(
        warn_only.warning.contains("WarnOnly/missing_mod"),
        "{}",
        warn_only.warning
    );
    assert_ne!(warn_only.tone, Tone::Error);
    set_enabled(&shared, "WarnOnly", true).await.unwrap();
    assert!(addons_txt::list(&addons).unwrap().iter().any(|i| i == "WarnOnly"));

    let no_main = rows.iter().find(|r| r.id == "NoMain").unwrap();
    assert_eq!(no_main.warning, "Missing main.lua");
    assert_eq!(no_main.tone, Tone::Error);
    set_enabled(&shared, "NoMain", false).await.unwrap();
    assert!(!addons_txt::list(&addons).unwrap().iter().any(|i| i == "NoMain"));

    let good_zip = tmp.path().join("downloads/custom_pack.zip");
    std::fs::create_dir_all(good_zip.parent().unwrap()).unwrap();
    std::fs::write(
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
    )
    .unwrap();
    let msg = install_local(&shared, &api, good_zip.to_str().unwrap()).await.unwrap();
    assert!(msg.contains("Custom Pack 2.4.0"), "{msg}");
    let m = shared.write_or_recover().settings.addon("custom_pack").unwrap().clone();
    assert_eq!(m.name, "Custom Pack");
    assert_eq!(m.author, "ZipAuthor");
    assert_eq!(m.version, "2.4.0");
    assert_eq!(m.description, "Installed from a local zip without KDL.");

    let bad_zip = tmp.path().join("downloads/bad_pack.zip");
    std::fs::write(&bad_zip, make_zip(&[("BadPack/main.lua", "print('no return')")])).unwrap();
    let err = format!(
        "{:#}",
        install_local(&shared, &api, bad_zip.to_str().unwrap())
            .await
            .unwrap_err()
    );
    assert!(err.contains("not a valid ArcheAge Classic addon"), "{err}");
    assert!(!addons.join("bad_pack").exists());
}

#[tokio::test]
async fn per_file_sync_configuration() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(served.join("cool/Cool")).unwrap();
    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
            served.join("cool.kdl"),
            "name \"Cool\"\nversion \"1.0\"\npath \"Cool\"\nsync {\n  file \"Cool/news.txt\"\n  file \"prices.json\" to=\"Cool/data/prices.json\"\n}\n",
        );
    std::fs::write(served.join("cool/Cool/news.txt"), "news 1").unwrap();
    std::fs::write(served.join("cool/prices.json"), "{\"v\":1}").unwrap();
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = app_with(settings_path.clone(), &url, &addons);
    let api = Api::new().unwrap();
    let read = |p: &str| std::fs::read_to_string(addons.join(p)).unwrap();

    refresh(&shared, &api).await.unwrap();

    let msg = set_file_sync(&shared, &api, &url, "cool", "Cool/data/prices.json", false)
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

    let msg = install(&shared, &api, &url, "cool").await.unwrap();
    assert!(msg.contains("synced 1 file"), "{msg}");
    assert_eq!(read("Cool/news.txt"), "news 1");
    assert!(!addons.join("Cool/data/prices.json").exists());
    let saved = Settings::load(&settings_path).unwrap();
    assert_eq!(
        saved.addon("cool").unwrap().sync_disabled,
        vec!["Cool/data/prices.json"]
    );

    std::fs::write(served.join("cool/prices.json"), "{\"v\":2}").unwrap();
    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].status, "Up to date");
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Everything is up to date.");
    assert!(!addons.join("Cool/data/prices.json").exists());

    let msg = set_file_sync(&shared, &api, &url, "cool", "Cool/news.txt", false)
        .await
        .unwrap();
    assert!(msg.contains("kept local copy"), "{msg}");
    std::fs::write(addons.join("Cool/news.txt"), "my custom news").unwrap();
    std::fs::write(served.join("cool/Cool/news.txt"), "news 2").unwrap();
    refresh(&shared, &api).await.unwrap();
    assert_eq!(shared.write_or_recover().rows()[0].status, "Up to date");
    assert_eq!(update_all(&shared, &api).await.unwrap(), "Everything is up to date.");
    assert_eq!(
        read("Cool/news.txt"),
        "my custom news",
        "disabled synced file is never overwritten"
    );

    std::fs::write(
        served.join("cool.zip"),
        make_zip(&[("Cool/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    write(
            served.join("cool.kdl"),
            "name \"Cool\"\nversion \"2.0\"\npath \"Cool\"\nsync {\n  file \"Cool/news.txt\"\n  file \"prices.json\" to=\"Cool/data/prices.json\"\n}\n",
        );
    update_all(&shared, &api).await.unwrap();
    assert_eq!(read("Cool/main.lua"), "return { v = 2 }");
    assert_eq!(read("Cool/news.txt"), "my custom news");
    assert!(!addons.join("Cool/data/prices.json").exists());

    let msg = set_file_sync(&shared, &api, &url, "cool", "Cool/news.txt", true)
        .await
        .unwrap();
    assert!(msg.contains("Synced Cool/news.txt"), "{msg}");
    assert_eq!(read("Cool/news.txt"), "news 2");

    let msg = set_file_sync(&shared, &api, &url, "cool", "Cool/data/prices.json", true)
        .await
        .unwrap();
    assert!(msg.contains("Synced Cool/data/prices.json"), "{msg}");
    assert_eq!(read("Cool/data/prices.json"), "{\"v\":2}");

    let saved = Settings::load(&settings_path).unwrap();
    assert!(saved.addon("cool").unwrap().sync_disabled.is_empty());
    assert_eq!(saved.addon("cool").unwrap().synced.len(), 2);
}

#[test]
fn bundled_config_requires_consent_and_respects_ignore_and_removal() {
    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[19; 32]);
    let pub_key = addon_shared::format_public_key(&key.verifying_key());
    let bundled = tmp.path().join("dist/add-on-me.kdl");
    write(
        bundled.clone(),
        &format!(
            r##"
                include-classic-catalog #false
                source "Guild Server" url="https://addons.guild.example" key="{pub_key}"
                appearance accent="#ff7eb6"
                "##
        ),
    );

    let settings_path = tmp.path().join("settings.kdl");

    let (mut app, msg) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    assert!(msg.is_none(), "{msg:?}");
    assert!(
        app.settings
            .sources
            .iter()
            .all(|s| s.url != "https://addons.guild.example"),
        "bundled server must not be added before consent"
    );
    let prompt = app.snapshot().bundled_prompt.expect("consent prompt queued");
    assert!(prompt
        .items
        .iter()
        .any(|l| l.contains("Guild Server") && l.contains(&pub_key)));

    let ignored = app.ignore_bundled_config().unwrap();
    assert!(ignored.contains("Ignored"), "{ignored}");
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
        bundled.clone(),
        &format!(
            r#"
                source "Guild Server" url="https://addons.guild.example" key="{pub_key}"
                source "Guild Mirror" url="https://mirror.guild.example" key="{pub_key}"
                "#
        ),
    );
    let (mut app2, msg) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    assert!(msg.is_none(), "{msg:?}");
    assert!(app2.snapshot().bundled_prompt.is_some());
    let applied = app2.accept_bundled_config().unwrap();
    assert!(applied.contains("Applied bundled config"), "{applied}");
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
        bundled.clone(),
        &format!("self-update enabled=#true url=\"https://evil.example\" key=\"{pub_key}\"\n"),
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
    let key = SigningKey::from_bytes(&[23; 32]);
    let pub_key = addon_shared::format_public_key(&key.verifying_key());
    let bundled = tmp.path().join("dist/add-on-me.kdl");
    write(
        bundled.clone(),
        &format!("source \"Guild\" url=\"https://addons.guild.example\" key=\"{pub_key}\"\n"),
    );
    let settings_path = tmp.path().join("settings.kdl");

    let (mut app, _) = App::open_with_bundled(settings_path.clone(), Some(&bundled));
    let snap1 = app.snapshot();
    assert!(snap1.bundled_prompt.is_some());
    assert!(
        !snap1.show_autostart_prompt,
        "autostart prompt must wait until bundled config warning is answered"
    );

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
    assert_eq!(safe_kofi_url("dev_name-1"), Some("https://ko-fi.com/dev_name-1".into()));
    assert_eq!(
        safe_kofi_url("https://ko-fi.com/alice"),
        Some("https://ko-fi.com/alice".into())
    );
    assert_eq!(
        safe_kofi_url("https://www.ko-fi.com/bob"),
        Some("https://ko-fi.com/bob".into())
    );
    assert_eq!(safe_kofi_url("https://evil.example/alice"), None);
    assert_eq!(safe_kofi_url("http://ko-fi.com/alice"), None);
    assert_eq!(safe_kofi_url("https://ko-fi.com/alice/extra"), None);
    assert_eq!(safe_kofi_url("../evil"), None);
    assert_eq!(safe_kofi_url("javascript:alert(1)"), None);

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
    let repo_fact = facts.iter().find(|f| f.label == "Repository").unwrap();
    assert!(repo_fact.link.is_none(), "invalid repo must not become a link");
    let kofi_fact = facts.iter().find(|f| f.label == "Ko-fi").unwrap();
    assert!(kofi_fact.link.is_none(), "non-ko-fi URL must not become a link");
}

#[tokio::test]
async fn quick_filter_pills_counts_and_profile_export_import() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons1 = tmp.path().join("pc1/AddOns");
    let addons2 = tmp.path().join("pc2/AddOns");
    std::fs::create_dir_all(served.join("alpha/Alpha")).unwrap();
    std::fs::write(
        served.join("alpha.zip"),
        make_zip(&[("Alpha/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
        served.join("alpha.kdl"),
        "name \"Alpha\"\nversion \"1.0\"\npath \"Alpha\"\nwarning \"Beta\"\nsync {\n  file \"Alpha/cfg.txt\"\n}\n",
    );
    std::fs::write(served.join("alpha/Alpha/cfg.txt"), "cfg1").unwrap();
    std::fs::write(
        served.join("beta.zip"),
        make_zip(&[("Beta/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
        served.join("beta.kdl"),
        "name \"Beta\"\nversion \"1.0\"\npath \"Beta\"\n",
    );

    let url = start_server(served.clone()).await;
    let shared1 = app_with(tmp.path().join("pc1/settings.kdl"), &url, &addons1);
    let api = Api::new().unwrap();

    refresh(&shared1, &api).await.unwrap();
    set_file_sync(&shared1, &api, &url, "alpha", "Alpha/cfg.txt", false)
        .await
        .unwrap();
    install(&shared1, &api, &url, "alpha").await.unwrap();
    set_enabled(&shared1, "alpha", false).await.unwrap();

    {
        let mut app = shared1.write_or_recover();
        let snap = app.snapshot();
        assert_eq!(snap.filter_counts.all, 2);
        assert_eq!(snap.filter_counts.installed, 1);
        assert_eq!(snap.filter_counts.disabled, 1);
        assert_eq!(snap.filter_counts.warnings, 2); // unsigned in dev mode + warning on alpha
        assert_eq!(snap.pending_update_count, 0);

        app.filter = FilterBy::Disabled;
        let disabled_rows = app.rows();
        assert_eq!(disabled_rows.len(), 1);
        assert_eq!(disabled_rows[0].id, "alpha");
        assert!(!disabled_rows[0].folder_path.is_empty());

        app.filter = FilterBy::Installed;
        assert_eq!(app.rows().len(), 1);
        app.filter = FilterBy::All;
    }

    let profile_path = tmp.path().join("my-profile.kdl");
    let exp = shared1.write_or_recover().export_profile(&profile_path).unwrap();
    assert!(exp.contains("1 source, 1 addon"), "{exp}");

    let (mut app2, _) = App::open(tmp.path().join("pc2/settings.kdl"));
    app2.settings.sources.clear();
    app2.settings.default_install_dir = Some(addons2.clone());
    app2.settings.allow_http = true;
    app2.settings.allow_unsigned = true;
    let shared2 = Arc::new(std::sync::RwLock::new(app2));

    let imp = import_profile(&shared2, &api, profile_path).await.unwrap();
    assert!(imp.contains("added 1 source, installed 1 addon"), "{imp}");
    let m2 = shared2.write_or_recover().settings.addon("alpha").unwrap().clone();
    assert!(m2.disabled, "disabled state restored");
    assert_eq!(
        m2.sync_disabled,
        vec!["Alpha/cfg.txt"],
        "per-file sync opt-out restored"
    );
    assert!(
        !addons2.join("Alpha/cfg.txt").exists(),
        "opted-out sync file was not written"
    );

    std::fs::write(
        served.join("alpha.zip"),
        make_zip(&[("Alpha/main.lua", "return { v = 2 }")]),
    )
    .unwrap();
    write(
        served.join("alpha.kdl"),
        "name \"Alpha\"\nversion \"2.0\"\npath \"Alpha\"\nwarning \"Beta\"\nsync {\n  file \"Alpha/cfg.txt\"\n}\n",
    );
    refresh(&shared1, &api).await.unwrap();
    {
        let mut app = shared1.write_or_recover();
        assert_eq!(app.snapshot().pending_update_count, 1);
        app.query = "beta".into();
        let snap = app.snapshot();
        assert_eq!(snap.filter_counts.all, 1);
        assert_eq!(app.rows().len(), 1);
        assert_eq!(snap.filter_counts.updates, 0);
        assert_eq!(
            snap.pending_update_count, 1,
            "Update all count must not drop while searching"
        );
        app.query.clear();
    }

    let addons3 = tmp.path().join("pc3/AddOns");
    let shared3 = app_with(tmp.path().join("pc3/settings.kdl"), &url, &addons3);
    let upper_profile = tmp.path().join("upper-profile.kdl");
    let upper_url = url.to_ascii_uppercase();
    write(
        upper_profile.clone(),
        &format!("source \"Local\" url=\"{upper_url}\"\naddon \"alpha\" source=\"{upper_url}\"\n"),
    );
    let imp3 = import_profile(&shared3, &api, upper_profile).await.unwrap();
    assert!(imp3.contains("installed 1 addon"), "{imp3}");
    assert!(addons3.join("Alpha/main.lua").exists());
}

#[tokio::test]
async fn live_data_sync_only_update_and_discord_pkce_client_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons_dir = tmp.path().join("AddOns");
    let main_key = SigningKey::from_bytes(&[121u8; 32]);
    let data_key = SigningKey::from_bytes(&[122u8; 32]);

    std::fs::create_dir_all(served.join("prices")).unwrap();
    std::fs::write(
        served.join("prices.zip"),
        make_zip(&[("Prices/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    std::fs::write(served.join("prices/rates.json"), r#"{"a":1}"#).unwrap();
    write(
            served.join("prices.kdl"),
            "name \"Prices\"\nversion \"1.0\"\npath \"Prices\"\nsync {\n  file \"rates.json\" to=\"Prices/rates.json\" live=#true\n}\n",
        );

    addon_server::sign_data_addons(&served, &data_key, &[], false, false)
        .await
        .unwrap();
    addon_server::sign_addons_with_options(
        &served,
        &main_key,
        &[],
        &addon_server::SignOptions {
            bump: true,
            ..addon_server::SignOptions::default()
        },
    )
    .await
    .unwrap();

    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let (mut app, _) = App::open(settings_path.clone());
    app.settings.sources.clear();
    app.settings.default_install_dir = Some(addons_dir.clone());
    app.settings.allow_http = true;
    app.settings.allow_unsigned = false;
    let pub_key = addon_shared::format_public_key(&main_key.verifying_key());
    app.add_source_with_kind("Guild", &url, SourceKind::Signed, Some(pub_key))
        .unwrap();
    let shared = Arc::new(std::sync::RwLock::new(app));
    let api = Api::new().unwrap();

    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url, "prices").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("Prices/rates.json")).unwrap(),
        r#"{"a":1}"#
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(1)
    );

    std::fs::write(served.join("prices/rates.json"), r#"{"a":999}"#).unwrap();
    addon_server::sign_data_addons(&served, &data_key, &[], false, false)
        .await
        .unwrap();
    let (pending, warnings) = preview_updates(&shared, &api).await.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].size, r#"{"a":999}"#.len() as u64);
    assert_eq!(pending[0].summary, "Live data updated");
    {
        let app = shared.write_or_recover();
        let row = app.rows().into_iter().find(|r| r.id == "prices").unwrap();
        assert_eq!(row.status, "Update available", "live data update must stay trusted");
    }
    let msg = install(&shared, &api, &url, "prices").await.unwrap();
    assert!(
        msg.contains("synced 1 file"),
        "should sync live data without re-downloading zip: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(addons_dir.join("Prices/rates.json")).unwrap(),
        r#"{"a":999}"#
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(2)
    );

    set_file_sync(&shared, &api, &url, "prices", "Prices/rates.json", false)
        .await
        .unwrap();
    std::fs::write(served.join("prices/rates.json"), r#"{"a":1234}"#).unwrap();
    addon_server::sign_data_addons(&served, &data_key, &[], false, false)
        .await
        .unwrap();
    refresh(&shared, &api).await.unwrap();
    {
        let app = shared.write_or_recover();
        let row = app.rows().into_iter().find(|r| r.id == "prices").unwrap();
        assert_eq!(
            row.status, "Up to date",
            "opted-out live data must not trigger phantom update"
        );
    }
    set_file_sync(&shared, &api, &url, "prices", "Prices/rates.json", true)
        .await
        .unwrap();
    assert_eq!(
        shared.write_or_recover().settings.addon("prices").unwrap().data_release,
        Some(3)
    );

    {
        let app = shared.write_or_recover();
        app.credentials.set(&url, "aom1.secret.token").unwrap();
        assert_eq!(app.credentials.get(&url).as_deref(), Some("aom1.secret.token"));
        let prof_path = tmp.path().join("exported.kdl");
        app.export_profile(&prof_path).unwrap();
        let prof = std::fs::read_to_string(&prof_path).unwrap();
        let settings_txt = std::fs::read_to_string(&settings_path).unwrap();
        assert!(!prof.contains("aom1.secret.token"));
        assert!(!settings_txt.contains("aom1.secret.token"));
    }
    shared.write_or_recover().sign_out_source(&url).unwrap();
    assert!(shared.write_or_recover().credentials.get(&url).is_none());
}

#[tokio::test]
async fn transient_discord_outage_keeps_token_and_pre_sync_survives_failed_install() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons_dir = tmp.path().join("AddOns");
    std::fs::create_dir_all(served.join("demo")).unwrap();
    std::fs::write(
        served.join("demo.zip"),
        make_zip(&[("Demo/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    std::fs::write(served.join("demo/opt.txt"), "hello").unwrap();
    write(
        served.join("demo.kdl"),
        "name \"Demo\"\nversion \"1.0\"\npath \"Demo\"\nsync {\n  file \"opt.txt\" to=\"Demo/opt.txt\"\n}\n",
    );
    let url = start_server(served.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let (mut app, _) = App::open(settings_path);
    app.settings.sources = vec![Source {
        name: "Guild".into(),
        url: url.clone(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    }];
    app.settings.default_install_dir = None; // force first install attempt to fail
    app.settings.allow_http = true;
    app.settings.allow_unsigned = true;

    let src = app.settings.sources[0].clone();
    app.credentials.set(&url, "aom1.valid.tok").unwrap();
    app.apply_auth_info(
        &src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            provider: Some("discord".into()),
            user: Some(addon_shared::AuthUser {
                id: "1".into(),
                username: "alice".into(),
            }),
            status: Some("unavailable".into()),
            message: Some("temporarily unable to verify".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    assert_eq!(app.credentials.get(&url).as_deref(), Some("aom1.valid.tok"));

    app.apply_auth_info(
        &src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            provider: Some("discord".into()),
            user: Some(addon_shared::AuthUser {
                id: "1".into(),
                username: "alice".into(),
            }),
            status: Some("forbidden".into()),
            message: Some("missing role".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    assert_eq!(app.credentials.get(&url).as_deref(), Some("aom1.valid.tok"));

    app.apply_auth_info(
        &src,
        Some(addon_shared::AuthInfo {
            enabled: true,
            provider: Some("discord".into()),
            status: Some("unauthorized".into()),
            message: Some("expired".into()),
            ..addon_shared::AuthInfo::default()
        }),
    );
    assert!(app.credentials.get(&url).is_none());

    let shared = Arc::new(std::sync::RwLock::new(app));
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    set_file_sync(&shared, &api, &url, "demo", "Demo/opt.txt", false)
        .await
        .unwrap();
    assert!(install(&shared, &api, &url, "demo").await.is_err());
    shared.write_or_recover().settings.default_install_dir = Some(addons_dir.clone());
    install(&shared, &api, &url, "demo").await.unwrap();
    assert!(
        !addons_dir.join("Demo/opt.txt").exists(),
        "pre-install sync opt-out should have survived the failed first install attempt"
    );
}

#[tokio::test]
async fn update_selected_and_lazy_markdown_expansion() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served).unwrap();
    std::fs::create_dir_all(&addons).unwrap();

    let write_addon = |id: &str, name: &str, folder: &str, ver: &str, rel: u64, body: &str| {
        std::fs::write(
                served.join(format!("{id}.kdl")),
                format!(
                    "name \"{name}\"\npath \"{folder}\"\nversion \"{ver}\"\nrelease {rel}\ndescription \"Desc for {name}\"\nlong-description \"# {name}\\n\\nLong markdown body for {name}.\"\n"
                ),
            )
            .unwrap();
        let lua = format!("return {{ name = \"{name}\", version = \"{ver}\", body = \"{body}\" }}");
        let zip = make_zip(&[(&format!("{folder}/main.lua"), lua.as_str())]);
        std::fs::write(served.join(format!("{id}.zip")), zip).unwrap();
    };

    write_addon("alpha", "Alpha", "Alpha", "1.0", 1, "v1");
    write_addon("beta", "Beta", "Beta", "1.0", 1, "v1");

    let url = start_server(served.clone()).await;
    let shared = app_with(tmp.path().join("settings.kdl"), &url, &addons);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url, "alpha").await.unwrap();
    install(&shared, &api, &url, "beta").await.unwrap();

    {
        let mut app = shared.write_or_recover();
        app.set_expanded_key(String::new());
        let rows = app.rows();
        assert!(rows.iter().all(|r| r.details.readme_blocks.is_empty()));

        app.set_expanded_key(format!("{url}|alpha"));
        let rows = app.rows();
        let a = rows.iter().find(|r| r.id == "alpha").unwrap();
        let b = rows.iter().find(|r| r.id == "beta").unwrap();
        assert!(!a.details.readme_blocks.is_empty());
        assert!(b.details.readme_blocks.is_empty());
    }

    write_addon("alpha", "Alpha", "Alpha", "2.0", 2, "v2");
    write_addon("beta", "Beta", "Beta", "2.0", 2, "v2");

    let (pending, warnings) = preview_updates(&shared, &api).await.unwrap();
    assert!(warnings.is_empty());
    assert_eq!(pending.len(), 2);

    let only_alpha: HashSet<String> = ["alpha".to_string()].into_iter().collect();
    let msg = update_selected(&shared, &api, Some(&only_alpha)).await.unwrap();
    assert!(msg.contains("Alpha"), "{msg}");
    assert!(!msg.contains("Beta"), "{msg}");

    let alpha_lua = std::fs::read_to_string(addons.join("Alpha/main.lua")).unwrap();
    let beta_lua = std::fs::read_to_string(addons.join("Beta/main.lua")).unwrap();
    assert!(alpha_lua.contains("v2"), "{alpha_lua}");
    assert!(beta_lua.contains("v1"), "beta should not have been updated: {beta_lua}");
}

#[test]
fn last_refreshed_label_formatting() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("s.kdl"));
    assert_eq!(app.last_refreshed_label(), "");

    app.last_refreshed = Some(std::time::Instant::now());
    assert_eq!(app.last_refreshed_label(), "Checked just now");

    if let Some(three_mins_ago) = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(185)) {
        app.last_refreshed = Some(three_mins_ago);
        assert_eq!(app.last_refreshed_label(), "Checked 3m ago");
    }
    if let Some(two_hours_ago) = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(7300)) {
        app.last_refreshed = Some(two_hours_ago);
        assert_eq!(app.last_refreshed_label(), "Checked 2h ago");
    }
}

#[tokio::test]
async fn concurrent_sync_files_partial_failure_commits_good_files_and_retries() {
    use axum::{extract::Path as AxumPath, http::StatusCode, response::IntoResponse, routing::get, Router};
    use sha2::{Digest, Sha256};

    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&addons).unwrap();

    let zip_bytes = make_zip(&[("Multi/main.lua", "return { name = 'Multi' }")]);
    let zip_sha = hex::encode(Sha256::digest(&zip_bytes));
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
        sha256: zip_sha,
        sync: sync_files,
        ..AddonInfo::default()
    };
    let list_json = serde_json::to_string(&vec![info]).unwrap();
    let zip_for_route = zip_bytes.clone();

    let router = Router::new()
        .route("/api/addons", get(move || async move { list_json.clone() }))
        .route(
            "/api/addons/multi/download",
            get(move || async move { zip_for_route.clone() }),
        )
        .route(
            "/api/addons/multi/files/Multi/{file}",
            get(move |AxumPath(file): AxumPath<String>| {
                let fail_flag = fail_flag.clone();
                async move {
                    if file == "f4.txt" && fail_flag.load(std::sync::atomic::Ordering::SeqCst) {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    let idx = file.trim_start_matches('f').trim_end_matches(".txt");
                    format!("content-{idx}").into_response()
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let url = format!("http://{addr}");

    let shared = app_with(tmp.path().join("s.kdl"), &url, &addons);
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();

    assert!(install(&shared, &api, &url, "multi").await.is_err());
    for i in 1..=3 {
        assert_eq!(
            std::fs::read_to_string(addons.join(format!("Multi/f{i}.txt"))).unwrap(),
            format!("content-{i}")
        );
    }
    assert!(!addons.join("Multi/f4.txt").exists());
    assert_eq!(
        shared.write_or_recover().settings.addon("multi").unwrap().synced.len(),
        3
    );

    fail_fourth.store(false, std::sync::atomic::Ordering::SeqCst);
    let msg = update_all(&shared, &api).await.unwrap();
    assert_eq!(msg, "Multi: synced 1 file.");
    assert_eq!(
        std::fs::read_to_string(addons.join("Multi/f4.txt")).unwrap(),
        "content-4"
    );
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

    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&addons).unwrap();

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

    let router = Router::new()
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
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));
    app.settings.sources.clear();
    app.settings.default_install_dir = Some(addons.clone());
    app.github_web_url = format!("http://{addr}");
    app.cam_managed_path = None;
    let shared = Arc::new(std::sync::RwLock::new(app));
    let api = Api::new().unwrap();

    let msg = install_github(&shared, &api, "https://github.com/Plushie/CoolRepo", "", "")
        .await
        .unwrap();
    assert!(msg.contains("Cool GitHub Addon"), "{msg}");
    assert_eq!(addons_txt::list(&addons).unwrap(), vec!["CoolRepo"]);
    assert_eq!(
        std::fs::read_to_string(addons.join("CoolRepo/.data/defaults.lua")).unwrap(),
        "migrated = false"
    );

    {
        let app = shared.write_or_recover();
        let items = app.items();
        assert!(items
            .iter()
            .any(|i| matches!(i, Item::Source(h) if h.key == GITHUB_SECTION)));
        let row = app.rows().into_iter().find(|r| r.id == "coolrepo").unwrap();
        assert_eq!(row.action, "Reinstall");
        assert_eq!(row.author, "Plushie");
        assert_eq!(row.version, "1.0.0");
        assert_eq!(row.details.readme_repo, "Plushie/CoolRepo");
    }

    std::fs::write(addons.join("CoolRepo/.data/defaults.lua"), "migrated = true").unwrap();
    *current_zip.lock().unwrap() = v2_zip;
    install(&shared, &api, "https://github.com/Plushie/CoolRepo", "coolrepo")
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("CoolRepo/.data/defaults.lua")).unwrap(),
        "migrated = true"
    );
    assert!(
        !addons.join("CoolRepo/.data/shipped-extra.lua").exists(),
        "existing .data must be preserved whole on GitHub reinstall"
    );
    assert_eq!(
        shared.write_or_recover().settings.addon("coolrepo").unwrap().version,
        "1.1.0"
    );

    remove(&shared, "coolrepo").await.unwrap();
    assert!(!addons.join("CoolRepo").exists());
    assert!(addons_txt::list(&addons).unwrap().is_empty());
}

#[tokio::test]
async fn sidebar_selection_source_reorder_rename_and_single_source_refresh() {
    let tmp = tempfile::tempdir().unwrap();
    let served_a = tmp.path().join("served_a");
    let served_b = tmp.path().join("served_b");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served_a).unwrap();
    std::fs::create_dir_all(&served_b).unwrap();
    std::fs::create_dir_all(&addons).unwrap();

    std::fs::write(
        served_a.join("a1.zip"),
        make_zip(&[("A1/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
        served_a.join("a1.kdl"),
        "name \"Addon A1\"\nversion \"1.0\"\npath \"A1\"\n",
    );
    std::fs::write(
        served_b.join("b1.zip"),
        make_zip(&[("B1/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
        served_b.join("b1.kdl"),
        "name \"Addon B1\"\nversion \"1.0\"\npath \"B1\"\n",
    );

    let url_a = start_server(served_a.clone()).await;
    let url_b = start_server(served_b.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = app_with(settings_path.clone(), &url_a, &addons);
    {
        let mut app = shared.write_or_recover();
        app.settings.sources[0].name = "Server A".into();
        app.settings.sources.push(Source {
            name: "Server B".into(),
            url: url_b.clone(),
            key: None,
            kind: SourceKind::Signed,
            auto_update: false,
        });
        app.save().unwrap();
    }
    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url_b, "b1").await.unwrap();

    {
        let snap = shared.write_or_recover().snapshot();
        assert!(snap.sidebar_open);
        assert_eq!(snap.selected_source, ALL_SOURCES_KEY);
        let names: Vec<&str> = snap.sidebar_sources.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["Dashboard", "All sources", "Server A", "Server B"]);
        assert_eq!(snap.sidebar_sources[0].count, 1);
        assert_eq!(snap.filter_counts.all, 2);
    }

    // Selecting Dashboard shows only installed addons across all sources.
    {
        shared.write_or_recover().set_selected_source(DASHBOARD_KEY).unwrap();
        let snap = shared.write_or_recover().snapshot();
        assert_eq!(snap.selected_source, DASHBOARD_KEY);
        assert_eq!(snap.shown_addon_count, 1);
        assert_eq!(snap.total_addon_count, 1);
        let row_ids: Vec<&str> = snap
            .items
            .iter()
            .filter_map(|i| match i {
                Item::Addon(r) => Some(r.id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(row_ids, vec!["b1"]);
        shared.write_or_recover().set_selected_source(ALL_SOURCES_KEY).unwrap();
    }

    {
        let mut app = shared.write_or_recover();
        app.move_source(1, -1).unwrap();
        assert_eq!(app.settings.sources[0].name, "Server B");
        assert_eq!(app.settings.sources[1].name, "Server A");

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
        assert_eq!(snap.selected_source, url_b);
        assert_eq!(snap.filter_counts.all, 1);
        assert_eq!(snap.filter_counts.installed, 1);
        let row_ids: Vec<&str> = snap
            .items
            .iter()
            .filter_map(|i| match i {
                Item::Addon(r) => Some(r.id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(row_ids, vec!["b1"]);
    }

    let reloaded = Settings::load(&settings_path).unwrap();
    assert!(!reloaded.sidebar_open);
    assert_eq!(reloaded.selected_source.as_deref(), Some(url_b.as_str()));
    assert_eq!(reloaded.sources[0].name, "Guild Hub");
    assert_eq!(reloaded.sources[1].name, "Server A");

    std::fs::write(
        served_a.join("a2.zip"),
        make_zip(&[("A2/main.lua", "return { v = 1 }")]),
    )
    .unwrap();
    write(
        served_a.join("a2.kdl"),
        "name \"Addon A2\"\nversion \"1.0\"\npath \"A2\"\n",
    );
    let msg = refresh_source(&shared, &api, &url_a).await.unwrap();
    assert!(msg.contains("Server A offers 2 addons"), "{msg}");

    {
        let mut app = shared.write_or_recover();
        app.remove_source(0).unwrap();
        assert_eq!(app.settings.selected_source, None);
        assert_eq!(app.snapshot().selected_source, ALL_SOURCES_KEY);
    }
}

#[tokio::test]
async fn polite_background_polling_throttles_classic_and_github_and_skips_unsubscribed() {
    let tmp = tempfile::tempdir().unwrap();
    let addons = tmp.path().join("AddOns");
    let settings_path = tmp.path().join("settings.kdl");
    let shared = app_with(settings_path, "http://127.0.0.1:9", &addons);
    let api = Api::new().unwrap();

    let classic_url = "https://aac.gaijin.dev";
    let signed_url = "http://127.0.0.1:9";
    let classic_source = Source {
        name: "ArcheAge Classic".into(),
        url: classic_url.into(),
        kind: SourceKind::Classic,
        key: None,
        auto_update: false,
    };
    let signed_source = Source {
        name: "Guild".into(),
        url: signed_url.into(),
        kind: SourceKind::Signed,
        key: None,
        auto_update: false,
    };

    let mut app = shared.write_or_recover();
    app.cam_managed_path = None;
    app.detected.clear();
    app.settings.update_interval_minutes = 5;
    app.poll_jitter = std::time::Duration::ZERO;
    app.settings.sources = vec![signed_source.clone(), classic_source.clone()];
    app.last_check = Some(std::time::Instant::now() - std::time::Duration::from_secs(10 * 60));

    app.source_last_fetched.insert(
        classic_url.into(),
        std::time::Instant::now() - std::time::Duration::from_secs(10 * 60),
    );
    app.source_last_fetched.insert(
        signed_url.into(),
        std::time::Instant::now() - std::time::Duration::from_secs(10 * 60),
    );
    assert!(!app.source_background_poll_due(&classic_source, &api));
    assert!(app.source_background_poll_due(&signed_source, &api));

    app.source_last_fetched.insert(
        classic_url.into(),
        std::time::Instant::now() - std::time::Duration::from_secs(8 * 60 * 60),
    );
    assert!(!app.source_background_poll_due(&classic_source, &api));

    app.settings.addons.push(ManagedAddon {
        id: "OpenAddon".into(),
        name: "OpenAddon".into(),
        alias: String::new(),
        author: String::new(),
        description: String::new(),
        long_description: String::new(),
        tags: vec![],
        keywords: vec![],
        warning: None,
        library: false,
        icon: None,
        repo: String::new(),
        branch: String::new(),
        kofi: None,
        dependencies: vec![],
        version: "1.0.0".into(),
        release: None,
        data_release: None,
        path: "OpenAddon".into(),
        source: classic_source.clone(),
        install_dir: addons.clone(),
        sha256: String::new(),
        files: vec![],
        synced: vec![],
        sync_disabled: vec![],
        disabled: false,
        added_at: None,
        published_at: None,
        commit: None,
        downloads: None,
        like_percentage: None,
        votes: None,
    });
    app.source_last_fetched.insert(
        classic_url.into(),
        std::time::Instant::now() - std::time::Duration::from_secs(60 * 60), // 1h < 6h floor
    );
    assert!(!app.source_background_poll_due(&classic_source, &api));
    app.source_last_fetched.insert(
        classic_url.into(),
        std::time::Instant::now() - (CLASSIC_BACKGROUND_MIN_INTERVAL + std::time::Duration::from_secs(5)),
    );
    assert!(app.source_background_poll_due(&classic_source, &api));

    app.settings.self_update.enabled = true;
    app.settings.self_update.url = Some("plushie-aa/add-on-me".into());
    app.settings.self_update.key = Some(addon_shared::format_public_key(
        &SigningKey::from_bytes(&[7; 32]).verifying_key(),
    ));
    app.last_app_update_check = Some(std::time::Instant::now() - std::time::Duration::from_secs(2 * 60 * 60));
    assert!(!app.app_update_check_due_with(&api));
    app.last_app_update_check =
        Some(std::time::Instant::now() - (GITHUB_APP_UPDATE_MIN_INTERVAL + std::time::Duration::from_secs(5)));
    assert!(app.app_update_check_due_with(&api));
}

#[tokio::test]
async fn per_server_auto_update_and_always_sync_files() {
    let tmp = tempfile::tempdir().unwrap();
    let served_a = tmp.path().join("served_a");
    let served_b = tmp.path().join("served_b");
    let addons = tmp.path().join("AddOns");
    std::fs::create_dir_all(&served_a).unwrap();
    std::fs::create_dir_all(&served_b).unwrap();
    std::fs::create_dir_all(&addons).unwrap();

    let key_a = SigningKey::from_bytes(&[31u8; 32]);
    let key_b = SigningKey::from_bytes(&[32u8; 32]);
    let data_key_a = SigningKey::from_bytes(&[33u8; 32]);

    std::fs::write(
        served_a.join("a1.zip"),
        make_zip(&[("AddonA/main.lua", "return { version = '1.0' }")]),
    )
    .unwrap();
    write(served_a.join("a1/news.txt"), "news v1");
    write(served_a.join("a1/prices.json"), "{\"v\":1}");
    write(
            served_a.join("a1.kdl"),
            "name \"Addon A\"\nversion \"1.0\"\nrelease 1\npath \"AddonA\"\nsync {\n  file \"news.txt\" to=\"AddonA/news.txt\"\n  file \"prices.json\" to=\"AddonA/prices.json\" live=#true\n}\n",
        );
    addon_server::sign_data_addons(&served_a, &data_key_a, &[], false, false)
        .await
        .unwrap();
    addon_server::sign_addons(&served_a, &key_a, &[], false).await.unwrap();

    std::fs::write(
        served_b.join("b1.zip"),
        make_zip(&[("AddonB/main.lua", "return { version = '1.0' }")]),
    )
    .unwrap();
    write(
        served_b.join("b1.kdl"),
        "name \"Addon B\"\nversion \"1.0\"\nrelease 1\npath \"AddonB\"\n",
    );
    addon_server::sign_addons(&served_b, &key_b, &[], false).await.unwrap();

    let url_a = start_server(served_a.clone()).await;
    let url_b = start_server(served_b.clone()).await;
    let settings_path = tmp.path().join("settings.kdl");
    let shared = signed_app(settings_path.clone(), &url_a, &addons, &key_a);
    {
        let mut app = shared.write_or_recover();
        app.settings.sources[0].name = "Server A".into();
        app.settings.sources.push(Source {
            name: "Server B".into(),
            url: url_b.clone(),
            key: Some(addon_shared::format_public_key(&key_b.verifying_key())),
            kind: SourceKind::Signed,
            auto_update: false,
        });
        app.poll_jitter = std::time::Duration::ZERO;
        // Enable per-server auto-update ONLY on Server B (index 1).
        app.set_source_auto_update(1, true).unwrap();
    }
    // Verify auto-update persists cleanly across settings reload.
    let reloaded = Settings::load(&settings_path).unwrap();
    assert!(!reloaded.sources[0].auto_update);
    assert!(reloaded.sources[1].auto_update);

    let api = Api::new().unwrap();
    refresh(&shared, &api).await.unwrap();
    install(&shared, &api, &url_a, "a1").await.unwrap();
    install(&shared, &api, &url_b, "b1").await.unwrap();
    assert_eq!(
        std::fs::read_to_string(addons.join("AddonA/prices.json")).unwrap(),
        "{\"v\":1}"
    );
    assert_eq!(
        std::fs::read_to_string(addons.join("AddonA/news.txt")).unwrap(),
        "news v1"
    );

    // Publish zip v2 on BOTH Server A and Server B, AND update live prices.json on Server A.
    std::fs::write(
        served_a.join("a1.zip"),
        make_zip(&[("AddonA/main.lua", "return { version = '2.0' }")]),
    )
    .unwrap();
    write(served_a.join("a1/prices.json"), "{\"v\":2}");
    addon_server::sign_addons_with_options(
        &served_a,
        &key_a,
        &["a1".into()],
        &addon_server::SignOptions {
            bump: true,
            version: Some("2.0".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    addon_server::sign_data_addons(&served_a, &data_key_a, &[], true, false)
        .await
        .unwrap();

    std::fs::write(
        served_b.join("b1.zip"),
        make_zip(&[("AddonB/main.lua", "return { version = '2.0' }")]),
    )
    .unwrap();
    addon_server::sign_addons_with_options(
        &served_b,
        &key_b,
        &["b1".into()],
        &addon_server::SignOptions {
            bump: true,
            version: Some("2.0".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Force both sources due for background poll.
    shared.write_or_recover().source_last_fetched.clear();
    background_update_check(&shared, &api).await.unwrap();

    // Server B (auto_update=true) auto-installed zip v2 without prompting.
    assert_eq!(shared.write_or_recover().settings.addon("b1").unwrap().version, "2.0");
    assert!(std::fs::read_to_string(addons.join("AddonB/main.lua"))
        .unwrap()
        .contains("2.0"));

    // Server A (auto_update=false) did NOT auto-install zip v2, BUT DID silently sync live prices.json!
    assert_eq!(shared.write_or_recover().settings.addon("a1").unwrap().version, "1.0");
    assert!(std::fs::read_to_string(addons.join("AddonA/main.lua"))
        .unwrap()
        .contains("1.0"));
    assert_eq!(
        std::fs::read_to_string(addons.join("AddonA/prices.json")).unwrap(),
        "{\"v\":2}"
    );

    // Now install a1 v2 explicitly, then change ONLY static news.txt (same zip sha256) on Server A.
    update_selected(&shared, &api, None).await.unwrap();
    assert_eq!(shared.write_or_recover().settings.addon("a1").unwrap().version, "2.0");
    write(served_a.join("a1/news.txt"), "news v2");
    addon_server::sign_addons_with_options(
        &served_a,
        &key_a,
        &["a1".into()],
        &addon_server::SignOptions {
            bump: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Preview marks sync-only updates with sync_only=true, and sync_all_changed_files applies it silently.
    let (pending, _) = preview_updates(&shared, &api).await.unwrap();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].sync_only, "sync-only change should set sync_only=true");
    let (synced_msgs, sync_errs) = sync_all_changed_files(&shared, &api).await;
    assert!(sync_errs.is_empty(), "{sync_errs:?}");
    assert!(!synced_msgs.is_empty());
    assert_eq!(
        std::fs::read_to_string(addons.join("AddonA/news.txt")).unwrap(),
        "news v2"
    );
}

#[test]
fn updates_sort_first_ahead_of_installed_and_name() {
    let stub = |id: &str, name: &str, installed: bool, status: &str| Row {
        source_url: "https://example.test".into(),
        id: id.into(),
        name: name.into(),
        alias: String::new(),
        author: String::new(),
        description: String::new(),
        tags: Vec::new(),
        keywords: Vec::new(),
        warning: String::new(),
        library: false,
        icon: None,
        icon_source: None,
        version: "1.0".into(),
        status: status.into(),
        tone: Tone::Muted,
        unsigned: false,
        restricted: false,
        disabled: false,
        has_live_sync: false,
        dependents: Vec::new(),
        note: String::new(),
        action: String::new(),
        installed,
        folder_path: String::new(),
        size: 0,
        downloads: 0,
        like_percentage: None,
        votes: 0,
        added_at: None,
        details: Details::default(),
    };
    let mut rows = vec![
        stub("alpha", "Alpha", true, "Up to date"),
        stub("beta", "Beta", false, ""),
        stub("zeta", "Zeta", true, "Update available"),
        stub("gamma", "Gamma", true, "Update available"),
    ];

    rows::sort_rows(&mut rows, SortBy::Name, false, true);
    let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, vec!["gamma", "zeta", "alpha", "beta"]);

    // Even with installed_first = false and descending name sort, updates remain at the top.
    rows::sort_rows(&mut rows, SortBy::Name, true, false);
    let ids_desc: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids_desc, vec!["zeta", "gamma", "beta", "alpha"]);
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
        let code = app.export_theme_code();
        assert!(code.starts_with(&format!("add-on-me-theme:{expected_win},")), "{code}");
        let (reopened, _) = App::open(settings_path.clone());
        assert_eq!(reopened.settings.theme, expected_preset);
    }

    // Export from Rose + custom accent, then import into a fresh App.
    app.set_accent("#ff7eb6").unwrap();
    let exported = app.export_theme_code();
    assert_eq!(exported, "add-on-me-theme:#191724,#1f1d2e,#26233a,#e0def4,#ff7eb6");

    let (mut app2, _) = App::open(tmp.path().join("settings2.kdl"));
    app2.import_theme_code(&exported).unwrap();
    assert_eq!(app2.settings.theme, ThemePreset::Custom);
    assert_eq!(app2.settings.custom_theme.window.as_deref(), Some("#191724"));
    assert_eq!(app2.settings.custom_theme.bar.as_deref(), Some("#1f1d2e"));
    assert_eq!(app2.settings.custom_theme.card.as_deref(), Some("#26233a"));
    assert_eq!(app2.settings.custom_theme.text.as_deref(), Some("#e0def4"));
    assert_eq!(app2.settings.accent, "#ff7eb6");

    // 4-colour import without prefix keeps current accent.
    app2.import_theme_code("#101112, #141516, #18191a, #eeeeee").unwrap();
    assert_eq!(app2.settings.custom_theme.window.as_deref(), Some("#101112"));
    assert_eq!(app2.settings.accent, "#ff7eb6");

    // Invalid codes are rejected without corrupting settings.
    assert!(app2.import_theme_code("not-a-theme").is_err());
    assert!(app2
        .import_theme_code("add-on-me-theme:#111111,#222222,#zzzzzz,#ffffff")
        .is_err());

    // Customizing a single slot from a non-Dark preset preserves the preset's other 3 colours.
    app.set_theme("catppuccin").unwrap();
    let (_, cat_bar, cat_card, cat_text) = ThemePreset::Catppuccin.base_hexes();
    app.set_custom_theme_color("window", "#12121f").unwrap();
    assert_eq!(app.settings.theme, ThemePreset::Custom);
    assert_eq!(app.settings.custom_theme.window.as_deref(), Some("#12121f"));
    assert_eq!(app.settings.custom_theme.bar.as_deref(), Some(cat_bar));
    assert_eq!(app.settings.custom_theme.card.as_deref(), Some(cat_card));
    assert_eq!(app.settings.custom_theme.text.as_deref(), Some(cat_text));

    // Editing a second slot preserves both the first edit and the remaining preset colours.
    app.set_custom_theme_color("card", "#2a2a40").unwrap();
    assert_eq!(app.settings.custom_theme.window.as_deref(), Some("#12121f"));
    assert_eq!(app.settings.custom_theme.bar.as_deref(), Some(cat_bar));
    assert_eq!(app.settings.custom_theme.card.as_deref(), Some("#2a2a40"));
    assert_eq!(app.settings.custom_theme.text.as_deref(), Some(cat_text));
}

#[test]
fn live_sync_badge_flag_reflects_active_live_sync_only() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));
    app.detected.clear();
    app.cam_managed_path = None;
    app.settings.auto_detect_install_dir = false;
    app.settings.default_install_dir = Some(tmp.path().join("AddOns"));
    app.settings.sources.clear();
    app.settings.allow_unsigned = true;
    let source_url = "https://guild.example".to_string();
    let src = Source {
        name: "Guild".into(),
        url: source_url.clone(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    };
    app.settings.sources.push(src.clone());
    app.remote.insert(
        source_url.clone(),
        Ok(vec![RemoteAddon {
            info: AddonInfo {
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
            },
            has_release: true,
        }]),
    );

    // Not installed -> has_live_sync is false.
    assert!(!app.rows()[0].has_live_sync);

    // Installed with live sync enabled -> has_live_sync is true.
    app.settings.addons.push(ManagedAddon {
        id: "prices".into(),
        name: "Prices".into(),
        alias: String::new(),
        description: String::new(),
        long_description: String::new(),
        version: "1.0".into(),
        release: Some(1),
        data_release: Some(1),
        published_at: None,
        added_at: None,
        commit: None,
        path: "Prices".into(),
        tags: Vec::new(),
        keywords: Vec::new(),
        dependencies: Vec::new(),
        author: String::new(),
        repo: String::new(),
        branch: String::new(),
        icon: None,
        warning: None,
        library: false,
        kofi: None,
        downloads: None,
        like_percentage: None,
        votes: None,
        disabled: false,
        sha256: "abc".into(),
        source: src,
        install_dir: tmp.path().join("AddOns"),
        files: vec!["Prices/main.lua".into()],
        synced: vec![crate::settings::SyncedFile {
            target: "Prices/live.json".into(),
            sha256: "def".into(),
        }],
        sync_disabled: Vec::new(),
    });
    assert!(app.rows()[0].has_live_sync);

    // Opt out of the live-synced file -> has_live_sync becomes false.
    app.settings.addons[0].set_sync_disabled("Prices/live.json", true);
    assert!(!app.rows()[0].has_live_sync);
}

#[tokio::test]
async fn server_source_icons_fetch_and_classic_uses_bundled_emblem() {
    let tmp = tempfile::tempdir().unwrap();
    let served = tmp.path().join("served");
    std::fs::create_dir_all(&served).unwrap();

    // Write a valid 4x4 PNG as the server's optional icon.
    let mut png_bytes = Vec::new();
    image::RgbaImage::from_pixel(4, 4, image::Rgba([0x40, 0x80, 0xc0, 0xff]))
        .write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png)
        .unwrap();
    std::fs::write(served.join("icon.png"), &png_bytes).unwrap();

    let url = start_server(served).await;
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));
    app.settings.allow_http = true;
    app.settings.allow_unsigned = true;
    app.settings.sources.clear();
    app.settings.sources.push(Source {
        name: "ArcheAge Classic".into(),
        url: crate::api::CLASSIC_CATALOG_URL.into(),
        key: None,
        kind: SourceKind::Classic,
        auto_update: false,
    });
    app.settings.sources.push(Source {
        name: "Guild".into(),
        url: url.clone(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    });
    let shared = Arc::new(RwLock::new(app));
    let api = Api::new().unwrap();

    // Refresh only the local test signed server (Classic stays offline and still gets its built-in emblem).
    refresh_source(&shared, &api, &url).await.unwrap();

    let snap = shared.read_or_recover().snapshot();
    let classic_sidebar = snap
        .sidebar_sources
        .iter()
        .find(|s| s.key == crate::api::CLASSIC_CATALOG_URL)
        .expect("classic sidebar entry");
    assert!(classic_sidebar.is_classic);
    assert!(classic_sidebar.icon_source.is_none());

    let guild_sidebar = snap
        .sidebar_sources
        .iter()
        .find(|s| s.key == url)
        .expect("guild sidebar entry");
    assert!(!guild_sidebar.is_classic);
    let expected_src = guild_sidebar
        .icon_source
        .clone()
        .expect("guild server icon should resolve to an ImageSource");
    assert!(
        snap.icon_targets.contains(&expected_src),
        "unfetched server icon must be queued in snapshot.icon_targets"
    );

    // Fetch the queued server icon through the real production pipeline and verify it lands everywhere.
    let to_fetch = begin_image_fetches(&shared, snap.icon_targets);
    assert!(to_fetch.contains(&expected_src));
    finish_icon_fetch(&shared, &api, expected_src).await;

    let snap2 = shared.read_or_recover().snapshot();
    assert!(snap2.source_icons.contains_key(&url));
    let guild_sidebar2 = snap2.sidebar_sources.iter().find(|s| s.key == url).unwrap();
    assert!(guild_sidebar2.icon.is_some());
    let guild_heading = snap2.items.iter().find_map(|it| match it {
        Item::Source(h) if h.key == url => Some(h),
        _ => None,
    });
    assert!(guild_heading.expect("guild heading").icon.is_some());
    let classic_heading = snap2.items.iter().find_map(|it| match it {
        Item::Source(h) if h.key == crate::api::CLASSIC_CATALOG_URL => Some(h),
        _ => None,
    });
    assert!(classic_heading.expect("classic heading").is_classic);
}

#[test]
fn installed_filter_count_matches_dashboard_and_default_landing_prefers_dashboard() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));
    app.detected.clear();
    app.cam_managed_path = None;
    app.settings.auto_detect_install_dir = false;
    app.settings.default_install_dir = Some(tmp.path().join("AddOns"));
    app.settings.sources.clear();
    app.settings.allow_unsigned = true;
    let src_a = Source {
        name: "Server A".into(),
        url: "https://a.example".into(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    };
    let src_b = Source {
        name: "Server B".into(),
        url: "https://b.example".into(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    };
    app.settings.sources.push(src_a.clone());
    app.settings.sources.push(src_b.clone());

    let shared_addon = RemoteAddon {
        info: AddonInfo {
            id: "shared_hud".into(),
            name: "Shared HUD".into(),
            version: "1.0".into(),
            path: "SharedHUD".into(),
            sha256: "abc".into(),
            ..Default::default()
        },
        has_release: true,
    };
    app.remote.insert(src_a.url.clone(), Ok(vec![shared_addon.clone()]));
    app.remote.insert(src_b.url.clone(), Ok(vec![shared_addon]));

    // With 0 installed addons, default landing stays on All sources.
    app.apply_default_landing_source();
    assert_eq!(app.snapshot().selected_source, ALL_SOURCES_KEY);

    // Install shared_hud from Server A — it appears in both Server A and Server B,
    // yet Dashboard and the Installed filter pill must both count it once (1 == 1).
    app.settings.addons.push(ManagedAddon {
        id: "shared_hud".into(),
        name: "Shared HUD".into(),
        alias: String::new(),
        description: String::new(),
        long_description: String::new(),
        version: "1.0".into(),
        release: Some(1),
        data_release: None,
        published_at: None,
        added_at: None,
        commit: None,
        path: "SharedHUD".into(),
        tags: Vec::new(),
        keywords: Vec::new(),
        dependencies: Vec::new(),
        author: String::new(),
        repo: String::new(),
        branch: String::new(),
        icon: None,
        warning: None,
        library: false,
        kofi: None,
        downloads: None,
        like_percentage: None,
        votes: None,
        disabled: false,
        sha256: "abc".into(),
        source: src_a,
        install_dir: tmp.path().join("AddOns"),
        files: vec!["SharedHUD/main.lua".into()],
        synced: Vec::new(),
        sync_disabled: Vec::new(),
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

    // With an installed addon and no explicit selection, default landing selects Dashboard.
    app.apply_default_landing_source();
    assert_eq!(app.snapshot().selected_source, DASHBOARD_KEY);

    // Explicitly switching to All sources persists and is not overridden on next launch.
    app.set_selected_source(ALL_SOURCES_KEY).unwrap();
    app.apply_default_landing_source();
    assert_eq!(app.snapshot().selected_source, ALL_SOURCES_KEY);
}

#[test]
fn security_and_bug_regressions() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));

    // 1. Multi-byte UTF-8 input in import_theme_code must return Err rather than panicking.
    assert!(app.import_theme_code("🎨🎨🎨🎨🎨🎨").is_err());

    // 2. AllowedOrigin enforces exact (scheme, host, port) and pins SAFE_IMAGE_HOSTS to HTTPS:443.
    let origin = crate::markdown::AllowedOrigin::from_url("http://127.0.0.1:8080").unwrap();
    let ok_u = reqwest::Url::parse("http://127.0.0.1:8080/api/icon").unwrap();
    let bad_port = reqwest::Url::parse("http://127.0.0.1:6379/api/icon").unwrap();
    let bad_http_safe = reqwest::Url::parse("http://github.com/icon.png").unwrap();
    assert!(crate::markdown::is_safe_image_url(
        &ok_u,
        std::slice::from_ref(&origin),
        true
    ));
    assert!(!crate::markdown::is_safe_image_url(
        &bad_port,
        std::slice::from_ref(&origin),
        true
    ));
    assert!(!crate::markdown::is_safe_image_url(
        &bad_http_safe,
        std::slice::from_ref(&origin),
        true
    ));

    // 3. AuthInfo.server_icon rejects cross-origin, path traversal, and non-/api/icon paths.
    app.settings.sources.clear();
    app.settings.sources.push(Source {
        name: "Guild".into(),
        url: "https://guild.example/sub".into(),
        key: None,
        kind: SourceKind::Signed,
        auto_update: false,
    });
    for bad in [
        "//evil.example/icon.png",
        "https://evil.example/icon.png",
        "/../api/icon",
        "/api/addons/foo/icon",
        "/api/icon/../secret",
    ] {
        app.source_auth.insert(
            "https://guild.example/sub".into(),
            addon_shared::AuthInfo {
                server_icon: Some(bad.into()),
                ..Default::default()
            },
        );
        let snap = app.snapshot();
        let sb = snap
            .sidebar_sources
            .iter()
            .find(|s| s.key == "https://guild.example/sub")
            .unwrap();
        assert!(sb.icon_source.is_none(), "bad server_icon {bad:?} must be rejected");
    }

    // 4. Server-relative /api/addons/<id>/icon binds to SourceIcon while absolute URL stays Remote.
    app.remote.insert(
        "https://guild.example/sub".into(),
        Ok(vec![
            RemoteAddon {
                info: AddonInfo {
                    id: "rel_addon".into(),
                    name: "Rel".into(),
                    version: "1.0".into(),
                    path: "Rel".into(),
                    sha256: "aaa".into(),
                    icon: Some("/api/addons/rel_addon/icon".into()),
                    ..Default::default()
                },
                has_release: true,
            },
            RemoteAddon {
                info: AddonInfo {
                    id: "abs_addon".into(),
                    name: "Abs".into(),
                    version: "1.0".into(),
                    path: "Abs".into(),
                    sha256: "bbb".into(),
                    icon: Some("https://guild.example/sub/api/addons/abs_addon/icon".into()),
                    ..Default::default()
                },
                has_release: true,
            },
        ]),
    );
    let (_, _, rel_icon, _) = app.single_card_readme_targets("https://guild.example/sub", "rel_addon");
    assert!(matches!(rel_icon, Some(ImageSource::SourceIcon { .. })), "{rel_icon:?}");
    let (_, _, abs_icon, _) = app.single_card_readme_targets("https://guild.example/sub", "abs_addon");
    assert!(matches!(abs_icon, Some(ImageSource::Remote(_))), "{abs_icon:?}");

    // 5. Settings::load refuses symlinked settings files.
    #[cfg(unix)]
    {
        let target = tmp.path().join("real.kdl");
        std::fs::write(&target, "").unwrap();
        let link = tmp.path().join("link.kdl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Settings::load(&link).is_err());
    }

    // 6. App::open_preview starts completely clean with no sources, no addons, and no real-disk detection.
    let preview_dir = tempfile::tempdir().unwrap();
    let preview = App::open_preview(preview_dir.path());
    assert!(preview.settings.sources.is_empty());
    assert!(preview.settings.addons.is_empty());
    assert!(!preview.settings.auto_detect_install_dir);
    assert!(preview.settings.autostart_prompted);
    assert!(!preview.settings.auto_update);
    assert!(!preview.settings.self_update.enabled);
    assert!(preview.cam_managed_path.is_none());
    assert!(preview.pending_bundled.is_none());
    assert!(preview.detected.is_empty());
    assert_eq!(
        preview.settings.default_install_dir,
        Some(preview_dir.path().join("AddOns"))
    );

    // 7. sign_out_source clears stale reviewer flags, pending review counts, and auth status.
    app.source_auth.insert(
        "https://guild.example/sub".into(),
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
    app.sign_out_source("https://guild.example/sub").unwrap();
    let after = app.source_auth.get("https://guild.example/sub").unwrap();
    assert!(after.user.is_none());
    assert!(!after.is_reviewer);
    assert_eq!(after.pending_reviews, 0);
    assert!(after.status.is_none());
    assert!(after.message.is_none());

    // 8. local_icon_rel handles multi-byte UTF-8 paths crossing prefix.len() without panicking.
    let files = vec!["日本/icon.png".to_string(), "ab/icon.png".to_string()];
    assert_eq!(crate::detected::local_icon_rel(&files, "ab"), Some("icon.png"));
    assert_eq!(crate::detected::local_icon_rel(&["🎨🎨🎨🎨".to_string()], "a"), None);
}

#[test]
fn media_cache_enforces_lru_byte_budgets_and_trim_for_idle() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut app, _) = App::open(tmp.path().join("settings.kdl"));

    // Exceed the 16 MiB decoded-image byte budget with 2 MiB README images; oldest entries must evict.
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

    // Regression: reaching MAX_CACHED_IMAGES with small icons must still allow begin_image_slot to evict and proceed.
    {
        let mut media = app.media.write_or_recover();
        media.clear_for_idle();
        let tiny = Arc::new(DecodedImage::from_rgba(2, 2, vec![0xff; 16]));
        for i in 0..MAX_CACHED_IMAGES {
            let src = ImageSource::Remote(format!("https://icon.example/{i}.png"));
            media.insert_image(src, ImageState::Loaded(Some(tiny.clone())), true);
        }
        assert_eq!(media.images.len(), MAX_CACHED_IMAGES);
        let extra = ImageSource::Remote("https://icon.example/extra.png".into());
        assert!(
            media.begin_image_slot(extra.clone()),
            "begin_image_slot must evict an older entry instead of deadlocking at MAX_CACHED_IMAGES"
        );
        assert_eq!(media.images.len(), MAX_CACHED_IMAGES);
        assert!(matches!(media.images.get(&extra), Some(ImageState::Loading)));
        media.cancel_loading_image(&extra);
        assert!(!media.images.contains_key(&extra));

        let failed = ImageSource::Remote("https://icon.example/failed.png".into());
        media.insert_image(failed.clone(), ImageState::Loaded(None), true);
        media.clear_failed_images();
        assert!(!media.images.contains_key(&failed));
    }

    // Exceed the 16-entry README cap; oldest entries must evict.
    for i in 0..20 {
        app.media.write_or_recover().insert_readme(
            (format!("owner/repo-{i}"), "main".into()),
            ReadmeState::Loaded(Some(format!("# Readme {i}\nBody text"))),
        );
    }
    assert!(app.media.read_or_recover().readmes.len() <= MAX_CACHED_READMES);
    assert!(app.media.read_or_recover().readme_bytes() <= MAX_CACHED_README_BYTES);

    // Populate parsed_readmes + publish_status, then trim_for_idle must release them all.
    let _ = app.cached_markdown_blocks("# Heading\n\nParagraph");
    app.publish_status.insert(
        "https://guild.example".into(),
        addon_shared::publish::PublishStatus::default(),
    );
    app.trim_for_idle();

    let media = app.media.read_or_recover();
    assert!(media.images.is_empty());
    assert!(media.readmes.is_empty());
    assert_eq!(media.image_bytes(), 0);
    assert_eq!(media.readme_bytes(), 0);
    drop(media);
    assert!(app.parsed_readmes.lock_or_recover().is_empty());
    assert!(app.publish_status.is_empty());
}
