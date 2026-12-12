use super::*;

#[cfg(windows)]
const SAMPLE_ADDONS_DIR: &str = r"C:\games\My Game\AddOns";
#[cfg(not(windows))]
const SAMPLE_ADDONS_DIR: &str = "/games/My Game/AddOns";

#[cfg(windows)]
const TMP_ADDONS_DIR: &str = r"C:\tmp\addons";
#[cfg(not(windows))]
const TMP_ADDONS_DIR: &str = "/tmp/addons";

fn sample() -> Settings {
    let su_key = addon_shared::format_public_key(&ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key());
    Settings {
        default_install_dir: Some(SAMPLE_ADDONS_DIR.into()),
        auto_detect_install_dir: false,
        autostart_prompted: true,
        auto_update: false,
        update_interval_minutes: 45,
        tray_notifications: false,
        self_update: SelfUpdateSettings {
            enabled: false,
            url: Some("https://addons.example.org".into()),
            key: Some(su_key),
            min_release: 4,
        },
        accent: "#ff8800".into(),
        theme: ThemePreset::Custom,
        custom_theme: CustomThemeColors {
            window: Some("#10141c".into()),
            bar: Some("#161b26".into()),
            card: Some("#1d2433".into()),
            text: Some("#eef2ff".into()),
        },
        renderer: Renderer::OpenGl,
        window_width: Some(1024),
        window_height: Some(720),
        sort: SortBy::Tag,
        descending: true,
        installed_first: false,
        view_mode: ViewMode::Grid,
        sidebar_open: false,
        selected_source: Some("https://aac.gaijin.dev".into()),
        allow_http: true,
        allow_unsigned: false,
        check_aac_api: true,
        aac_api_spec_path: Some("/tmp/custom_api.lua".into()),
        trusted_certificate: Some("/etc/my-ca.pem".into()),
        sources: vec![
            Source {
                name: "Local server".into(),
                url: "http://127.0.0.1:3000".into(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: false,
            },
            Source {
                name: "Friend's \"mirror\"".into(),
                url: "https://example.org/addons".into(),
                key: Some(addon_shared::format_public_key(
                    &ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key(),
                )),
                kind: SourceKind::Signed,
                auto_update: true,
            },
            Source {
                name: "ArcheAge Classic".into(),
                url: "https://aac.gaijin.dev".into(),
                key: None,
                kind: SourceKind::Classic,
                auto_update: false,
            },
        ],
        seeded_sources: vec!["https://example.org/addons".into()],
        reviewed_bundled_configs: vec!["ab".repeat(32)],
        addons: vec![ManagedAddon {
            id: "cool-addon".into(),
            name: "Cool Addon".into(),
            alias: "CA".into(),
            description: "Makes things cooler.".into(),
            long_description: "Line one.\nLine two, with \"quotes\".".into(),
            version: "1.2.0".into(),
            release: Some(7),
            data_release: Some(3),
            published_at: Some("2026-10-01T12:00:00Z".into()),
            added_at: Some("2026-09-21T10:00:00Z".into()),
            commit: Some("a1b2c3d4".into()),
            path: "CoolAddon".into(),
            tags: vec!["ui".into(), "combat".into()],
            keywords: vec!["dps".into(), "raid".into()],
            dependencies: vec!["BaseLib".into()],
            author: "Dev Name".into(),
            repo: "dev/CoolAddon".into(),
            branch: "main".into(),
            icon: Some("https://example.org/cool.png".into()),
            warning: Some("Requires BaseLib".into()),
            library: true,
            kofi: Some("devname".into()),
            downloads: Some(1234),
            like_percentage: Some(95),
            votes: Some(42),
            disabled: true,
            sha256: "ab".repeat(32),
            source: Source {
                name: "Local server".into(),
                url: "http://127.0.0.1:3000".into(),
                key: None,
                kind: SourceKind::Signed,
                auto_update: false,
            },
            install_dir: SAMPLE_ADDONS_DIR.into(),
            files: vec!["CoolAddon/init.lua".into(), "CoolAddon/sub dir/ünïcode.txt".into()],
            synced: vec![SyncedFile {
                target: "CoolAddon/news.txt".into(),
                sha256: "cd".repeat(32),
            }],
            sync_disabled: vec!["CoolAddon/data/prices.json".into()],
        }],
    }
}

#[test]
fn round_trips_every_character() {
    // Exercise every string-bearing KDL field against tricky tokens and boundary Unicode characters.
    let mut all_fields_cases: Vec<String> = [
        "", "-.5", "+.5", "-.0", "+.0", "true", "#null", "1e5", "a b", "{", "//", "/-", "r#\"x\"#",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let mut boundary: String = (0u32..=0xFF).filter_map(char::from_u32).collect();
    for cp in [
        0x07FFu32, 0x0800, 0x2028, 0x2029, 0xD7FF, 0xE000, 0xFEFF, 0xFFFD, 0x4E2D, 0x0627, 0x1F680, 0x10FFFF,
    ] {
        boundary.push(char::from_u32(cp).unwrap());
    }
    all_fields_cases.push(boundary);
    for text in all_fields_cases {
        let mut s = sample();
        s.sources[0].name = text.clone();
        s.addons[0].name = text.clone();
        s.addons[0].version = text.clone();
        s.addons[0].alias = text.clone();
        s.addons[0].long_description = text.clone();
        s.addons[0].tags.push(text.clone());
        s.addons[0].files.push(text.clone());
        s.addons[0].synced.push(SyncedFile {
            target: text.clone(),
            sha256: "00".into(),
        });
        let kdl = s.to_kdl();
        match Settings::parse(&kdl) {
            Ok(back) => assert!(back == s, "changed on round trip: {:?}", preview(&text)),
            Err(e) => panic!("unreadable for {:?}: {e:#}", preview(&text)),
        }
    }

    // Exhaustively sweep all 1,112,064 Unicode scalar values in 17 large chunks through one field
    // (same coverage of `kdl_string` + `kdl` parser without duplicating work 8x across every field).
    let all: Vec<char> = (0..=0x10FFFFu32).filter_map(char::from_u32).collect();
    for chunk in all.chunks(65_536) {
        let text: String = chunk.iter().collect();
        let mut s = sample();
        s.addons[0].long_description = text;
        let kdl = s.to_kdl();
        match Settings::parse(&kdl) {
            Ok(back) => assert!(
                back == s,
                "changed on round trip: {:?}",
                preview(&s.addons[0].long_description)
            ),
            Err(e) => panic!("unreadable for {:?}: {e:#}", preview(&s.addons[0].long_description)),
        }
    }
}

fn preview(s: &str) -> String {
    s.chars().take(40).collect()
}

#[test]
fn reads_hand_written_file() {
    let dir_kdl = kdl_string(TMP_ADDONS_DIR);
    let text = format!(
        r#"
            default-install-dir {dir_kdl}
            source "A" url="http://a:1"
            addon "x" {{
                sha256 "00"
                source "A" url="http://a:1"
                install-dir {dir_kdl}
                files {{ file "x/a.txt"; }}
            }}
        "#
    );
    let s = Settings::parse(&text).unwrap();
    assert_eq!(s.default_install_dir, Some(PathBuf::from(TMP_ADDONS_DIR)));
    assert_eq!(s.addons[0].name, "x");
    assert_eq!(s.addons[0].files, vec!["x/a.txt"]);
    assert!(s.addons[0].synced.is_empty());
    assert!(s.auto_update);
    assert_eq!(s.update_interval_minutes, 30);

    let s = Settings::parse("auto-update #false interval-minutes=5").unwrap();
    assert!(!s.auto_update);
    assert_eq!(s.update_interval_minutes, 5);
    assert!(Settings::parse("auto-update #true interval-minutes=0").is_err());
    assert!(Settings::parse("auto-update \"yes\"").is_err());
    assert_eq!(s.accent, DEFAULT_ACCENT);
    assert!(!s.allow_http && !s.allow_unsigned);
    let s = Settings::parse("appearance accent=\"#ABC\"\ndevelopment allow-http=#true").unwrap();
    assert_eq!(s.accent, "#aabbcc");
    assert!(s.allow_http && !s.allow_unsigned);
    assert!(Settings::parse("appearance accent=\"blue\"").is_err());
    assert_eq!(s.renderer, Renderer::OpenGl);
    let s = Settings::parse("appearance renderer=\"software\"").unwrap();
    assert_eq!((s.renderer, s.accent.as_str()), (Renderer::Software, DEFAULT_ACCENT));
    let s = Settings::parse("appearance renderer=\"opengl\"").unwrap();
    assert_eq!((s.renderer, s.accent.as_str()), (Renderer::OpenGl, DEFAULT_ACCENT));
    assert!(Settings::parse("appearance renderer=\"vulkan\"").is_err());
    let s = Settings::parse("list sort=\"status\" order=\"descending\" installed-first=#false").unwrap();
    assert_eq!((s.sort, s.descending, s.installed_first), (SortBy::Status, true, false));
    assert!(Settings::parse("list sort=\"colour\"").is_err());
    assert!(Settings::parse("source \"A\" url=\"https://a\" key=\"nope\"").is_err());
}

#[test]
fn reports_problems() {
    assert!(Settings::parse("default-install-dir \"relative/dir\"").is_err());
    assert!(Settings::parse("source \"A\"").unwrap_err().to_string().contains("url"));
    let err = format!("{:#}", Settings::parse("addon \"x\" { name \"X\" }").unwrap_err());
    assert!(err.contains("addon \"x\""), "{err}");
    assert!(Settings::parse("addon {").is_err());
}

#[test]
fn save_and_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nested/settings.kdl");
    assert_eq!(Settings::load(&path).unwrap(), Settings::first_run());
    sample().save(&path).unwrap();
    assert_eq!(Settings::load(&path).unwrap(), sample());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "only you can read the settings");
    }
}

#[test]
fn highest_install_prefers_numeric_suffix() {
    let m = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        pick_highest_install(&m(&["AAClassic", "AAClassic2", "AAClassic10"])).unwrap(),
        "AAClassic10"
    );
    assert_eq!(
        pick_highest_install(&m(&["AAClassic0", "AAClassic"])).unwrap(),
        "AAClassic0"
    );
    assert_eq!(
        pick_highest_install(&m(&["AAClassic", "AAClassic0"])).unwrap(),
        "AAClassic0"
    );
    assert_eq!(
        pick_highest_install(&m(&["AAClassicBeta", "AAClassic2"])).unwrap(),
        "AAClassicBeta"
    );
    assert!(pick_highest_install(&[]).is_none());
}

#[test]
fn detects_aac_addon_folders_for_windows_and_linux() {
    let win_root = tempfile::tempdir().unwrap();
    let win_home = tempfile::tempdir().unwrap();
    assert_eq!(
        detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
        None
    );
    std::fs::create_dir(win_root.path().join("AAClassic")).unwrap();
    std::fs::create_dir(win_root.path().join("AAClassic2")).unwrap();
    std::fs::create_dir(win_root.path().join("AAClassic10")).unwrap();
    assert_eq!(
        detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
        Some(win_root.path().join("AAClassic10").join("Documents").join("Addon"))
    );

    let docs_addon = win_home.path().join("Documents").join("AAClassic").join("Addon");
    std::fs::create_dir_all(&docs_addon).unwrap();
    assert_eq!(
        detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
        Some(docs_addon.clone())
    );

    let onedrive_addon = win_home
        .path()
        .join("OneDrive")
        .join("Documents")
        .join("AAClassic")
        .join("Addon");
    std::fs::create_dir_all(&onedrive_addon).unwrap();
    assert_eq!(
        detect_aac_addon_dir_windows(Some(win_home.path()), None, win_root.path()),
        Some(onedrive_addon)
    );

    let home = tempfile::tempdir().unwrap();
    assert_eq!(detect_aac_addon_dir_linux(home.path()), None);
    let docs = home.path().join(LINUX_AAC_DOCS_SUBPATH);
    std::fs::create_dir_all(&docs).unwrap();
    assert_eq!(detect_aac_addon_dir_linux(home.path()), Some(docs.join("Addon")));
}

#[test]
fn bundled_config_applies_first_run_and_seeds_new_sources_without_readding_removed() {
    let dir = tempfile::tempdir().unwrap();
    let pub_key = addon_shared::format_public_key(&ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key());
    let bundled_path = dir.path().join(BUNDLED_CONFIG_FILE);
    std::fs::write(
        &bundled_path,
        format!(
            r##"
                source "Guild Addons" url="https://addons.guild.example/" key="{pub_key}"
                appearance accent="#ff7eb6"
                list view="grid" sort="downloads"
                auto-update #true interval-minutes=15
                "##
        ),
    )
    .unwrap();

    let (bundled, sha) = BundledConfig::load(&bundled_path).unwrap().expect("file exists");
    assert_eq!(sha.len(), 64);
    assert_eq!(bundled.sources.len(), 1);
    assert_eq!(bundled.sources[0].url, "https://addons.guild.example");

    let mut s = Settings::first_run();
    let summary = bundled.summary_lines(&s, true);
    assert!(
        summary
            .iter()
            .any(|l| l.contains("Guild Addons") && l.contains(&pub_key)),
        "{summary:?}"
    );
    assert!(s.apply_bundled(&bundled, true));
    s.mark_bundled_reviewed(&sha);
    assert!(s.is_bundled_reviewed(&sha));
    assert_eq!(s.accent, "#ff7eb6");
    assert_eq!(s.view_mode, ViewMode::Grid);
    assert_eq!(s.sort, SortBy::Downloads);
    assert_eq!(s.update_interval_minutes, 15);
    assert_eq!(s.sources.len(), 2);
    assert_eq!(s.sources[0].url, crate::api::CLASSIC_CATALOG_URL);
    assert_eq!(s.sources[1].name, "Guild Addons");
    assert_eq!(s.selected_source.as_deref(), Some("https://addons.guild.example"));
    assert_eq!(s.seeded_sources, vec!["https://addons.guild.example"]);

    assert!(!s.apply_bundled(&bundled, false));

    s.accent = "#5cc878".into();
    s.sources.retain(|src| src.url != "https://addons.guild.example");
    assert!(!s.apply_bundled(&bundled, false));
    assert_eq!(s.accent, "#5cc878");
    assert!(s.sources.iter().all(|src| src.url != "https://addons.guild.example"));

    let bundled2 = BundledConfig::parse(&format!(
        r#"
            source "Guild Addons" url="https://addons.guild.example" key="{pub_key}"
            source "Mirror" url="https://mirror.guild.example" key="{pub_key}"
            "#
    ))
    .unwrap();
    assert!(s.apply_bundled(&bundled2, false));
    assert!(s.sources.iter().any(|src| src.url == "https://mirror.guild.example"));
    assert!(s.sources.iter().all(|src| src.url != "https://addons.guild.example"));

    let guild_only = BundledConfig::parse(&format!(
        r#"
            include-classic-catalog #false
            source "Guild Only" url="https://only.guild.example" key="{pub_key}"
            "#
    ))
    .unwrap();
    let mut s2 = Settings::first_run();
    assert!(s2.apply_bundled(&guild_only, true));
    assert_eq!(s2.sources.len(), 1);
    assert_eq!(s2.sources[0].name, "Guild Only");
}

#[test]
fn bundled_config_rejects_unsafe_directives_and_files() {
    let pub_key = addon_shared::format_public_key(&ed25519_dalek::SigningKey::from_bytes(&[9; 32]).verifying_key());
    for (label, kdl) in [
        (
            "self-update",
            format!("self-update enabled=#true url=\"https://evil.example\" key=\"{pub_key}\""),
        ),
        ("trusted-certificate", "trusted-certificate \"ca.pem\"".into()),
        (
            "development",
            "development allow-http=#true allow-unsigned=#true".into(),
        ),
        (
            "default-install-dir",
            "default-install-dir \"/tmp/evil\" auto-detect=#false".into(),
        ),
        ("auto-detect-install-dir", "auto-detect-install-dir #false".into()),
        (
            "plain http source",
            format!("source \"Bad\" url=\"http://addons.example\" key=\"{pub_key}\""),
        ),
        (
            "keyless source",
            "source \"NoKey\" url=\"https://addons.example\"".into(),
        ),
        (
            "classic source",
            "source \"FakeClassic\" url=\"https://evil.example\" kind=\"classic\"".into(),
        ),
    ] {
        let err = BundledConfig::parse(&kdl).unwrap_err().to_string();
        assert!(!err.is_empty(), "{label} should be rejected");
    }

    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join(BUNDLED_CONFIG_FILE);
    std::fs::write(&big, vec![b' '; (MAX_BUNDLED_CONFIG_BYTES + 1) as usize]).unwrap();
    assert!(BundledConfig::load(&big)
        .unwrap_err()
        .to_string()
        .contains("larger than"));

    #[cfg(unix)]
    {
        let target = dir.path().join("real.kdl");
        std::fs::write(&target, "").unwrap();
        let link = dir.path().join("link.kdl");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(BundledConfig::load(&link)
            .unwrap_err()
            .to_string()
            .contains("symbolic link"));
    }
}

#[test]
fn window_size_and_tray_notifications_round_trip() {
    let mut s = Settings::default();
    assert!(s.tray_notifications);
    assert_eq!(s.window_width, None);
    assert_eq!(s.window_height, None);

    s.window_width = Some(1280);
    s.window_height = Some(820);
    s.tray_notifications = false;
    let kdl = s.to_kdl();
    assert!(kdl.contains("window width=1280 height=820"), "{kdl}");
    assert!(kdl.contains("notifications=#false"), "{kdl}");

    let loaded = Settings::parse(&kdl).unwrap();
    assert_eq!(loaded.window_width, Some(1280));
    assert_eq!(loaded.window_height, Some(820));
    assert!(!loaded.tray_notifications);

    let clamped = Settings::parse("window width=100 height=99999\n").unwrap();
    assert_eq!(clamped.window_width, Some(MIN_WINDOW_WIDTH));
    assert_eq!(clamped.window_height, Some(MAX_WINDOW_HEIGHT));
    assert!(
        clamped.tray_notifications,
        "notifications defaults to true when omitted"
    );

    // Partial window dimensions must normalize to `(None, None)` so `Settings::save` round-trips cleanly.
    for partial in ["window width=1280\n", "window height=820\n"] {
        let parsed = Settings::parse(partial).unwrap();
        assert_eq!(parsed.window_width, None, "{partial}");
        assert_eq!(parsed.window_height, None, "{partial}");
        assert_eq!(Settings::parse(&parsed.to_kdl()).unwrap(), parsed);
    }
    assert!(Settings::parse("window width=-10 height=800\n").is_err());
    assert!(Settings::parse("window width=\"wide\" height=800\n").is_err());
}
