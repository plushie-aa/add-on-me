use std::io::Cursor;

use zip::ZipArchive;

use super::inspect::normalize_repo_field;
use super::*;
use crate::{
    installer,
    test_support::{make_png, make_zip, write_file},
};

fn zip_entry_names(zip_bytes: &[u8]) -> Vec<String> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    (0..archive.len())
        .map(|i| String::from_utf8_lossy(archive.by_index(i).unwrap().name_raw()).into_owned())
        .collect()
}

#[test]
fn clean_user_path_strips_surrounding_quotes() {
    for (raw, expected) in [
        ("  \"C:\\addons\\notify\"  ", "C:\\addons\\notify"),
        ("'/tmp/notify.zip'", "/tmp/notify.zip"),
        ("  /tmp/notify  ", "/tmp/notify"),
    ] {
        assert_eq!(clean_user_path(raw), expected, "{raw:?}");
    }
}

#[test]
fn inspect_draft_source_extracts_zip_kdl_json_and_embedded_icon() {
    let tmp = tempfile::tempdir().unwrap();
    let png = make_png(1, 1);
    let zip_path = tmp.path().join("Notify.zip");
    write_file(
        &zip_path,
        make_zip(&[
            ("Notify/main.lua", b"return { name = 'Notify Lua', author = 'LuaAuthor', version = '2.1.0', desc = 'Lua desc', OnLoad = function() end }"),
            ("Notify/away.lua", b"{ enabled = true, message = 'BRB' }"),
            ("Notify/addon.kdl", b"tags \"qol\" \"chat\"\nkeywords \"alert\" \"afk\"\ndependencies \"core-lib\"\nlibrary #true\nkofi \"plushie\"\nrepo \"plushie-aa/notify\"\nbranch \"main\"\n"),
            ("Notify/manifest.json", br#"{"id": "notify-addon", "description": "JSON desc", "repo": "https://github.com/other/ignored"}"#),
            ("Notify/icon.png", &png),
        ]),
    );

    let meta = inspect_draft_source(&zip_path).unwrap();
    assert!(!meta.is_folder && meta.library);
    assert_eq!(
        (
            meta.suggested_id.as_str(),
            meta.path.as_str(),
            meta.name.as_str(),
            meta.version.as_str(),
            meta.author.as_str()
        ),
        ("notify-addon", "Notify", "Notify Lua", "2.1.0", "LuaAuthor")
    );
    assert_eq!(
        (
            meta.description.as_str(),
            meta.repo.as_str(),
            meta.branch.as_str(),
            meta.kofi.as_str(),
            meta.icon_path.as_str()
        ),
        ("JSON desc", "plushie-aa/notify", "main", "plushie", "zip:icon.png")
    );
    assert_eq!(meta.tags, vec!["chat".to_string(), "qol".to_string()]);
    assert_eq!(meta.keywords, vec!["afk".to_string(), "alert".to_string()]);
    assert_eq!(meta.dependencies, vec!["core-lib".to_string()]);
    assert_eq!(meta.icon_bytes.as_deref(), Some(png.as_slice()));
    for src in ["main.lua", "addon.kdl", "icon.png"] {
        assert!(meta.metadata_sources.iter().any(|s| s == src), "missing {src}");
    }
}

#[test]
fn inspect_draft_source_and_pack_folder_skips_metadata_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let wrapper = tmp.path().join("NotifyRelease");
    let addon_dir = wrapper.join("Notify");
    let png = make_png(1, 1);
    write_file(addon_dir.join(".git/HEAD"), b"ref: refs/heads/main\n");
    write_file(addon_dir.join(".data/saved.lua"), b"not valid lua !!!");
    write_file(addon_dir.join(".DS_Store"), b"junk");
    write_file(
        addon_dir.join("main.lua"),
        b"return { name = 'Notify', author = 'Plushie', version = '1.4.0', desc = 'Ping alerts', OnLoad = function() end }",
    );
    write_file(addon_dir.join("away.lua"), b"{ enabled = false }");
    write_file(
        addon_dir.join("manifest.json"),
        br#"{"repo": "https://github.com/plushie-aa/notify.git", "tags": "UI, Notifications"}"#,
    );
    write_file(addon_dir.join("icon.png"), &png);

    let meta = inspect_draft_source(&wrapper).unwrap();
    assert!(meta.is_folder);
    assert_eq!(
        (
            meta.path.as_str(),
            meta.suggested_id.as_str(),
            meta.name.as_str(),
            meta.version.as_str(),
            meta.author.as_str(),
            meta.description.as_str(),
            meta.repo.as_str()
        ),
        (
            "Notify",
            "notify",
            "Notify",
            "1.4.0",
            "Plushie",
            "Ping alerts",
            "plushie-aa/notify"
        )
    );
    assert_eq!(meta.tags, vec!["notifications".to_string(), "ui".to_string()]);
    assert_eq!(meta.icon_path, addon_dir.join("icon.png").to_string_lossy());

    let packed = pack_folder_to_zip_bytes(&addon_dir, "NotifyCustom").unwrap();
    let scanned = installer::inspect_zip(&packed).unwrap();
    assert_eq!(
        (scanned.root_name(), scanned.main_lua().name.as_deref()),
        ("NotifyCustom", Some("Notify"))
    );

    let names = zip_entry_names(&packed);
    assert!(names.iter().any(|n| n == "NotifyCustom/main.lua"));
    assert!(names.iter().any(|n| n == "NotifyCustom/away.lua"));
    assert!(!names
        .iter()
        .any(|n| n.contains(".git") || n.contains(".data") || n.contains(".DS_Store")));
}

#[test]
fn kdl_custom_id_uppercase_main_lua_and_zip_icon_preview_work() {
    let tmp = tempfile::tempdir().unwrap();
    let addon_dir = tmp.path().join("UpperMain");
    let png = make_png(1, 1);
    write_file(
        addon_dir.join("Main.lua"),
        b"return { name = 'Upper Main', author = 'Tester', version = '1.0.0', OnLoad = function() end }",
    );
    write_file(
        addon_dir.join("addon.kdl"),
        b"id \"my-custom-id\"\nkeywords \"alpha\" \"beta\"\n",
    );
    write_file(addon_dir.join("icon.png"), &png);

    let meta = inspect_draft_source(&addon_dir).unwrap();
    assert_eq!(meta.suggested_id, "my-custom-id");
    assert_eq!(meta.keywords, vec!["alpha".to_string(), "beta".to_string()]);

    let packed = pack_folder_to_zip_bytes(&addon_dir, "UpperMain").unwrap();
    assert_eq!(installer::inspect_zip(&packed).unwrap().root_name(), "UpperMain");
    assert!(zip_entry_names(&packed).iter().any(|n| n == "UpperMain/main.lua"));

    let zip_path = tmp.path().join("UpperMain.zip");
    write_file(&zip_path, &packed);
    assert_eq!(
        read_icon_preview_bytes("zip:icon.png", &zip_path.to_string_lossy()).as_deref(),
        Some(png.as_slice())
    );
    assert!(read_icon_preview_bytes("zip:missing.png", &zip_path.to_string_lossy()).is_none());
}

#[cfg(unix)]
#[test]
fn resolve_local_sync_file_rejects_intermediate_symlink_dirs() {
    use super::inspect::resolve_local_sync_file;
    use addon_shared::config::SyncConfigEntry;

    let tmp = tempfile::tempdir().unwrap();
    let (outside, addon_dir) = (tmp.path().join("outside"), tmp.path().join("MyAddon"));
    write_file(outside.join("secret.json"), br#"{"secret":1}"#);
    std::fs::create_dir_all(&addon_dir).unwrap();
    std::os::unix::fs::symlink(&outside, addon_dir.join(".data")).unwrap();

    let entry = SyncConfigEntry {
        path: "secret.json".into(),
        target: "MyAddon/.data/secret.json".into(),
        live: true,
    };
    assert!(resolve_local_sync_file(&addon_dir, "MyAddon", &entry).is_none());
}

#[test]
fn normalize_repo_field_handles_multibyte_utf8_without_panicking() {
    for (raw, expected) in [
        ("日本語", None),
        ("https://a日本語日本語", None),
        ("HTTPS://WWW.GitHub.com/Alice/MyAddon.git/", Some("Alice/MyAddon")),
    ] {
        assert_eq!(normalize_repo_field(raw).as_deref(), expected, "{raw}");
    }
}

#[test]
fn inspect_draft_source_with_api_records_advisory_notes_separately_from_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("ApiCheckAddon");
    let lua = br#"
local api = require("api")
local addon = { name = "ApiCheckAddon", version = "1.0.0", author = "Dev" }
function addon.OnLoad()
    api.Log.Info("missing colon")
    api.Log:Error("typo")
end
return addon
"#;
    write_file(src_dir.join("main.lua"), lua);

    let without_api = inspect_draft_source_with_api(&src_dir, None).unwrap();
    assert!(without_api.warnings.is_empty() && without_api.api_notes.is_empty());

    let spec = addon_shared::api_check::ApiSpec::default_bundled();
    let zip_path = tmp.path().join("api-check.zip");
    write_file(&zip_path, make_zip(&[("ApiCheckAddon/main.lua", lua)]));

    for path in [&src_dir, &zip_path] {
        let meta = inspect_draft_source_with_api(path, Some(spec)).unwrap();
        assert!(meta.warnings.is_empty(), "{:?}", meta.warnings);
        assert!(
            meta.api_notes.iter().any(|w| w.contains("api.Log.Info")),
            "{:?}",
            meta.api_notes
        );
        assert!(meta.api_notes.iter().any(|w| w.contains("Err")), "{:?}", meta.api_notes);
    }
}
