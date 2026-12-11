use std::io::{Cursor, Write};

use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

use super::inspect::normalize_repo_field;
use super::*;
use crate::installer;

const TINY_PNG: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
];

fn write_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default();
        for (name, body) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(body).unwrap();
        }
        w.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
fn clean_user_path_strips_surrounding_quotes() {
    assert_eq!(clean_user_path("  \"C:\\addons\\notify\"  "), "C:\\addons\\notify");
    assert_eq!(clean_user_path("'/tmp/notify.zip'"), "/tmp/notify.zip");
    assert_eq!(clean_user_path("  /tmp/notify  "), "/tmp/notify");
}

#[test]
fn inspect_draft_source_extracts_zip_kdl_json_and_embedded_icon() {
    let tmp = tempfile::tempdir().unwrap();
    let zip_path = tmp.path().join("Notify.zip");
    let zip_bytes = write_zip_bytes(&[
            (
                "Notify/main.lua",
                b"return { name = 'Notify Lua', author = 'LuaAuthor', version = '2.1.0', desc = 'Lua desc', OnLoad = function() end }",
            ),
            ("Notify/away.lua", b"{ enabled = true, message = 'BRB' }"),
            (
                "Notify/addon.kdl",
                b"tags \"qol\" \"chat\"\nkeywords \"alert\" \"afk\"\ndependencies \"core-lib\"\nlibrary #true\nkofi \"plushie\"\nrepo \"plushie-aa/notify\"\nbranch \"main\"\n",
            ),
            (
                "Notify/manifest.json",
                br#"{"id": "notify-addon", "description": "JSON desc", "repo": "https://github.com/other/ignored"}"#,
            ),
            ("Notify/icon.png", TINY_PNG),
        ]);
    std::fs::write(&zip_path, zip_bytes).unwrap();

    let meta = inspect_draft_source(&zip_path).unwrap();
    assert!(!meta.is_folder);
    assert_eq!(meta.suggested_id, "notify-addon");
    assert_eq!(meta.path, "Notify");
    assert_eq!(meta.name, "Notify Lua");
    assert_eq!(meta.version, "2.1.0");
    assert_eq!(meta.author, "LuaAuthor");
    // JSON manifest takes precedence over main.lua fallback for description; KDL takes precedence for repo/tags/branch.
    assert_eq!(meta.description, "JSON desc");
    assert_eq!(meta.repo, "plushie-aa/notify");
    assert_eq!(meta.branch, "main");
    assert_eq!(meta.tags, vec!["chat".to_string(), "qol".to_string()]);
    assert_eq!(meta.keywords, vec!["afk".to_string(), "alert".to_string()]);
    assert_eq!(meta.dependencies, vec!["core-lib".to_string()]);
    assert!(meta.library);
    assert_eq!(meta.kofi, "plushie");
    assert_eq!(meta.icon_path, "zip:icon.png");
    assert_eq!(meta.icon_bytes.as_deref(), Some(TINY_PNG));
    assert!(meta.metadata_sources.iter().any(|s| s == "main.lua"));
    assert!(meta.metadata_sources.iter().any(|s| s == "addon.kdl"));
    assert!(meta.metadata_sources.iter().any(|s| s == "icon.png"));
}

#[test]
fn inspect_draft_source_and_pack_folder_skips_metadata_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let wrapper = tmp.path().join("NotifyRelease");
    let addon_dir = wrapper.join("Notify");
    std::fs::create_dir_all(addon_dir.join(".git")).unwrap();
    std::fs::create_dir_all(addon_dir.join(".data")).unwrap();
    std::fs::write(addon_dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::fs::write(addon_dir.join(".data/saved.lua"), b"not valid lua !!!").unwrap();
    std::fs::write(addon_dir.join(".DS_Store"), b"junk").unwrap();
    std::fs::write(
            addon_dir.join("main.lua"),
            b"return { name = 'Notify', author = 'Plushie', version = '1.4.0', desc = 'Ping alerts', OnLoad = function() end }",
        )
        .unwrap();
    std::fs::write(addon_dir.join("away.lua"), b"{ enabled = false }").unwrap();
    std::fs::write(
        addon_dir.join("manifest.json"),
        br#"{"repo": "https://github.com/plushie-aa/notify.git", "tags": "UI, Notifications"}"#,
    )
    .unwrap();
    std::fs::write(addon_dir.join("icon.png"), TINY_PNG).unwrap();

    // Both the addon folder itself and a single-child wrapper folder resolve cleanly.
    let meta = inspect_draft_source(&wrapper).unwrap();
    assert!(meta.is_folder);
    assert_eq!(meta.path, "Notify");
    assert_eq!(meta.suggested_id, "notify");
    assert_eq!(meta.name, "Notify");
    assert_eq!(meta.version, "1.4.0");
    assert_eq!(meta.author, "Plushie");
    assert_eq!(meta.description, "Ping alerts");
    assert_eq!(meta.repo, "plushie-aa/notify");
    assert_eq!(meta.tags, vec!["notifications".to_string(), "ui".to_string()]);
    assert_eq!(meta.icon_path, addon_dir.join("icon.png").to_string_lossy());

    // Packing zips into a valid archive under the requested top-level folder and skips .git/.data/.DS_Store.
    let packed = pack_folder_to_zip_bytes(&addon_dir, "NotifyCustom").unwrap();
    let scanned = installer::inspect_zip(&packed).unwrap();
    assert_eq!(scanned.root_name(), "NotifyCustom");
    assert_eq!(scanned.main_lua().name.as_deref(), Some("Notify"));

    let mut archive = ZipArchive::new(Cursor::new(packed.as_slice())).unwrap();
    let names: Vec<String> = (0..archive.len())
        .map(|i| String::from_utf8_lossy(archive.by_index(i).unwrap().name_raw()).into_owned())
        .collect();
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
    std::fs::create_dir_all(&addon_dir).unwrap();
    std::fs::write(
        addon_dir.join("Main.lua"),
        b"return { name = 'Upper Main', author = 'Tester', version = '1.0.0', OnLoad = function() end }",
    )
    .unwrap();
    std::fs::write(
        addon_dir.join("addon.kdl"),
        b"id \"my-custom-id\"\nkeywords \"alpha\" \"beta\"\n",
    )
    .unwrap();
    std::fs::write(addon_dir.join("icon.png"), TINY_PNG).unwrap();

    let meta = inspect_draft_source(&addon_dir).unwrap();
    assert_eq!(meta.suggested_id, "my-custom-id");
    assert_eq!(meta.keywords, vec!["alpha".to_string(), "beta".to_string()]);

    // Packing normalizes top-level Main.lua -> main.lua so installer & server accept it.
    let packed = pack_folder_to_zip_bytes(&addon_dir, "UpperMain").unwrap();
    let scanned = installer::inspect_zip(&packed).unwrap();
    assert_eq!(scanned.root_name(), "UpperMain");
    let mut archive = ZipArchive::new(Cursor::new(packed.as_slice())).unwrap();
    let names: Vec<String> = (0..archive.len())
        .map(|i| String::from_utf8_lossy(archive.by_index(i).unwrap().name_raw()).into_owned())
        .collect();
    assert!(names.iter().any(|n| n == "UpperMain/main.lua"));

    // read_icon_preview_bytes resolves zip:<rel> against a zip archive on disk.
    let zip_path = tmp.path().join("UpperMain.zip");
    std::fs::write(&zip_path, &packed).unwrap();
    let preview = read_icon_preview_bytes("zip:icon.png", &zip_path.to_string_lossy());
    assert_eq!(preview.as_deref(), Some(TINY_PNG));
    assert!(read_icon_preview_bytes("zip:missing.png", &zip_path.to_string_lossy()).is_none());
}

#[cfg(unix)]
#[test]
fn resolve_local_sync_file_rejects_intermediate_symlink_dirs() {
    use super::inspect::resolve_local_sync_file;
    use addon_shared::config::SyncConfigEntry;

    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    let addon_dir = tmp.path().join("MyAddon");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&addon_dir).unwrap();
    std::fs::write(outside.join("secret.json"), br#"{"secret":1}"#).unwrap();
    std::os::unix::fs::symlink(&outside, addon_dir.join(".data")).unwrap();

    let entry = SyncConfigEntry {
        path: "secret.json".into(),
        target: "MyAddon/.data/secret.json".into(),
        live: true,
    };
    assert!(
        resolve_local_sync_file(&addon_dir, "MyAddon", &entry).is_none(),
        "symlinked .data/ directory must be rejected"
    );
}

#[test]
fn normalize_repo_field_handles_multibyte_utf8_without_panicking() {
    assert_eq!(normalize_repo_field("日本語"), None);
    assert_eq!(normalize_repo_field("https://a日本語日本語"), None);
    assert_eq!(
        normalize_repo_field("HTTPS://WWW.GitHub.com/Alice/MyAddon.git/"),
        Some("Alice/MyAddon".into())
    );
}

#[test]
fn inspect_draft_source_with_api_records_advisory_notes_separately_from_warnings() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("ApiCheckAddon");
    std::fs::create_dir_all(&src_dir).unwrap();
    let lua = br#"
local api = require("api")
local addon = { name = "ApiCheckAddon", version = "1.0.0", author = "Dev" }
function addon.OnLoad()
    api.Log.Info("missing colon")
    api.Log:Error("typo")
end
return addon
"#;
    std::fs::write(src_dir.join("main.lua"), lua).unwrap();

    let without_api = inspect_draft_source_with_api(&src_dir, None).unwrap();
    assert!(without_api.warnings.is_empty(), "{:?}", without_api.warnings);
    assert!(without_api.api_notes.is_empty(), "{:?}", without_api.api_notes);

    let spec = addon_shared::api_check::ApiSpec::default_bundled();
    let with_api = inspect_draft_source_with_api(&src_dir, Some(spec)).unwrap();
    assert!(
        with_api.warnings.is_empty(),
        "advisory api.lua notes must not pollute package warnings: {:?}",
        with_api.warnings
    );
    assert!(
        with_api.api_notes.iter().any(|w| w.contains("api.Log.Info")),
        "folder draft should report colon mismatch in api_notes: {:?}",
        with_api.api_notes
    );
    assert!(
        with_api.api_notes.iter().any(|w| w.contains("Err")),
        "folder draft should suggest Err in api_notes: {:?}",
        with_api.api_notes
    );

    let zip_bytes = write_zip_bytes(&[("ApiCheckAddon/main.lua", lua)]);
    let zip_path = tmp.path().join("api-check.zip");
    std::fs::write(&zip_path, zip_bytes).unwrap();
    let zip_meta = inspect_draft_source_with_api(&zip_path, Some(spec)).unwrap();
    assert!(
        zip_meta.warnings.is_empty(),
        "zip advisory api.lua notes must not pollute package warnings: {:?}",
        zip_meta.warnings
    );
    assert!(
        zip_meta.api_notes.iter().any(|w| w.contains("api.Log.Info")),
        "zip draft should report colon mismatch in api_notes: {:?}",
        zip_meta.api_notes
    );
}
