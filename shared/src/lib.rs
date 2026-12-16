//! Shared protocol types, Ed25519 signing/verification, and validation helpers.

#![forbid(unsafe_code)]

pub mod api_check;
mod api_spec;
mod client_release;
pub mod config;
mod crypto;
pub mod main_lua;
mod manifest;
pub mod publish;
mod time;
mod validation;

pub use client_release::{
    client_download_path, client_signing_payload, current_target, github_client_asset_name, is_valid_target,
    sign_client_release, verify_client_release, verify_client_release_at, ClientRelease, ClientTarget,
    CLIENT_PUBLISHER_KEY_PATH, CLIENT_RELEASE_PATH, GITHUB_CLIENT_KEY_ASSET, GITHUB_CLIENT_RELEASE_ASSET,
};
pub use crypto::{
    data_signing_payload, format_public_key, format_secret_key, parse_public_key, parse_secret_key, sign, sign_data,
    signing_payload, verify, verify_data, verify_data_at, SignatureProblem,
};
pub(crate) use crypto::{domain_json_payload, sign_ed25519, verify_ed25519};
pub use manifest::{
    download_path, file_path_segments, has_live_sync, icon_path, AddonInfo, AuthInfo, AuthUser, DiscordPollRequest,
    DiscordPollResponse, DiscordStartRequest, DiscordStartResponse, SyncFile, AUTH_DISCORD_CALLBACK_PATH,
    AUTH_DISCORD_POLL_PATH, AUTH_DISCORD_START_PATH, AUTH_INFO_PATH, DATA_KEY_PATH, LIST_PATH, PUBLISHER_KEY_PATH,
    SERVER_ICON_PATH,
};
pub use time::{format_utc_timestamp_secs, now_unix_secs, parse_utc_timestamp_secs};
pub use validation::{
    apply_lua_fallbacks, clean_rel_path, collect_addon_pack_files, compare_versions, has_valid_image_magic,
    is_loopback_host, is_safe_live_data_path, is_skipped_pack_name, is_unsafe_bundle_name, is_valid_discord_snowflake,
    is_valid_git_branch, is_valid_github_repo, is_valid_id, kdl_quote, parse_role_tokens, path_segment_problem,
    read_bounded_no_symlink, validate_live_data_bytes, PackSymlinkPolicy, PackWalkOptions, PackWalkResult,
};

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    #[test]
    fn ids() {
        assert!(is_valid_id("cool-addon_2.1"));
        for bad in ["", ".hidden", "../etc", "a/b", "spaces are bad"] {
            assert!(!is_valid_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn loopback_and_kdl_quote_helpers() {
        for ok in ["localhost", "LOCALHOST.", "127.0.0.1", "127.42.0.9", "::1", "[::1]"] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in ["127.example.com", "addons.example.org"] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
        assert_eq!(kdl_quote("hello"), "\"hello\"");
        assert_eq!(kdl_quote("a\"b\\c\n\r\t"), "\"a\\\"b\\\\c\\n\\r\\t\"");
    }

    fn sample() -> AddonInfo {
        AddonInfo {
            id: "hello".into(),
            name: "Hello".into(),
            alias: "HW".into(),
            version: "1.0".into(),
            release: Some(3),
            description: "Says hi".into(),
            path: "Hello".into(),
            tags: vec!["ui".into(), "fun".into()],
            size: 10,
            sha256: "ab".repeat(32),
            sync: vec![SyncFile {
                path: "a.txt".into(),
                target: "Hello/a.txt".into(),
                size: 1,
                sha256: "cd".repeat(32),
                live: false,
            }],
            ..AddonInfo::default()
        }
    }

    fn sample_client_release(version: &str, release: u64, expires_at: &str) -> ClientRelease {
        ClientRelease {
            version: version.into(),
            release,
            notes: "Self update".into(),
            expires_at: Some(expires_at.into()),
            targets: vec![
                ClientTarget {
                    target: "windows-x86_64".into(),
                    size: 200,
                    sha256: "cd".repeat(32),
                },
                ClientTarget {
                    target: "linux-x86_64".into(),
                    size: 100,
                    sha256: "ab".repeat(32),
                },
            ],
            signature: None,
        }
    }

    #[test]
    fn signing_round_trip_and_tampering() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = parse_public_key(&format_public_key(&key.verifying_key())).unwrap();
        assert_eq!(
            parse_secret_key(&format_secret_key(&key)).unwrap().to_bytes(),
            key.to_bytes()
        );

        let mut info = sample();
        assert_eq!(verify(&info, &public), Err(SignatureProblem::Missing));
        info.signature = Some(sign(&info, &key));
        assert_eq!(verify(&info, &public), Ok(()));

        let payload_bytes = signing_payload(&info);
        let payload_str = std::str::from_utf8(&payload_bytes).unwrap();
        for omitted in ["\"author\"", "\"library\"", "\"dependencies\""] {
            assert!(!payload_str.contains(omitted), "unexpected {omitted}");
        }

        let mut same = info.clone();
        same.tags.reverse();
        same.sha256 = same.sha256.to_uppercase();
        assert_eq!(verify(&same, &public), Ok(()));
        for tamper in [
            |i: &mut AddonInfo| i.sha256 = "00".repeat(32),
            |i: &mut AddonInfo| i.release = Some(4),
            |i: &mut AddonInfo| i.path = "Other".into(),
            |i: &mut AddonInfo| i.sync[0].target = "Other/a.txt".into(),
            |i: &mut AddonInfo| i.tags.push("new".into()),
            |i: &mut AddonInfo| i.alias = "X".into(),
            |i: &mut AddonInfo| i.long_description = "More words".into(),
            |i: &mut AddonInfo| i.author = "Alice".into(),
            |i: &mut AddonInfo| i.repo = "alice/hello".into(),
            |i: &mut AddonInfo| i.branch = "dev".into(),
            |i: &mut AddonInfo| i.icon = Some("https://example.org/icon.png".into()),
            |i: &mut AddonInfo| i.dependencies.push("CoreLib".into()),
            |i: &mut AddonInfo| i.keywords.push("greeting".into()),
            |i: &mut AddonInfo| i.warning = Some("Experimental".into()),
            |i: &mut AddonInfo| i.library = true,
            |i: &mut AddonInfo| i.kofi = Some("alice".into()),
            |i: &mut AddonInfo| i.added_at = Some("2026-01-01T00:00:00Z".into()),
            |i: &mut AddonInfo| i.published_at = Some("2026-02-01T00:00:00Z".into()),
            |i: &mut AddonInfo| i.commit = Some("abcdef12".into()),
            |i: &mut AddonInfo| i.downloads = Some(100),
            |i: &mut AddonInfo| i.like_percentage = Some(98),
            |i: &mut AddonInfo| i.votes = Some(50),
        ] {
            let mut t = info.clone();
            tamper(&mut t);
            assert_eq!(verify(&t, &public), Err(SignatureProblem::Invalid));
        }

        let mut rich = AddonInfo {
            author: "Alice".into(),
            repo: "alice/hello".into(),
            branch: "dev".into(),
            icon: Some("https://example.org/icon.png".into()),
            dependencies: vec!["CoreLib".into()],
            keywords: vec!["beta".into(), "alpha".into()],
            warning: Some("Requires CoreLib".into()),
            library: true,
            kofi: Some("alice".into()),
            added_at: Some("2026-01-01T00:00:00Z".into()),
            published_at: Some("2026-02-01T00:00:00Z".into()),
            commit: Some("abcdef12".into()),
            downloads: Some(1234),
            like_percentage: Some(96),
            votes: Some(42),
            ..sample()
        };
        rich.signature = Some(sign(&rich, &key));
        assert_eq!(verify(&rich, &public), Ok(()));
        let mut rich_same = rich.clone();
        rich_same.keywords.reverse();
        assert_eq!(verify(&rich_same, &public), Ok(()));

        let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
        assert_eq!(verify(&info, &other), Err(SignatureProblem::Invalid));
        let mut unreleased = AddonInfo {
            release: None,
            ..sample()
        };
        unreleased.signature = Some(sign(&unreleased, &key));
        assert_eq!(verify(&unreleased, &public), Err(SignatureProblem::NoRelease));
        let mut zero_release = AddonInfo {
            release: Some(0),
            ..sample()
        };
        zero_release.signature = Some(sign(&zero_release, &key));
        assert_eq!(verify(&zero_release, &public), Err(SignatureProblem::NoRelease));
        assert!(parse_public_key("ed25519:nope").is_none());
    }

    #[test]
    fn rel_paths() {
        assert_eq!(clean_rel_path("a/./b//c.txt").as_deref(), Some("a/b/c.txt"));
        assert_eq!(clean_rel_path("news.txt").as_deref(), Some("news.txt"));
        for bad in ["", "/etc/passwd", "../x", "a/../../x", "a\\b", "C:/x", ".", "a/.."] {
            assert_eq!(clean_rel_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn client_release_signing_and_versions() {
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let public = key.verifying_key();
        let mut rel = sample_client_release("0.2.0", 2, "2028-01-01T00:00:00Z");
        assert_eq!(verify_client_release(&rel, &public), Err(SignatureProblem::Missing));
        rel.signature = Some(sign_client_release(&rel, &key));
        assert_eq!(verify_client_release(&rel, &public), Ok(()));

        let mut reordered = rel.clone();
        reordered.targets.reverse();
        reordered.targets[0].sha256 = reordered.targets[0].sha256.to_uppercase();
        assert_eq!(verify_client_release(&reordered, &public), Ok(()));

        for tamper in [
            |r: &mut ClientRelease| r.version = "0.2.1".into(),
            |r: &mut ClientRelease| r.release = 3,
            |r: &mut ClientRelease| r.notes = "Other".into(),
            |r: &mut ClientRelease| r.expires_at = Some("2099-01-01T00:00:00Z".into()),
            |r: &mut ClientRelease| r.expires_at = None,
            |r: &mut ClientRelease| r.targets[0].size = 201,
            |r: &mut ClientRelease| r.targets[0].sha256 = "00".repeat(32),
        ] {
            let mut t = rel.clone();
            tamper(&mut t);
            assert_eq!(verify_client_release(&t, &public), Err(SignatureProblem::Invalid));
        }

        for (raw, expected) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2024-02-29T12:34:56Z", Some(1_709_210_096)),
            ("2025-02-29T00:00:00Z", None),
            ("2026-12-02T00:00:00+02:00", None),
            ("+026-01-01T00:00:00Z", None),
            ("2026-+1-01T00:00:00Z", None),
            ("2026-01-+1T00:00:00Z", None),
            ("2026-01-01T+0:00:00Z", None),
            ("2026-01-01T00:+0:00Z", None),
            ("2026-01-01T00:00:+0Z", None),
        ] {
            assert_eq!(parse_utc_timestamp_secs(raw), expected, "{raw}");
        }
        assert_eq!(format_utc_timestamp_secs(1_709_210_096), "2024-02-29T12:34:56Z");

        let mut zero = ClientRelease { release: 0, ..rel };
        zero.signature = Some(sign_client_release(&zero, &key));
        assert_eq!(verify_client_release(&zero, &public), Err(SignatureProblem::NoRelease));

        for ok in ["linux-x86_64", "windows-x86_64"] {
            assert!(is_valid_target(ok), "{ok}");
        }
        for bad in ["linux", "../linux-x86_64", "Linux-x86_64"] {
            assert!(!is_valid_target(bad), "{bad}");
        }

        use std::cmp::Ordering;
        for (a, b, expected) in [
            ("0.2.0", "0.1.0", Some(Ordering::Greater)),
            ("v0.2.0", "0.2.0", Some(Ordering::Equal)),
            ("0.2.0-beta.2", "0.2.0-beta.10", Some(Ordering::Less)),
            ("0.2.0", "0.2.0-rc.1", Some(Ordering::Greater)),
            ("0.10.0", "0.2.9", Some(Ordering::Greater)),
            ("not-a-version", "0.1.0", None),
        ] {
            assert_eq!(compare_versions(a, b), expected, "{a} vs {b}");
        }
    }

    #[test]
    fn live_data_signing_delegation_and_role_config() {
        let main_key = SigningKey::from_bytes(&[31u8; 32]);
        let data_key = SigningKey::from_bytes(&[32u8; 32]);
        let data_pub = format_public_key(&data_key.verifying_key());

        let mut info = sample();
        info.sync.push(SyncFile {
            path: "prices.json".into(),
            target: "Hello/prices.json".into(),
            size: 10,
            sha256: "11".repeat(32),
            live: true,
        });
        info.data_key = Some(data_pub.clone());
        info.signature = Some(sign(&info, &main_key));
        info.data_release = Some(1);
        info.data_signature = Some(sign_data(&info, &data_key));

        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Ok(()));

        info.sync[1].size = 42;
        info.sync[1].sha256 = "22".repeat(32);
        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(
            verify_data(&info, &data_key.verifying_key()),
            Err(SignatureProblem::Invalid)
        );

        info.data_release = Some(2);
        info.data_signature = Some(sign_data(&info, &data_key));
        assert_eq!(verify(&info, &main_key.verifying_key()), Ok(()));
        assert_eq!(verify_data(&info, &data_key.verifying_key()), Ok(()));

        let swapped = AddonInfo {
            data_key: Some(format_public_key(&main_key.verifying_key())),
            ..info.clone()
        };
        assert_eq!(
            verify(&swapped, &main_key.verifying_key()),
            Err(SignatureProblem::Invalid)
        );

        for bad in [
            "Hello/main.lua",
            "Hello/MAIN.LUA",
            "Hello/payload.DLL",
            "Hello/Foo.app/prices.json",
            "Hello/CON.json",
        ] {
            assert!(!is_safe_live_data_path(bad), "{bad}");
        }
        for ok in ["Hello/prices.json", "Hello/away.lua"] {
            assert!(is_safe_live_data_path(ok), "{ok}");
        }

        let cfg = config::parse_config(
            &format!(
                "path \"Hello\"\ndata-key \"{data_pub}\"\nrequire-roles \"123456789012345678\"\nsync {{\n  file \"prices.json\" to=\"Hello/prices.json\" live=#true\n  file \"away.lua\" to=\"Hello/away.lua\" live=#true\n}}\n"
            ),
            "hello",
        )
        .unwrap();
        assert!(cfg.require_auth && cfg.sync[0].live && cfg.sync[1].live);
        assert_eq!(cfg.require_roles, vec!["123456789012345678"]);
        for bad_cfg in [
            "path \"Hello\"\nsync { file \"main.lua\" to=\"Hello/main.lua\" live=#true; }",
            "path \"Hello\"\nsync { file \"evil.exe\" to=\"Hello/evil.exe\" live=#true; }",
            "path \"Hello\"\nsync { file \"evil.ps1\" to=\"Hello/evil.ps1\" live=#true; }",
            "path \"Hello\"\nsync { file \"a.json\" to=\"Hello/Prices.json\" live=#true; file \"b.json\" to=\"Hello/prices.json\" live=#true; }",
            "require-roles \"not-a-snowflake\"\n",
        ] {
            assert!(config::parse_config(bad_cfg, "hello").is_err(), "{bad_cfg}");
        }

        // `min_data_release` prevents pairing a newer release with older live data,
        // and `data_expires_at` prevents freezing clients on stale live data.
        let mut floored = AddonInfo {
            min_data_release: Some(5),
            ..info
        };
        floored.signature = Some(sign(&floored, &main_key));
        assert_eq!(verify(&floored, &main_key.verifying_key()), Ok(()));
        assert_eq!(
            verify_data(&floored, &data_key.verifying_key()),
            Err(SignatureProblem::Invalid)
        );

        floored.data_release = Some(5);
        floored.data_expires_at = Some("2026-01-01T00:00:00Z".into());
        floored.data_signature = Some(sign_data(&floored, &data_key));
        let before = parse_utc_timestamp_secs("2025-12-31T23:59:59Z").unwrap();
        let after = parse_utc_timestamp_secs("2026-01-01T00:00:01Z").unwrap();
        assert_eq!(verify_data_at(&floored, &data_key.verifying_key(), before), Ok(()));
        assert_eq!(
            verify_data_at(&floored, &data_key.verifying_key(), after),
            Err(SignatureProblem::Expired)
        );
        let tampered_exp = AddonInfo {
            data_expires_at: Some("2099-01-01T00:00:00Z".into()),
            ..floored.clone()
        };
        assert_eq!(
            verify_data_at(&tampered_exp, &data_key.verifying_key(), after),
            Err(SignatureProblem::Invalid)
        );

        let sig_kdl = config::format_data_signature_file_with_expiry(
            5,
            floored.data_signature.as_deref().unwrap(),
            Some("2026-01-01T00:00:00Z"),
        );
        let parsed_sig = config::parse_data_signature_file(&sig_kdl).unwrap();
        assert_eq!(
            (parsed_sig.release, parsed_sig.expires_at.as_deref()),
            (5, Some("2026-01-01T00:00:00Z"))
        );
    }

    #[test]
    fn live_data_literal_lua_and_binary_validation() {
        for (path, bytes) in [
            ("Notify/away.lua", br#"{ enabled = true, cooldown = -5, ratio = 2.5, ["afk msg"] = "BRB", [1] = false, [2] = nil, nested = { "a", "b" } }"#.as_slice()),
            ("Notify/data.lua", b"return { version = 1, items = { { id = 100, price = 42.5 } } }".as_slice()),
            ("Notify/bom.lua", b"\xEF\xBB\xBF{ ok = true }".as_slice()),
            ("Notify/prices.json", br#"{"gold":100}"#.as_slice()),
            ("Notify/notes.txt", b"hello world\n".as_slice()),
            ("Notify/icon.png", b"\x89PNG\r\n\x1a\nfake".as_slice()),
        ] {
            assert!(validate_live_data_bytes(path, bytes).is_ok(), "rejected {path}");
        }

        for bad in [
            b"return { OnLoad = function() end }".as_slice(),
            b"os.execute('calc')\nreturn {}",
            b"local x = 1\nreturn { x = x }",
            b"return { a = some_global }",
            b"return { a = 'x' .. 'y' }",
            b"return { [foo()] = 1 }",
            b"return { a = 1 + 2 }",
            b"\x1bLuaQ\x00",
            b"\x1bLJ\x01\x02",
            b"\xEF\xBB\xBF\x1bLJ\x01\x02",
            b"#!/usr/bin/env lua\nreturn {}",
            b"\xEF\xBB\xBF#!/bin/sh\nreturn {}",
            b"return { bad = \"\xff\" }",
            b"",
            b"   -- just a comment",
        ] {
            assert!(
                validate_live_data_bytes("Notify/away.lua", bad).is_err(),
                "accepted {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        let mut pe_sample = vec![0u8; 68];
        pe_sample[0..2].copy_from_slice(b"MZ");
        pe_sample[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe_sample[64..68].copy_from_slice(b"PE\0\0");

        for bad_magic in [
            b"\x7fELF\x02\x01\x01\x00".as_slice(),
            b"#!/bin/sh\necho hi",
            b"\xEF\xBB\xBF#!/bin/sh\necho hi",
            b"\x1bLJ\x01\x02",
            b"\xEF\xBB\xBF\x1bLJ\x01\x02",
            b"\x1bLuaQ\x00",
            b"\xcf\xfa\xed\xfe\x07\x00\x00\x01",
            pe_sample.as_slice(),
        ] {
            assert!(
                validate_live_data_bytes("Notify/notes.txt", bad_magic).is_err(),
                "expected magic-header rejection"
            );
        }

        for (path, bytes) in [
            ("Notify/main.lua", b"return {}".as_slice()),
            ("Notify/MAIN.LUA", b"{}".as_slice()),
            ("Notify/icon.png", b"not a png".as_slice()),
            ("Notify/script.ps1", b"Write-Host hi".as_slice()),
            ("Notify/page.html", b"<html></html>".as_slice()),
            ("Notify/Evil.app/prices.json", b"{}".as_slice()),
            ("Notify/away.lua/", b"os.execute('calc')\nreturn {}".as_slice()),
            ("Notify/icon.png/", b"not a png".as_slice()),
            ("Notify/evil.exe/", b"hi".as_slice()),
        ] {
            assert!(validate_live_data_bytes(path, bytes).is_err(), "accepted {path}");
        }
    }

    #[test]
    fn verify_client_release_at_enforces_expiry() {
        let key = SigningKey::from_bytes(&[19u8; 32]);
        let public = key.verifying_key();
        let mut rel = sample_client_release("0.4.0", 4, "2026-06-01T00:00:00Z");
        rel.signature = Some(sign_client_release(&rel, &key));
        let before = parse_utc_timestamp_secs("2026-05-31T23:59:59Z").unwrap();
        let at_exp = parse_utc_timestamp_secs("2026-06-01T00:00:00Z").unwrap();
        assert_eq!(verify_client_release_at(&rel, &public, before), Ok(()));
        assert_eq!(
            verify_client_release_at(&rel, &public, at_exp),
            Err(SignatureProblem::Expired)
        );
    }
}
