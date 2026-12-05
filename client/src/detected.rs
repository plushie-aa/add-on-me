//! Detects addons already present on disk in the user's addon folder:
//! - Manually installed folders (listed in `addons.txt` and/or containing `main.lua`)
//! - Addons installed by the official `classic-addon-manager`, enriched with
//!   metadata read (read-only) from its `managed_addons.json` (both v1 and legacy
//!   Go array formats).

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use addon_shared::main_lua::{self, MainLuaInfo, MainLuaStatus};
use serde::{Deserialize, Deserializer};

use crate::addons_txt;

/// Cap on files listed per detected addon folder so an unexpectedly huge folder
/// cannot stall the UI.
const MAX_LISTED_FILES: usize = 5_000;

/// Metadata read from the official `classic-addon-manager`'s `managed_addons.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CamAddon {
    pub name: String,
    pub alias: String,
    pub description: String,
    pub version: String,
    pub commit: Option<String>,
    pub author: String,
    pub repo: String,
    pub branch: String,
    pub icon: Option<String>,
    pub published_at: Option<String>,
    pub dependencies: Vec<String>,
}

/// How an addon detected on disk was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedOrigin {
    /// Tracked in `classic-addon-manager`'s `managed_addons.json`.
    ClassicManager(Box<CamAddon>),
    /// Present in the addon folder without a `managed_addons.json` entry.
    Manual,
}

/// One addon folder found on disk in `install_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedAddon {
    /// Folder name inside `install_dir` (e.g. `OpenAddon`).
    pub folder: String,
    /// Parent addon install folder.
    pub install_dir: PathBuf,
    /// Whether `folder` is listed in `install_dir/addons.txt`.
    pub in_addons_txt: bool,
    /// Files currently on disk inside `install_dir/folder`, relative to
    /// `install_dir`, `/`-separated and sorted.
    pub files: Vec<String>,
    /// Contents of `README.md` inside `install_dir/folder`, if present.
    pub readme: Option<String>,
    /// Validation status and metadata extracted from `install_dir/folder/main.lua`.
    pub main_lua: MainLuaStatus,
    pub origin: DetectedOrigin,
}

impl DetectedAddon {
    pub fn lua_meta(&self) -> Option<&MainLuaInfo> {
        self.main_lua.info()
    }

    /// Non-blocking Lua lint warnings (e.g. missing `OnLoad`, broken local
    /// `require`, or disallowed sandbox calls), joined for UI display.
    pub fn lua_warnings(&self, is_library: bool) -> Option<String> {
        let info = self.main_lua.info()?;
        if !self.main_lua.is_valid() {
            return None;
        }
        let warnings = info.warnings_for(is_library);
        if warnings.is_empty() {
            None
        } else {
            Some(warnings.join(" • "))
        }
    }

    pub fn main_lua_problem(&self) -> Option<String> {
        self.main_lua.problem()
    }
}

/// Default location of the official `classic-addon-manager`'s `managed_addons.json`:
/// `$CAM_CONFIG_DIR/managed_addons.json` if set, otherwise `<config_dir>/ClassicAddonManager/managed_addons.json`.
pub fn cam_managed_addons_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("CAM_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("managed_addons.json"));
    }
    dirs::config_dir().map(|d| d.join("ClassicAddonManager").join("managed_addons.json"))
}

fn null_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawCamAddon {
    #[serde(deserialize_with = "null_default")]
    name: String,
    #[serde(deserialize_with = "null_default")]
    alias: String,
    #[serde(deserialize_with = "null_default")]
    description: String,
    #[serde(deserialize_with = "null_default")]
    version: String,
    #[serde(deserialize_with = "null_default")]
    commit: String,
    #[serde(deserialize_with = "null_default")]
    author: String,
    #[serde(deserialize_with = "null_default")]
    repo: String,
    #[serde(deserialize_with = "null_default")]
    branch: String,
    #[serde(default)]
    icon: Option<String>,
    #[serde(rename = "isManaged")]
    is_managed: bool,
    #[serde(rename = "updatedAt")]
    updated_at: Option<String>,
    #[serde(deserialize_with = "null_default")]
    dependencies: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RawVersionedManaged {
    #[allow(dead_code)]
    version: i64,
    #[serde(deserialize_with = "null_default")]
    addons: Vec<RawCamAddon>,
}

fn normalize_go_time(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.starts_with("0001-01-01") {
        None
    } else {
        Some(s.to_string())
    }
}

/// Reads the official `classic-addon-manager`'s `managed_addons.json` (read-only).
/// Supports both v1 (`{"version": 1, "addons": [...]}`) and legacy Go array (`[...]`)
/// formats. Returns an empty map if the file is missing or unreadable.
pub fn load_cam_managed(path: &Path) -> HashMap<String, CamAddon> {
    let Ok(bytes) = fs::read(path) else {
        return HashMap::new();
    };
    let raw_list: Vec<RawCamAddon> = if bytes.trim_ascii_start().starts_with(b"[") {
        serde_json::from_slice(&bytes).unwrap_or_default()
    } else {
        serde_json::from_slice::<RawVersionedManaged>(&bytes)
            .map(|v| v.addons)
            .unwrap_or_default()
    };

    let mut out = HashMap::new();
    for a in raw_list {
        if a.name.is_empty() || !a.is_managed {
            continue;
        }
        let commit = {
            let trimmed = a.commit.trim();
            if trimmed.is_empty() { None } else { Some(trimmed.to_ascii_lowercase()) }
        };
        let icon = a
            .icon
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let cam = CamAddon {
            name: a.name.clone(),
            alias: a.alias,
            description: a.description,
            version: a.version,
            commit,
            author: a.author,
            repo: a.repo,
            branch: a.branch,
            icon,
            published_at: normalize_go_time(a.updated_at.as_deref()),
            dependencies: a.dependencies,
        };
        out.insert(a.name, cam);
    }
    out
}

/// Finds a root-level icon file (`icon.png`, `icon.webp`, `icon.jpg`, `icon.jpeg`,
/// case-insensitive) inside `folder` using the already-indexed `files` list
/// (no extra filesystem I/O). Returns the relative filename inside `folder`.
pub fn local_icon_rel<'a>(files: &'a [String], folder: &str) -> Option<&'a str> {
    if folder.is_empty() {
        return None;
    }
    let prefix = format!("{folder}/");
    const CANDIDATES: &[&str] = &["icon.png", "icon.webp", "icon.jpg", "icon.jpeg"];
    for wanted in CANDIDATES {
        for f in files {
            if f.len() == prefix.len() + wanted.len()
                && f[..prefix.len()].eq_ignore_ascii_case(&prefix)
                && f[prefix.len()..].eq_ignore_ascii_case(wanted)
            {
                return Some(&f[prefix.len()..]);
            }
        }
    }
    None
}

/// Scans `install_dir` for installed addon folders, cross-referencing `addons.txt`
/// and (optionally) `classic-addon-manager`'s `managed_addons.json`.
pub fn scan(install_dir: &Path, cam_managed_path: Option<&Path>) -> Vec<DetectedAddon> {
    if !install_dir.is_dir() {
        return Vec::new();
    }
    let addons_txt_names: HashSet<String> = addons_txt::list(install_dir)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| !n.eq_ignore_ascii_case("AddonUpdateNotification"))
        .collect();
    let addons_txt_lower: HashSet<String> = addons_txt_names.iter().map(|n| n.to_lowercase()).collect();

    let cam_managed = cam_managed_path.map(load_cam_managed).unwrap_or_default();
    let cam_by_lower: HashMap<String, &CamAddon> =
        cam_managed.values().map(|a| (a.name.to_lowercase(), a)).collect();

    let Ok(entries) = fs::read_dir(install_dir) else {
        return Vec::new();
    };

    let mut detected = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let folder = entry.file_name().to_string_lossy().into_owned();
        if is_ignored_dir(&folder) {
            continue;
        }

        let lower = folder.to_lowercase();
        let in_addons_txt = addons_txt_names.contains(&folder) || addons_txt_lower.contains(&lower);
        let cam_entry = cam_managed.get(&folder).or_else(|| cam_by_lower.get(&lower).copied());
        let main_lua_path = entry.path().join("main.lua");
        let has_main_lua = fs::symlink_metadata(&main_lua_path).is_ok();

        if !in_addons_txt && cam_entry.is_none() && !has_main_lua {
            continue;
        }

        let main_lua = main_lua::inspect_addon_dir(&entry.path());
        let files = list_files_under(install_dir, &folder);
        let readme = read_local_readme(&entry.path());
        let origin = match cam_entry {
            Some(cam) => DetectedOrigin::ClassicManager(Box::new(cam.clone())),
            None => DetectedOrigin::Manual,
        };
        detected.push(DetectedAddon {
            folder,
            install_dir: install_dir.to_path_buf(),
            in_addons_txt,
            files,
            readme,
            main_lua,
            origin,
        });
    }

    detected.sort_by_key(|a| a.folder.to_lowercase());
    detected
}

/// Reads `README.md` (case-insensitive) directly inside `addon_dir`, skipping
/// symlinks and files larger than [`crate::markdown::MAX_README_BYTES`].
pub fn read_local_readme(addon_dir: &Path) -> Option<String> {
    let entries = fs::read_dir(addon_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.eq_ignore_ascii_case("readme.md") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() || meta.len() == 0 || meta.len() as usize > crate::markdown::MAX_README_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else { continue };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if !text.trim().is_empty() {
            return Some(text);
        }
    }
    None
}

fn is_ignored_dir(name: &str) -> bool {
    name.starts_with('.')
        || name.eq_ignore_ascii_case("AddonUpdateNotification")
        || name.contains(".backup-")
        || name.contains(".failed-")
        || name.contains(".staging-")
}

/// Walks files under `install_dir/folder` (relative to `install_dir`, `/`-separated,
/// sorted), skipping symlinks and capping at [`MAX_LISTED_FILES`].
fn list_files_under(install_dir: &Path, folder: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![folder.to_string()];
    while let Some(rel_dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(install_dir.join(&rel_dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = format!("{rel_dir}/{name}");
            if ft.is_dir() {
                stack.push(rel);
            } else if ft.is_file() {
                out.push(rel);
                if out.len() >= MAX_LISTED_FILES {
                    out.sort();
                    return out;
                }
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_v1_and_legacy_cam_managed_addons_json() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("v1.json");
        fs::write(
            &v1,
            r#"{
                "version": 1,
                "addons": [
                    {
                        "name": "OpenAddon",
                        "alias": "Open Addon",
                        "description": "Cool addon",
                        "version": "v1.2.0",
                        "author": "dev",
                        "repo": "example/OpenAddon",
                        "isManaged": true,
                        "updatedAt": "2026-10-01T12:00:00Z",
                        "dependencies": ["CoreLib"]
                    },
                    {
                        "name": "Ignored",
                        "isManaged": false
                    }
                ]
            }"#,
        )
        .unwrap();
        let map = load_cam_managed(&v1);
        assert_eq!(map.len(), 1);
        let a = map.get("OpenAddon").unwrap();
        assert_eq!(a.alias, "Open Addon");
        assert_eq!(a.version, "v1.2.0");
        assert_eq!(a.published_at.as_deref(), Some("2026-10-01T12:00:00Z"));
        assert_eq!(a.dependencies, vec!["CoreLib"]);

        // Legacy bare JSON array (Go client) with zero timestamp and null fields.
        let legacy = dir.path().join("legacy.json");
        fs::write(
            &legacy,
            r#"[
                {
                    "name": "LegacyAddon",
                    "alias": null,
                    "version": "v0.9",
                    "isManaged": true,
                    "updatedAt": "0001-01-01T00:00:00Z",
                    "dependencies": null
                }
            ]"#,
        )
        .unwrap();
        let map = load_cam_managed(&legacy);
        let a = map.get("LegacyAddon").unwrap();
        assert_eq!(a.version, "v0.9");
        assert_eq!(a.published_at, None);
        assert!(a.dependencies.is_empty());
    }

    #[test]
    fn scans_manual_and_cam_addons_and_lists_files() {
        let dir = tempfile::tempdir().unwrap();
        let addons = dir.path().join("Addon");
        fs::create_dir_all(addons.join("CamAddon/.data")).unwrap();
        fs::write(addons.join("CamAddon/main.lua"), "cam").unwrap();
        fs::write(addons.join("CamAddon/.data/prefs.lua"), "p").unwrap();

        fs::create_dir_all(addons.join("ManualAddon/sub")).unwrap();
        fs::write(addons.join("ManualAddon/main.lua"), "manual").unwrap();
        fs::write(addons.join("ManualAddon/sub/helper.lua"), "h").unwrap();

        // Ignored folders: UpdateNotification, hidden, temp backup, and random folder without main.lua.
        fs::create_dir_all(addons.join("AddonUpdateNotification")).unwrap();
        fs::write(addons.join("AddonUpdateNotification/main.lua"), "notif").unwrap();
        fs::create_dir_all(addons.join(".hidden")).unwrap();
        fs::write(addons.join(".hidden/main.lua"), "x").unwrap();
        fs::create_dir_all(addons.join("RandomNonAddon")).unwrap();
        fs::write(addons.join("RandomNonAddon/notes.txt"), "hi").unwrap();

        fs::write(addons.join("addons.txt"), "CamAddon\nAddonUpdateNotification\n").unwrap();

        let cam_json = dir.path().join("managed_addons.json");
        fs::write(
            &cam_json,
            r#"{"version": 1, "addons": [{"name": "CamAddon", "alias": "CAM Addon", "version": "v2.0", "isManaged": true}]}"#,
        )
        .unwrap();

        let found = scan(&addons, Some(&cam_json));
        assert_eq!(found.len(), 2);

        assert_eq!(found[0].folder, "CamAddon");
        assert!(found[0].in_addons_txt);
        assert_eq!(found[0].files, vec!["CamAddon/.data/prefs.lua", "CamAddon/main.lua"]);
        assert!(matches!(found[0].origin, DetectedOrigin::ClassicManager(ref c) if c.version == "v2.0"));

        assert_eq!(found[1].folder, "ManualAddon");
        assert!(!found[1].in_addons_txt);
        assert_eq!(found[1].files, vec!["ManualAddon/main.lua", "ManualAddon/sub/helper.lua"]);
        assert_eq!(found[1].origin, DetectedOrigin::Manual);
        assert!(found[1].main_lua_problem().is_some(), "dummy non-returning main.lua is flagged");
    }

    #[test]
    fn parses_main_lua_metadata_and_detects_missing_or_invalid_main_lua() {
        let dir = tempfile::tempdir().unwrap();
        let addons = dir.path().join("Addon");
        fs::create_dir_all(addons.join("GoodManual")).unwrap();
        fs::write(
            addons.join("GoodManual/main.lua"),
            r#"
local addon = {
    name = "Good Manual",
    author = "Plushie",
    version = "1.4.2",
    desc = "Hand-installed addon."
}
return addon
"#,
        )
        .unwrap();
        fs::create_dir_all(addons.join("MissingMain")).unwrap();
        fs::write(addons.join("MissingMain/helper.lua"), "return {}").unwrap();
        fs::create_dir_all(addons.join("BrokenMain")).unwrap();
        fs::write(addons.join("BrokenMain/main.lua"), "print('no return')").unwrap();
        fs::write(addons.join("addons.txt"), "GoodManual\nMissingMain\nBrokenMain\n").unwrap();

        let found = scan(&addons, None);
        assert_eq!(found.len(), 3);

        let broken = found.iter().find(|d| d.folder == "BrokenMain").unwrap();
        assert!(matches!(broken.main_lua, MainLuaStatus::Invalid(_)));

        let good = found.iter().find(|d| d.folder == "GoodManual").unwrap();
        let meta = good.lua_meta().expect("valid main.lua");
        assert_eq!(meta.name.as_deref(), Some("Good Manual"));
        assert_eq!(meta.author.as_deref(), Some("Plushie"));
        assert_eq!(meta.version.as_deref(), Some("1.4.2"));
        assert_eq!(meta.description.as_deref(), Some("Hand-installed addon."));
        assert!(good.main_lua_problem().is_none());

        assert_eq!(
            local_icon_rel(
                &["MyAddon/main.lua".into(), "MyAddon/sub/icon.png".into(), "MyAddon/Icon.PNG".into()],
                "MyAddon",
            ),
            Some("Icon.PNG")
        );
        assert_eq!(
            local_icon_rel(&["MyAddon/main.lua".into(), "MyAddon/sub/icon.png".into()], "MyAddon"),
            None
        );

        let missing = found.iter().find(|d| d.folder == "MissingMain").unwrap();
        assert_eq!(missing.main_lua, MainLuaStatus::Missing);
        assert_eq!(missing.main_lua_problem().as_deref(), Some("Missing main.lua"));
    }
}
