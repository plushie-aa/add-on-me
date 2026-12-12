//! Scans the addon folder for manual installs and official `classic-addon-manager` installs (`managed_addons.json`).

use std::{
    collections::{HashMap, HashSet},
    fs::{self, Metadata},
    path::{Path, PathBuf},
    time::SystemTime,
};

use addon_shared::main_lua::{self, MainLuaInfo, MainLuaStatus};
use serde::Deserialize;

use crate::addons_txt;

const MAX_LISTED_FILES: usize = 5_000;
const MAX_SCAN_CACHE_ENTRIES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    size: u64,
    is_symlink: bool,
    is_file: bool,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl FileStamp {
    fn of(meta: &Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        FileStamp {
            modified: meta.modified().ok(),
            size: meta.len(),
            is_symlink: meta.file_type().is_symlink(),
            is_file: meta.is_file(),
            #[cfg(unix)]
            inode: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
        }
    }
}

struct CachedFolderScan {
    /// SHA-256 of sorted non-skipped relative paths (avoids keeping a full duplicate file list).
    rel_files_hash: [u8; 32],
    lua_stamps: Vec<(String, FileStamp)>,
    main_lua: MainLuaStatus,
}

fn hash_rel_files(rel_files: &[String]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for path in rel_files {
        hasher.update((path.len() as u64).to_le_bytes());
        hasher.update(path.as_bytes());
    }
    hasher.finalize().into()
}

/// In-memory stamp cache avoiding redundant `.lua` AST parsing.
#[derive(Default)]
pub struct ScanCache {
    entries: HashMap<(PathBuf, String), CachedFolderScan>,
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedOrigin {
    ClassicManager(Box<CamAddon>),
    Manual,
}

/// One addon folder found on disk in `install_dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedAddon {
    pub folder: String,
    pub install_dir: PathBuf,
    pub in_addons_txt: bool,
    /// Number of regular files found inside `folder` during the last scan (capped at `MAX_LISTED_FILES`).
    pub file_count: usize,
    /// Root-level `icon.{png,webp,jpg,jpeg}` filename (preserving on-disk case) when present.
    pub icon_file: Option<String>,
    /// Root `README.md` filename (preserving on-disk case) when present; read lazily via [`Self::read_readme`].
    pub readme_file: Option<String>,
    pub main_lua: MainLuaStatus,
    pub origin: DetectedOrigin,
}

impl DetectedAddon {
    /// Lazily reads the addon's root `README.md` from disk (capped at `MAX_README_BYTES`, no symlinks).
    pub fn read_readme(&self) -> Option<String> {
        let name = self.readme_file.as_deref()?;
        read_readme_file(&self.install_dir.join(&self.folder), name)
    }

    /// Lazily lists regular files under `install_dir/folder` (relative to `install_dir`, `/`-separated, sorted).
    pub fn list_files(&self) -> Vec<String> {
        list_addon_files(&self.install_dir, &self.folder)
    }

    pub fn lua_meta(&self) -> Option<&MainLuaInfo> {
        self.main_lua.info()
    }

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

/// `$CAM_CONFIG_DIR/managed_addons.json` or `<config_dir>/ClassicAddonManager/managed_addons.json`.
pub fn cam_managed_addons_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("CAM_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return Some(PathBuf::from(dir).join("managed_addons.json"));
    }
    dirs::config_dir().map(|d| d.join("ClassicAddonManager").join("managed_addons.json"))
}

use crate::{normalize_go_time, null_default};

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
    #[serde(deserialize_with = "null_default")]
    addons: Vec<RawCamAddon>,
}

const MAX_CAM_MANAGED_BYTES: u64 = 8 * 1024 * 1024;

/// Reads `classic-addon-manager`'s `managed_addons.json` (v1 or legacy array format); empty on error.
pub fn load_cam_managed(path: &Path) -> HashMap<String, CamAddon> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return HashMap::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_CAM_MANAGED_BYTES {
        return HashMap::new();
    }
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
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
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

/// Finds a root-level `icon.{png,webp,jpg,jpeg}` inside `folder` from the indexed `files` list.
pub fn local_icon_rel<'a>(files: &'a [String], folder: &str) -> Option<&'a str> {
    if folder.is_empty() {
        return None;
    }
    let folder_len = folder.len();
    let mut best: Option<(usize, &'a str)> = None;
    for f in files {
        if f.len() <= folder_len + 1 || f.as_bytes().get(folder_len) != Some(&b'/') {
            continue;
        }
        let Some(head) = f.get(..folder_len) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(folder) {
            continue;
        }
        let Some(tail) = f.get(folder_len + 1..) else {
            continue;
        };
        if let Some(rank) = icon_candidate_rank(tail) {
            if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                best = Some((rank, tail));
                if rank == 0 {
                    break;
                }
            }
        }
    }
    best.map(|(_, rel)| rel)
}

#[cfg(test)]
pub fn scan(install_dir: &Path, cam_managed_path: Option<&Path>) -> Vec<DetectedAddon> {
    scan_cached(install_dir, cam_managed_path, &mut ScanCache::default())
}

/// Scans `install_dir` for addon folders, reusing cached Lua AST and README results when stamps match.
pub fn scan_cached(install_dir: &Path, cam_managed_path: Option<&Path>, cache: &mut ScanCache) -> Vec<DetectedAddon> {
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
    let cam_by_lower: HashMap<String, &CamAddon> = cam_managed.values().map(|a| (a.name.to_lowercase(), a)).collect();

    let Ok(entries) = fs::read_dir(install_dir) else {
        return Vec::new();
    };

    let mut candidates: Vec<(String, PathBuf, bool, Option<&CamAddon>)> = Vec::new();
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
        candidates.push((folder, entry.path(), in_addons_txt, cam_entry));
    }

    let prev_entries = &cache.entries;
    let scan_one = |(folder, addon_dir, in_addons_txt, cam_entry): &(String, PathBuf, bool, Option<&CamAddon>)| {
        let main_lua_meta = fs::symlink_metadata(addon_dir.join("main.lua")).ok().or_else(|| {
            fs::read_dir(addon_dir).ok().and_then(|rd| {
                rd.flatten().find_map(|e| {
                    let name = e.file_name();
                    name.to_str()
                        .filter(|s| s.eq_ignore_ascii_case("main.lua"))
                        .and_then(|_| fs::symlink_metadata(e.path()).ok())
                })
            })
        });
        if !in_addons_txt && cam_entry.is_none() && main_lua_meta.is_none() {
            return None;
        }

        // Single directory walk collects the full file list, non-skipped paths for
        // Lua require validation, stamps for every `.lua` script, and any root `README.md` filename.
        let walked = walk_addon_dir(install_dir, folder);
        let rel_files_hash = hash_rel_files(&walked.rel_files);
        let cache_key = (install_dir.to_path_buf(), folder.clone());
        let (main_lua, cache_hit) = if let Some(prev) = prev_entries.get(&cache_key) {
            if prev.rel_files_hash == rel_files_hash && prev.lua_stamps == walked.lua_stamps {
                (prev.main_lua.clone(), true)
            } else {
                (
                    main_lua::inspect_addon_dir_with_files(addon_dir, &walked.rel_files),
                    false,
                )
            }
        } else {
            (
                main_lua::inspect_addon_dir_with_files(addon_dir, &walked.rel_files),
                false,
            )
        };

        let origin = match cam_entry {
            Some(cam) => DetectedOrigin::ClassicManager(Box::new((*cam).clone())),
            None => DetectedOrigin::Manual,
        };
        let addon = DetectedAddon {
            folder: folder.clone(),
            install_dir: install_dir.to_path_buf(),
            in_addons_txt: *in_addons_txt,
            file_count: walked.file_count,
            icon_file: walked.icon_file,
            readme_file: walked.readme_file,
            main_lua: main_lua.clone(),
            origin,
        };
        let cache_update = (!cache_hit).then_some((
            cache_key,
            CachedFolderScan {
                rel_files_hash,
                lua_stamps: walked.lua_stamps,
                main_lua,
            },
        ));
        Some((folder.clone(), addon, cache_update))
    };

    let scanned_results: Vec<_> = if candidates.len() >= 8 {
        let workers = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
        let chunk_size = candidates.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = candidates
                .chunks(chunk_size)
                .map(|chunk| s.spawn(|| chunk.iter().filter_map(scan_one).collect::<Vec<_>>()))
                .collect();
            let mut out = Vec::with_capacity(candidates.len());
            for h in handles {
                out.extend(h.join().expect("detected scan worker panicked"));
            }
            out
        })
    } else {
        candidates.iter().filter_map(scan_one).collect()
    };

    let mut detected = Vec::with_capacity(scanned_results.len());
    let mut live_folders: HashSet<String> = HashSet::with_capacity(scanned_results.len());
    for (folder, addon, cache_update) in scanned_results {
        live_folders.insert(folder);
        if let Some((cache_key, entry)) = cache_update {
            if cache.entries.len() >= MAX_SCAN_CACHE_ENTRIES && !cache.entries.contains_key(&cache_key) {
                cache.entries.clear();
            }
            cache.entries.insert(cache_key, entry);
        }
        detected.push(addon);
    }

    cache
        .entries
        .retain(|(dir, folder), _| dir == install_dir && live_folders.contains(folder));

    detected.sort_by_key(|a| a.folder.to_lowercase());
    detected
}

struct WalkedAddonDir {
    file_count: usize,
    icon_file: Option<String>,
    rel_files: Vec<String>,
    lua_stamps: Vec<(String, FileStamp)>,
    readme_file: Option<String>,
}

fn icon_candidate_rank(name: &str) -> Option<usize> {
    const CANDIDATES: &[&str] = &["icon.png", "icon.webp", "icon.jpg", "icon.jpeg"];
    CANDIDATES.iter().position(|c| name.eq_ignore_ascii_case(c))
}

const MAX_SCAN_DEPTH: usize = 32;

enum WalkAction {
    Continue,
    Descend(bool),
    Stop,
}

fn walk_dir_dfs(
    root: &Path,
    max_depth: usize,
    mut on_entry: impl FnMut(&str, &str, &str, &fs::DirEntry, fs::FileType, bool) -> WalkAction,
) {
    let mut stack: Vec<(String, usize, bool)> = vec![(String::new(), 0, false)];
    while let Some((sub_dir, depth, skipped)) = stack.pop() {
        let cur_dir = if sub_dir.is_empty() {
            root.to_path_buf()
        } else {
            root.join(&sub_dir)
        };
        let Ok(entries) = fs::read_dir(&cur_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let sub_rel = if sub_dir.is_empty() {
                name.clone()
            } else {
                format!("{sub_dir}/{name}")
            };
            match on_entry(&sub_dir, &name, &sub_rel, &entry, ft, skipped) {
                WalkAction::Continue => {}
                WalkAction::Descend(child_skipped) => {
                    if depth < max_depth {
                        stack.push((sub_rel, depth + 1, child_skipped));
                    }
                }
                WalkAction::Stop => return,
            }
        }
    }
}

/// Walks `install_dir/folder` once without following symlinks.
fn walk_addon_dir(install_dir: &Path, folder: &str) -> WalkedAddonDir {
    let mut file_count = 0usize;
    let mut icon_file: Option<(usize, String)> = None;
    let mut rel_files = Vec::new();
    let mut lua_stamps = Vec::new();
    let mut readme_file: Option<String> = None;

    walk_dir_dfs(
        &install_dir.join(folder),
        MAX_SCAN_DEPTH,
        |sub_dir, name, sub_rel, entry, ft, skipped| {
            // Never descend into VCS or macOS metadata directories.
            if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case("__macosx") {
                return WalkAction::Continue;
            }
            let child_skipped = skipped || name.eq_ignore_ascii_case(".data");
            if ft.is_symlink() {
                // Record symlinked `.lua` files (including any case of `main.lua`) in `rel_files` +
                // `lua_stamps` so `inspect_addon_dir_with_files` explicitly rejects them as Invalid.
                if !child_skipped && main_lua::is_lua_rel_path(sub_rel) && rel_files.len() < MAX_LISTED_FILES {
                    if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                        rel_files.push(sub_rel.to_string());
                        lua_stamps.push((sub_rel.to_string(), FileStamp::of(&meta)));
                    }
                }
                return WalkAction::Continue;
            }
            if ft.is_dir() {
                return if !child_skipped || file_count < MAX_LISTED_FILES {
                    WalkAction::Descend(child_skipped)
                } else {
                    WalkAction::Continue
                };
            }
            if ft.is_file() {
                if file_count < MAX_LISTED_FILES {
                    file_count += 1;
                }
                if sub_dir.is_empty() {
                    if let Some(rank) = icon_candidate_rank(name) {
                        if icon_file.as_ref().is_none_or(|(best, _)| rank < *best) {
                            icon_file = Some((rank, name.to_string()));
                        }
                    }
                    if name.eq_ignore_ascii_case("readme.md") && readme_file.is_none() {
                        if let Ok(meta) = entry.metadata() {
                            if meta.is_file()
                                && meta.len() > 0
                                && meta.len() as usize <= crate::markdown::MAX_README_BYTES
                            {
                                readme_file = Some(name.to_string());
                            }
                        }
                    }
                }
                if !child_skipped && rel_files.len() < MAX_LISTED_FILES {
                    if main_lua::is_lua_rel_path(sub_rel) {
                        if let Ok(meta) = entry.metadata() {
                            lua_stamps.push((sub_rel.to_string(), FileStamp::of(&meta)));
                        }
                    }
                    rel_files.push(sub_rel.to_string());
                }
            }
            WalkAction::Continue
        },
    );

    rel_files.sort();
    lua_stamps.sort_by(|a, b| a.0.cmp(&b.0));
    WalkedAddonDir {
        file_count,
        icon_file: icon_file.map(|(_, name)| name),
        rel_files,
        lua_stamps,
        readme_file,
    }
}

fn list_addon_files(install_dir: &Path, folder: &str) -> Vec<String> {
    let mut files = Vec::new();
    walk_dir_dfs(&install_dir.join(folder), MAX_SCAN_DEPTH, |_, _, sub_rel, _, ft, _| {
        if ft.is_symlink() {
            WalkAction::Continue
        } else if ft.is_dir() {
            WalkAction::Descend(false)
        } else if ft.is_file() {
            files.push(format!("{folder}/{sub_rel}"));
            if files.len() >= MAX_LISTED_FILES {
                WalkAction::Stop
            } else {
                WalkAction::Continue
            }
        } else {
            WalkAction::Continue
        }
    });
    files.sort();
    files
}

fn read_readme_file(addon_dir: &Path, name: &str) -> Option<String> {
    let path = addon_dir.join(name);
    let bytes =
        addon_shared::read_bounded_no_symlink(&path, crate::markdown::MAX_README_BYTES as u64, "README.md").ok()?;
    if bytes.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (!text.trim().is_empty()).then_some(text)
}

fn is_ignored_dir(name: &str) -> bool {
    name.starts_with('.')
        || name.eq_ignore_ascii_case("AddonUpdateNotification")
        || name.contains(".backup-")
        || name.contains(".failed-")
        || name.contains(".staging-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::write_file;

    #[test]
    fn reads_v1_and_legacy_cam_managed_addons_json() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("v1.json");
        write_file(
            &v1,
            r#"{
                "version": 1,
                "addons": [
                    {
                        "name": "OpenAddon", "alias": "Open Addon", "description": "Cool addon",
                        "version": "v1.2.0", "author": "dev", "repo": "example/OpenAddon",
                        "isManaged": true, "updatedAt": "2026-10-01T12:00:00Z", "dependencies": ["CoreLib"]
                    },
                    { "name": "Ignored", "isManaged": false }
                ]
            }"#,
        );
        let map = load_cam_managed(&v1);
        assert_eq!(map.len(), 1);
        let a = map.get("OpenAddon").unwrap();
        assert_eq!(
            (a.alias.as_str(), a.version.as_str(), a.published_at.as_deref()),
            ("Open Addon", "v1.2.0", Some("2026-10-01T12:00:00Z"))
        );
        assert_eq!(a.dependencies, vec!["CoreLib"]);

        let legacy = dir.path().join("legacy.json");
        write_file(
            &legacy,
            r#"[{"name": "LegacyAddon", "alias": null, "version": "v0.9", "isManaged": true, "updatedAt": "0001-01-01T00:00:00Z", "dependencies": null}]"#,
        );
        let map = load_cam_managed(&legacy);
        let a = map.get("LegacyAddon").unwrap();
        assert_eq!((a.version.as_str(), a.published_at.as_deref()), ("v0.9", None));
        assert!(a.dependencies.is_empty());
    }

    #[test]
    fn scans_manual_and_cam_addons_and_lists_files() {
        let dir = tempfile::tempdir().unwrap();
        let addons = dir.path().join("Addon");
        for (rel, body) in [
            ("CamAddon/main.lua", "cam"),
            ("CamAddon/.data/prefs.lua", "p"),
            ("ManualAddon/main.lua", "manual"),
            ("ManualAddon/sub/helper.lua", "h"),
            ("AddonUpdateNotification/main.lua", "notif"),
            (".hidden/main.lua", "x"),
            ("RandomNonAddon/notes.txt", "hi"),
            ("addons.txt", "CamAddon\nAddonUpdateNotification\n"),
        ] {
            write_file(addons.join(rel), body);
        }
        let cam_json = dir.path().join("managed_addons.json");
        write_file(
            &cam_json,
            r#"{"version": 1, "addons": [{"name": "CamAddon", "alias": "CAM Addon", "version": "v2.0", "isManaged": true}]}"#,
        );

        let found = scan(&addons, Some(&cam_json));
        assert_eq!(found.len(), 2);

        assert_eq!(
            (found[0].folder.as_str(), found[0].in_addons_txt, found[0].file_count),
            ("CamAddon", true, 2)
        );
        assert_eq!(
            found[0].list_files(),
            vec!["CamAddon/.data/prefs.lua", "CamAddon/main.lua"]
        );
        assert!(matches!(found[0].origin, DetectedOrigin::ClassicManager(ref c) if c.version == "v2.0"));

        assert_eq!(
            (found[1].folder.as_str(), found[1].in_addons_txt, found[1].file_count),
            ("ManualAddon", false, 2)
        );
        assert_eq!(
            found[1].list_files(),
            vec!["ManualAddon/main.lua", "ManualAddon/sub/helper.lua"]
        );
        assert_eq!(found[1].origin, DetectedOrigin::Manual);
        assert!(found[1].main_lua_problem().is_some());
    }

    #[test]
    fn parses_main_lua_metadata_and_detects_missing_or_invalid_main_lua() {
        let dir = tempfile::tempdir().unwrap();
        let addons = dir.path().join("Addon");
        write_file(
            addons.join("GoodManual/main.lua"),
            "local addon = { name = \"Good Manual\", author = \"Plushie\", version = \"1.4.2\", desc = \"Hand-installed addon.\" }\nreturn addon\n",
        );
        write_file(addons.join("MissingMain/helper.lua"), "return {}");
        write_file(addons.join("BrokenMain/main.lua"), "print('no return')");
        write_file(addons.join("addons.txt"), "GoodManual\nMissingMain\nBrokenMain\n");

        let found = scan(&addons, None);
        assert_eq!(found.len(), 3);
        let by = |name: &str| found.iter().find(|d| d.folder == name).unwrap();

        assert!(matches!(by("BrokenMain").main_lua, MainLuaStatus::Invalid(_)));

        let good = by("GoodManual");
        let meta = good.lua_meta().expect("valid main.lua");
        assert_eq!(
            (
                meta.name.as_deref(),
                meta.author.as_deref(),
                meta.version.as_deref(),
                meta.description.as_deref()
            ),
            (
                Some("Good Manual"),
                Some("Plushie"),
                Some("1.4.2"),
                Some("Hand-installed addon.")
            )
        );
        assert!(good.main_lua_problem().is_none());

        assert_eq!(
            local_icon_rel(
                &[
                    "MyAddon/main.lua".into(),
                    "MyAddon/sub/icon.png".into(),
                    "MyAddon/Icon.PNG".into()
                ],
                "MyAddon"
            ),
            Some("Icon.PNG")
        );
        assert_eq!(
            local_icon_rel(&["MyAddon/main.lua".into(), "MyAddon/sub/icon.png".into()], "MyAddon"),
            None
        );

        let missing = by("MissingMain");
        assert_eq!(
            (&missing.main_lua, missing.main_lua_problem().as_deref()),
            (&MainLuaStatus::Missing, Some("Missing main.lua"))
        );
    }

    #[test]
    fn scan_cached_reuses_unchanged_and_invalidates_on_edit() {
        let dir = tempfile::tempdir().unwrap();
        let addons = dir.path().join("Addon");
        write_file(
            addons.join("FastAddon/main.lua"),
            "return { name = 'Fast', version = '1.0', OnLoad = function() end }\n",
        );
        write_file(addons.join("FastAddon/README.md"), "# Initial README\n");
        write_file(addons.join("addons.txt"), "FastAddon\n");

        let mut cache = ScanCache::default();
        let first = scan_cached(&addons, None, &mut cache);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].lua_meta().and_then(|m| m.version.as_deref()), Some("1.0"));
        assert_eq!(first[0].read_readme().as_deref(), Some("# Initial README\n"));
        assert_eq!(scan_cached(&addons, None, &mut cache), first);

        write_file(
            addons.join("FastAddon/main.lua"),
            "return { name = 'Fast', version = '2.0.1', OnLoad = function() end }\n",
        );
        write_file(
            addons.join("FastAddon/README.md"),
            "# Updated README with more content\n",
        );
        let third = scan_cached(&addons, None, &mut cache);
        assert_eq!(third[0].lua_meta().and_then(|m| m.version.as_deref()), Some("2.0.1"));
        assert_eq!(
            third[0].read_readme().as_deref(),
            Some("# Updated README with more content\n")
        );
    }

    #[test]
    fn uppercase_main_lua_symlink_invalidation_and_parallel_scan() {
        let dir = tempfile::tempdir().unwrap();
        let addons = dir.path().join("Addon");
        for i in 0..9 {
            write_file(
                addons.join(format!("Mod_{i:02}/main.lua")),
                format!("return {{ name = 'Mod {i}', version = '1.{i}', OnLoad = function() end }}\n"),
            );
        }
        let upper_dir = addons.join("UpperMain");
        write_file(
            upper_dir.join("Main.lua"),
            "return { name = 'Upper Case', version = '0.9', OnLoad = function() end }\n",
        );

        let mut cache = ScanCache::default();
        let found = scan_cached(&addons, None, &mut cache);
        assert_eq!(found.len(), 10);
        let upper = found.iter().find(|d| d.folder == "UpperMain").unwrap();
        assert!(!upper.in_addons_txt);
        assert_eq!(upper.lua_meta().and_then(|m| m.name.as_deref()), Some("Upper Case"));

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let external = outside.path().join("ext.lua");
            write_file(&external, "return { name = 'Escaped', OnLoad = function() end }\n");
            fs::remove_file(upper_dir.join("Main.lua")).unwrap();
            std::os::unix::fs::symlink(&external, upper_dir.join("Main.lua")).unwrap();

            let rescan = scan_cached(&addons, None, &mut cache);
            let upper_after = rescan.iter().find(|d| d.folder == "UpperMain").unwrap();
            assert!(
                matches!(upper_after.main_lua, MainLuaStatus::Invalid(_)),
                "{:?}",
                upper_after.main_lua
            );
        }
    }
}
