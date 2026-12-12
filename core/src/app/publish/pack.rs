//! Packing a local addon folder into a validated zip archive.

use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use addon_shared::{clean_rel_path, is_skipped_pack_name, main_lua, publish::MAX_PUBLISH_ZIP_BYTES};
use anyhow::{anyhow, bail, Context, Result};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

use super::*;
use crate::installer;

/// Packs a local addon folder into an in-memory `.zip` archive rooted at `<expected_folder>/...`.
#[cfg(test)]
pub fn pack_folder_to_zip_bytes(dir_path: &Path, expected_folder: &str) -> Result<Vec<u8>> {
    pack_folder_to_zip_bytes_excluding(dir_path, expected_folder, &[])
}

pub(super) fn sync_paths_overlap_ci(a: &str, b: &str) -> bool {
    let al = a.trim_end_matches('/').to_ascii_lowercase();
    let bl = b.trim_end_matches('/').to_ascii_lowercase();
    al == bl || al.starts_with(&format!("{bl}/")) || bl.starts_with(&format!("{al}/"))
}

/// Packs a local addon folder into an in-memory `.zip` archive rooted at `<expected_folder>/...`,
/// omitting any files whose packed path matches or overlaps `excluded_targets` (e.g. synced files
/// uploaded separately so they do not collide with the zip archive).
pub fn pack_folder_to_zip_bytes_excluding(
    dir_path: &Path,
    expected_folder: &str,
    excluded_targets: &[String],
) -> Result<Vec<u8>> {
    if expected_folder.is_empty()
        || expected_folder.contains('/')
        || expected_folder.contains('\\')
        || clean_rel_path(expected_folder).as_deref() != Some(expected_folder)
    {
        bail!("Invalid in-game folder name {expected_folder:?}.");
    }
    if let Some(why) = installer::name_problem(expected_folder) {
        bail!("In-game folder name {expected_folder:?} is not allowed: {why}");
    }
    if expected_folder.eq_ignore_ascii_case(".data")
        || expected_folder.eq_ignore_ascii_case(".git")
        || expected_folder.eq_ignore_ascii_case("__macosx")
    {
        bail!("In-game folder name {expected_folder:?} is reserved.");
    }

    let (addon_dir, _) = resolve_addon_folder(dir_path)?;
    let mut files = collect_folder_files(&addon_dir)?;
    if files.is_empty() {
        bail!("Addon folder {} contains no files.", addon_dir.display());
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut buf = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut buf);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);
        let mut written_unpacked: u64 = 0;
        let mut seen_entries: std::collections::HashSet<String> = std::collections::HashSet::with_capacity(files.len());
        for (rel, full) in &files {
            let meta = std::fs::symlink_metadata(full).with_context(|| format!("inspecting {}", full.display()))?;
            if meta.file_type().is_symlink() {
                bail!("refusing to pack symlink {}", full.display());
            }
            if !meta.is_file() {
                bail!("{} is not a regular file", full.display());
            }
            // Normalize top-level `Main.lua` (on case-insensitive Windows) to canonical lowercase `main.lua`.
            let pack_rel = if rel.eq_ignore_ascii_case("main.lua") {
                "main.lua"
            } else {
                rel.as_str()
            };
            let entry_name = format!("{expected_folder}/{pack_rel}");
            if !seen_entries.insert(entry_name.to_ascii_lowercase()) {
                bail!(
                    "Addon folder contains duplicate or case-colliding files for {entry_name:?} (remove duplicate Main.lua / main.lua)."
                );
            }
            if excluded_targets
                .iter()
                .any(|excl| sync_paths_overlap_ci(&entry_name, excl))
            {
                continue;
            }
            writer
                .start_file(&entry_name, options)
                .with_context(|| format!("adding {entry_name} to zip"))?;
            let remaining = MAX_FOLDER_UNPACKED_BYTES.saturating_sub(written_unpacked);
            let src = std::fs::File::open(full).with_context(|| format!("reading {}", full.display()))?;
            let copied = std::io::copy(&mut src.take(remaining.saturating_add(1)), &mut writer)
                .with_context(|| format!("writing {entry_name} to zip"))?;
            written_unpacked = written_unpacked.saturating_add(copied);
            if written_unpacked > MAX_FOLDER_UNPACKED_BYTES {
                bail!(
                    "Addon folder exceeds the {} MiB unpacked limit.",
                    MAX_FOLDER_UNPACKED_BYTES / (1024 * 1024)
                );
            }
        }
        writer.finish().context("finishing addon zip")?;
    }
    let zip_bytes = buf.into_inner();
    if zip_bytes.len() > MAX_PUBLISH_ZIP_BYTES {
        bail!(
            "Zipped addon folder exceeds the {} MiB upload limit.",
            MAX_PUBLISH_ZIP_BYTES / (1024 * 1024)
        );
    }
    Ok(zip_bytes)
}

/// Finds a top-level `main.lua` inside `dir` case-insensitively, refusing symlinks.
fn has_direct_main_lua(dir: &Path) -> Result<bool> {
    let entries = std::fs::read_dir(dir).with_context(|| format!("reading folder {}", dir.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("listing folder {}", dir.display()))?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if !name.eq_ignore_ascii_case("main.lua") {
            continue;
        }
        let path = entry.path();
        let m = std::fs::symlink_metadata(&path).with_context(|| format!("inspecting {}", path.display()))?;
        if m.file_type().is_symlink() {
            bail!("refusing to follow symlink {}", path.display());
        }
        if m.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn resolve_addon_folder(dir_path: &Path) -> Result<(PathBuf, String)> {
    let meta =
        std::fs::symlink_metadata(dir_path).with_context(|| format!("inspecting folder {}", dir_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlink folder {}", dir_path.display());
    }
    if !meta.is_dir() {
        bail!("{} is not a folder", dir_path.display());
    }

    if has_direct_main_lua(dir_path)? {
        let root = folder_display_name(dir_path)?;
        return Ok((dir_path.to_path_buf(), root));
    }

    // If the picked folder wraps a single addon folder (e.g. an extracted release archive),
    // accept it unambiguously when there are no top-level .lua files and exactly one child folder has main.lua.
    let mut has_root_lua = false;
    let mut candidate_dirs: Vec<(PathBuf, String)> = Vec::new();
    let entries = std::fs::read_dir(dir_path).with_context(|| format!("reading folder {}", dir_path.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("listing folder {}", dir_path.display()))?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if is_skipped_pack_name(name) {
            continue;
        }
        let path = entry.path();
        let Ok(m) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_file() && main_lua::is_lua_rel_path(name) {
            has_root_lua = true;
        } else if m.is_dir() && has_direct_main_lua(&path).unwrap_or(false) {
            candidate_dirs.push((path, name.to_string()));
        }
    }
    if !has_root_lua && candidate_dirs.len() == 1 {
        let (child_path, child_name) = candidate_dirs.pop().unwrap();
        validate_folder_name(&child_name)?;
        return Ok((child_path, child_name));
    }
    if candidate_dirs.len() > 1 {
        bail!(
            "Folder {} contains multiple addon folders; select the single addon folder containing main.lua.",
            dir_path.display()
        );
    }
    bail!(
        "Folder {} does not contain main.lua (choose the addon folder containing main.lua).",
        dir_path.display()
    );
}

fn folder_display_name(dir_path: &Path) -> Result<String> {
    let canonical = dir_path.canonicalize().unwrap_or_else(|_| dir_path.to_path_buf());
    let name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Could not determine folder name for {}.", dir_path.display()))?
        .to_string();
    validate_folder_name(&name)?;
    Ok(name)
}

fn validate_folder_name(name: &str) -> Result<()> {
    if name.contains('/') || name.contains('\\') || clean_rel_path(name).as_deref() != Some(name) {
        bail!("Folder name {name:?} is not a valid in-game addon folder name.");
    }
    if let Some(why) = installer::name_problem(name) {
        bail!("Folder name {name:?} is not allowed: {why}");
    }
    if is_skipped_pack_name(name) {
        bail!("Folder name {name:?} is reserved and cannot be published.");
    }
    Ok(())
}

pub(super) fn collect_folder_files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let walked = addon_shared::collect_addon_pack_files(
        dir,
        &addon_shared::PackWalkOptions {
            max_files: MAX_FOLDER_PACK_FILES,
            max_depth: MAX_FOLDER_PACK_DEPTH,
            max_unpacked_bytes: Some(MAX_FOLDER_UNPACKED_BYTES),
            symlinks: addon_shared::PackSymlinkPolicy::Reject,
            reject_special_files: true,
        },
    )?;
    Ok(walked.files)
}
