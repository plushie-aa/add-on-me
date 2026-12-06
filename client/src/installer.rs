//! Atomic addon zip extraction, `.data/` preservation, synced files, and removal.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs,
    io::{self, Cursor, Read, Write},
    path::{Component, Path, PathBuf},
};

use addon_shared::main_lua::{self, MainLuaInfo};
use anyhow::{bail, Context, Result};
use zip::ZipArchive;

pub const MAX_ENTRIES: usize = 20_000;
pub const MAX_UNPACKED_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Callback run after the atomic directory swap; returning `Err` rolls back the swap.
pub type CommitFn<'a> = &'a dyn Fn(&[String]) -> Result<()>;

/// Validates a zip archive (safety rules + single top-level folder with valid `main.lua`) for [`install_scanned`].
pub fn inspect_zip(zip_bytes: &[u8]) -> Result<ScannedArchive> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("not a valid zip file")?;
    scan_archive(&mut archive)
}

#[allow(dead_code)]
pub fn inspect_zip_main_lua(zip_bytes: &[u8]) -> Result<MainLuaInfo> {
    Ok(inspect_zip(zip_bytes)?.main_lua)
}

pub struct ScannedArchive {
    root_name: String,
    main_lua: MainLuaInfo,
    all_files: Vec<(usize, String)>,
    all_dirs: Vec<String>,
}

impl ScannedArchive {
    pub fn main_lua(&self) -> &MainLuaInfo {
        &self.main_lua
    }

    pub fn root_name(&self) -> &str {
        &self.root_name
    }
}

fn scan_archive(archive: &mut ZipArchive<Cursor<&[u8]>>) -> Result<ScannedArchive> {
    if archive.len() > MAX_ENTRIES {
        bail!("the zip holds {} entries, more than the {MAX_ENTRIES} allowed", archive.len());
    }
    let mut unpacked: u64 = 0;
    let mut all_files: Vec<(usize, String)> = Vec::new();
    let mut all_dirs: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    let mut roots: HashMap<String, usize> = HashMap::new();

    for i in 0..archive.len() {
        let entry = archive.by_index(i).context("reading the zip")?;
        unpacked = unpacked.saturating_add(entry.size());
        if unpacked > MAX_UNPACKED_BYTES {
            bail!("the zip would unpack to more than the {} GB allowed", MAX_UNPACKED_BYTES >> 30);
        }
        let kind = entry_kind(&entry);
        if kind == EntryKind::Other || entry.is_symlink() {
            bail!(
                "the zip contains a symbolic link or special file ({}), which is not allowed",
                entry_name(&entry)
            );
        }
        let rel = entry
            .enclosed_name()
            .and_then(|p| to_rel_string(&p))
            .with_context(|| format!("the zip contains an unsafe path: {:?}", entry_name(&entry)))?;
        if let Some(problem) = name_problem(&rel) {
            bail!("the zip contains a file name that is not allowed ({rel:?}: {problem})");
        }
        match kind {
            EntryKind::Dir => {
                all_dirs.push(rel);
            }
            EntryKind::File => {
                // Guard against case-insensitive collisions on Windows/macOS.
                if seen.insert(rel.to_lowercase()) {
                    if let Some((top, "main.lua")) = rel.split_once('/') {
                        roots.insert(top.to_string(), i);
                    }
                    all_files.push((i, rel));
                } else if !all_files.iter().any(|(_, r)| *r == rel) {
                    bail!("the zip contains two files whose names differ only in upper/lower case ({rel:?})");
                }
            }
            EntryKind::Other => unreachable!(),
        }
    }

    let mut root_names: Vec<String> = roots.keys().cloned().collect();
    root_names.sort();
    let mut roots_iter = root_names.into_iter();
    let Some(root_name) = roots_iter.next() else {
        bail!("invalid archive: no top-level folder contains main.lua");
    };
    if let Some(second) = roots_iter.next() {
        bail!(
            "invalid archive: more than one top-level folder contains main.lua: {:?} and {:?}",
            root_name,
            second
        );
    }

    const MAX_TOTAL_LUA_BYTES: u64 = 32 * 1024 * 1024;
    const MAX_LUA_SCRIPTS: usize = 512;

    let read_zip_lua = |archive: &mut ZipArchive<Cursor<&[u8]>>, idx: usize, label: &str| -> Result<Vec<u8>> {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("reading {label} from the zip"))?;
        let declared = entry.size();
        if declared > main_lua::MAX_MAIN_LUA_BYTES as u64 {
            bail!(
                "{label} is larger than {} MiB",
                main_lua::MAX_MAIN_LUA_BYTES / (1024 * 1024)
            );
        }
        let mut bytes = Vec::with_capacity((declared as usize).min(64 * 1024));
        io::Read::take(&mut entry, declared.saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading {label} from the zip"))?;
        if bytes.len() as u64 > declared {
            bail!("a file in the zip is larger than the zip says");
        }
        if bytes.len() > main_lua::MAX_MAIN_LUA_BYTES {
            bail!(
                "{label} is larger than {} MiB",
                main_lua::MAX_MAIN_LUA_BYTES / (1024 * 1024)
            );
        }
        Ok(bytes)
    };

    let main_lua_idx = roots[&root_name];
    let main_bytes = read_zip_lua(archive, main_lua_idx, "main.lua")?;

    let prefix = format!("{root_name}/");
    let mut sub_files: Vec<String> = Vec::new();
    let mut extra_lints: Vec<(String, main_lua::ScriptLint)> = Vec::new();
    let mut total_lua_bytes: u64 = main_bytes.len() as u64;
    for (idx, rel) in &all_files {
        let Some(sub) = rel.strip_prefix(&prefix) else {
            continue;
        };
        if main_lua::is_skipped_addon_subpath(sub) {
            continue;
        }
        sub_files.push(sub.to_string());
        if !sub.eq_ignore_ascii_case("main.lua") && main_lua::is_lua_rel_path(sub) {
            if extra_lints.len() >= MAX_LUA_SCRIPTS {
                bail!("archive contains too many Lua scripts (limit {MAX_LUA_SCRIPTS})");
            }
            let bytes = read_zip_lua(archive, *idx, rel)?;
            total_lua_bytes = total_lua_bytes.saturating_add(bytes.len() as u64);
            if total_lua_bytes > MAX_TOTAL_LUA_BYTES {
                bail!("archive contains too much Lua source code");
            }
            let lint = main_lua::lint_lua_script(&bytes).map_err(|why| {
                anyhow::anyhow!(
                    "invalid archive: {root_name} is not a valid ArcheAge Classic addon ({sub}: {why})"
                )
            })?;
            extra_lints.push((sub.to_string(), lint));
        }
    }

    let main_lua = main_lua::finalize_addon_validation(&root_name, &main_bytes, &sub_files, extra_lints)
        .map_err(|why| {
            anyhow::anyhow!(
                "invalid archive: {root_name} is not a valid ArcheAge Classic addon ({why})"
            )
        })?;

    Ok(ScannedArchive {
        root_name,
        main_lua,
        all_files,
        all_dirs,
    })
}

#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub fn install(
    zip_bytes: &[u8],
    dest: &Path,
    addon_path: &str,
    previous_path: Option<&str>,
    keep_synced: &[String],
    other_paths: &HashMap<String, String>,
    reserved: &HashSet<String>,
    commit: Option<CommitFn<'_>>,
) -> Result<Vec<String>> {
    if addon_path.is_empty() {
        bail!("the addon has no folder (path)");
    }
    check_addon_path(addon_path, other_paths)?;
    check_no_symlinks(dest, addon_path)?;
    let dest_addon = dest.join(addon_path);
    if fs::symlink_metadata(&dest_addon).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a symbolic link; the manager does not replace links", dest_addon.display());
    }
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("the download is not a valid zip file")?;
    let scanned = scan_archive(&mut archive)?;
    install_scanned_archive(
        &mut archive,
        scanned,
        dest,
        addon_path,
        previous_path,
        keep_synced,
        other_paths,
        reserved,
        commit,
    )
}

/// Extracts a pre-validated [`ScannedArchive`] into `dest/addon_path`, preserving `.data/` and swapping atomically.
#[allow(clippy::too_many_arguments)]
pub fn install_scanned(
    zip_bytes: &[u8],
    scanned: ScannedArchive,
    dest: &Path,
    addon_path: &str,
    previous_path: Option<&str>,
    keep_synced: &[String],
    other_paths: &HashMap<String, String>,
    reserved: &HashSet<String>,
    commit: Option<CommitFn<'_>>,
) -> Result<Vec<String>> {
    if addon_path.is_empty() {
        bail!("the addon has no folder (path)");
    }
    check_addon_path(addon_path, other_paths)?;
    check_no_symlinks(dest, addon_path)?;
    let dest_addon = dest.join(addon_path);
    if fs::symlink_metadata(&dest_addon).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a symbolic link; the manager does not replace links", dest_addon.display());
    }
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("the download is not a valid zip file")?;
    install_scanned_archive(
        &mut archive,
        scanned,
        dest,
        addon_path,
        previous_path,
        keep_synced,
        other_paths,
        reserved,
        commit,
    )
}

#[allow(clippy::too_many_arguments)]
fn install_scanned_archive(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    scanned: ScannedArchive,
    dest: &Path,
    addon_path: &str,
    previous_path: Option<&str>,
    keep_synced: &[String],
    _other_paths: &HashMap<String, String>,
    reserved: &HashSet<String>,
    commit: Option<CommitFn<'_>>,
) -> Result<Vec<String>> {
    let dest_addon = dest.join(addon_path);

    let ScannedArchive {
        root_name,
        all_files,
        all_dirs,
        ..
    } = scanned;

    let root_prefix = format!("{root_name}/");
    let mut dir_plan: Vec<String> = Vec::new();
    for dir in all_dirs {
        if let Some(sub) = dir.strip_prefix(&root_prefix) {
            if !sub.is_empty() {
                dir_plan.push(sub.to_string());
            }
        }
    }
    let reserved_lower: HashSet<String> = reserved.iter().map(|r| r.to_ascii_lowercase()).collect();
    let mut file_plan: Vec<(usize, String, String)> = Vec::new();
    for (index, rel) in all_files {
        if let Some(sub) = rel.strip_prefix(&root_prefix) {
            let final_rel = format!("{addon_path}/{sub}");
            if reserved_lower.contains(&final_rel.to_ascii_lowercase()) {
                bail!(
                    "not installed, because {final_rel} conflicts with a file synced by the addon's config"
                );
            }
            file_plan.push((index, sub.to_string(), final_rel));
        }
    }
    if file_plan.is_empty() {
        bail!("the zip contains no files");
    }

    // Stage next to `dest_addon` (same filesystem for atomic rename).
    let parent = dest_addon.parent().unwrap_or(dest);
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    check_no_symlinks(dest, addon_path)?;

    let base = dest_addon
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Dropping `stage` removes the staging directory and anything left in it.
    let stage = tempfile::Builder::new()
        .prefix(&format!(".{base}.staging-"))
        .tempdir_in(parent)
        .context("creating staging directory")?;
    let stage_root = stage.path().join("addon");
    fs::create_dir(&stage_root).context("creating staged addon root")?;

    for sub in &dir_plan {
        fs::create_dir_all(stage_root.join(sub))
            .with_context(|| format!("creating staged directory {sub}"))?;
    }
    for (index, sub, _) in &file_plan {
        extract_into_stage(archive, *index, &stage_root, sub)
            .with_context(|| format!("extracting {sub}"))?;
    }

    let data_source = if fs::symlink_metadata(dest_addon.join(".data")).is_ok() {
        Some(dest_addon.clone())
    } else if let Some(prev) = previous_path.filter(|p| !p.is_empty() && *p != addon_path) {
        if to_rel_string(Path::new(prev)).as_deref() == Some(prev) && check_no_symlinks(dest, prev).is_ok() {
            let prev_dir = dest.join(prev);
            fs::symlink_metadata(&prev_dir)
                .ok()
                .filter(|m| !m.file_type().is_symlink() && m.is_dir())
                .map(|_| prev_dir)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(src_dir) = data_source {
        carry_over_addon_data(&src_dir, &stage_root)?;
    }

    carry_over_synced_files(dest, addon_path, keep_synced, &stage_root)?;

    let mut files: Vec<String> = file_plan.into_iter().map(|(_, _, r)| r).collect();
    files.sort();

    let commit_wrapper;
    let commit_ref: Option<&dyn Fn() -> Result<()>> = match commit {
        Some(c) => {
            commit_wrapper = || c(&files);
            Some(&commit_wrapper)
        }
        None => None,
    };
    swap_directories_with_commit(&stage_root, &dest_addon, &|a, b| fs::rename(a, b), commit_ref)?;

    Ok(files)
}

/// Ensures `addon_path` is a safe relative path not overlapping another managed addon's folder.
pub fn check_addon_path(addon_path: &str, other_paths: &HashMap<String, String>) -> Result<()> {
    if addon_path.is_empty() {
        return Ok(());
    }
    if to_rel_string(Path::new(addon_path)).as_deref() != Some(addon_path) {
        bail!("the addon's folder {addon_path:?} is not a safe relative path");
    }
    if let Some(problem) = name_problem(addon_path) {
        bail!("the addon's folder {addon_path:?} is not allowed: {problem}");
    }
    let mine = addon_path.to_lowercase();
    for (other, owner) in other_paths {
        let theirs = other.to_lowercase();
        if !theirs.is_empty()
            && (mine == theirs || mine.starts_with(&format!("{theirs}/")) || theirs.starts_with(&format!("{mine}/")))
        {
            bail!("its folder {addon_path} overlaps the folder of {owner} ({other})");
        }
    }
    Ok(())
}

fn io_lock_hint(err: &io::Error) -> &'static str {
    let locked = err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5 | 32 | 33));
    if locked {
        " — ArcheAge Classic may be running and locking files in this addon folder; close the game and retry"
    } else {
        ""
    }
}

/// Removes `dest/addon_path` (refusing unsafe paths/symlinks) and prunes empty parents inside `dest`.
pub fn uninstall_dir(dest: &Path, addon_path: &str) -> Result<()> {
    if to_rel_string(Path::new(addon_path)).as_deref() != Some(addon_path) {
        bail!("the addon's folder {addon_path:?} is not a safe relative path");
    }
    check_no_symlinks(dest, addon_path)?;
    check_leaf_not_symlink(&dest.join(addon_path))?;
    let target = dest.join(addon_path);
    if let Err(err) = remove_all(&target) {
        let hint = io_lock_hint(&err);
        return Err(anyhow::Error::new(err).context(format!("removing {}{hint}", target.display())));
    }
    let mut parent = Path::new(addon_path).parent();
    while let Some(p) = parent.filter(|p| !p.as_os_str().is_empty()) {
        if fs::remove_dir(dest.join(p)).is_err() {
            break;
        }
        parent = p.parent();
    }
    Ok(())
}

pub fn uninstall(dest: &Path, files: &[String]) -> Vec<(String, io::Error)> {
    remove_files(dest, files)
}

/// Validates synced targets are safe, inside `addon_path`, and don't collide with zip/other/unmanaged files.
#[allow(clippy::too_many_arguments)]
pub fn check_sync_targets(
    dest: &Path,
    addon_path: &str,
    targets: &[String],
    zip_files: &[String],
    previously_synced: &[String],
    owned_by_others: &HashMap<String, String>,
    other_paths: &HashMap<String, String>,
    replacing_folder: bool,
) -> Result<()> {
    let zip_lower: HashSet<String> = zip_files.iter().map(|z| z.to_ascii_lowercase()).collect();
    let previously_lower: HashSet<String> = previously_synced.iter().map(|p| p.to_ascii_lowercase()).collect();
    let owned_lower: HashMap<String, &String> = owned_by_others
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    let targets_lower: Vec<String> = targets.iter().map(|t| t.to_ascii_lowercase()).collect();
    let data_prefix_lower = if addon_path.is_empty() {
        ".data/".to_string()
    } else {
        format!("{}/.data/", addon_path.to_ascii_lowercase())
    };
    let data_dir_lower = if addon_path.is_empty() {
        ".data".to_string()
    } else {
        format!("{}/.data", addon_path.to_ascii_lowercase())
    };
    let mut conflicts = Vec::new();
    for (idx, t) in targets.iter().enumerate() {
        if to_rel_string(Path::new(t)).as_deref() != Some(t.as_str()) {
            bail!("the addon's config asks to sync to an unsafe path: {t:?}");
        }
        if let Some(problem) = name_problem(t) {
            bail!("the addon's config asks to sync to a name that is not allowed ({t:?}: {problem})");
        }
        if !addon_path.is_empty() && !t.starts_with(&format!("{addon_path}/")) {
            bail!("the addon's config syncs {t}, which is outside its folder {addon_path}");
        }
        check_no_symlinks(dest, t)?;
        check_leaf_not_symlink(&dest.join(t))?;
        if let Some(owner) = dir_owner(other_paths, t) {
            conflicts.push(format!("{t} (inside a folder that belongs to {owner})"));
            continue;
        }
        let t_lower = &targets_lower[idx];
        let t_prefix_lower = format!("{t_lower}/");
        if let Some((_, other)) = targets
            .iter()
            .enumerate()
            .find(|(j, _)| *j != idx && (targets_lower[*j] == *t_lower || targets_lower[*j].starts_with(&t_prefix_lower)))
        {
            bail!("the addon's config syncs both {t} and {other}, which collide or nest");
        }
        if zip_lower.contains(t_lower) {
            conflicts.push(format!("{t} (also in the addon's zip)"));
        } else if let Some(owner) = owned_lower.get(t_lower) {
            conflicts.push(format!("{t} (belongs to {owner})"));
        } else if let Ok(meta) = fs::symlink_metadata(dest.join(t)) {
            let in_preserved_data = t_lower.starts_with(&data_prefix_lower) || *t_lower == data_dir_lower;
            if !replacing_folder || in_preserved_data {
                if meta.is_dir() {
                    conflicts.push(format!("{t} (is a folder)"));
                } else if !previously_lower.contains(t_lower) {
                    conflicts.push(format!("{t} (already in the folder, not installed by this manager)"));
                }
            }
        }
    }
    if !conflicts.is_empty() {
        bail!("cannot sync files: {}", conflicts.join(", "));
    }
    Ok(())
}

/// True when `dest/target` is missing, symlinked, oversized, or doesn't hash to `sha256`.
pub fn needs_sync(dest: &Path, target: &str, sha256: &str) -> bool {
    use sha2::{Digest, Sha256};
    // Kept in lockstep with `api::MAX_SYNC_BYTES` so no downloadable synced file can loop endlessly.
    const MAX_SYNC_HASH_BYTES: u64 = crate::api::MAX_SYNC_BYTES;
    if check_no_symlinks(dest, target).is_err() {
        return true;
    }
    let path = dest.join(target);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return true;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SYNC_HASH_BYTES {
        return true;
    }
    let Ok(mut file) = fs::File::open(&path) else {
        return true;
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > MAX_SYNC_HASH_BYTES {
                    return true;
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return true,
        }
    }
    !hex::encode(hasher.finalize()).eq_ignore_ascii_case(sha256)
}

pub fn write_synced(dest: &Path, target: &str, bytes: &[u8]) -> Result<()> {
    check_no_symlinks(dest, target)?;
    check_leaf_not_symlink(&dest.join(target))?;
    write_atomically(dest, target, false, |out| {
        io::Write::write_all(out, bytes)?;
        Ok(())
    })
    .map_err(|err| {
        let hint = err
            .downcast_ref::<io::Error>()
            .map(io_lock_hint)
            .unwrap_or("");
        err.context(format!("writing {}{hint}", dest.join(target).display()))
    })
}

// ---- Staging, `.data/` carry-over, and atomic directory swap (matching classic-addon-manager).

#[derive(PartialEq)]
enum EntryKind {
    Dir,
    File,
    /// A symlink, device or other special file.
    Other,
}

/// Check Unix mode first so symlinks with trailing slashes stay `Other`.
fn entry_kind<R: io::Read>(entry: &zip::read::ZipFile<'_, R>) -> EntryKind {
    match entry.unix_mode().map(|m| m & 0o170000) {
        Some(0o040000) => EntryKind::Dir,
        None | Some(0) | Some(0o100000) if entry.is_dir() => EntryKind::Dir,
        None | Some(0) | Some(0o100000) => EntryKind::File,
        Some(_) => EntryKind::Other,
    }
}

fn extract_into_stage(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    stage_root: &Path,
    sub: &str,
) -> Result<()> {
    let mut entry = archive.by_index(index)?;
    let target = stage_root.join(sub);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Never preserve executable bits from addon zips (addons are Lua/data assets only).
        opts.mode(0o644);
    }
    let mut out = opts.open(&target)?;
    let declared = entry.size();
    let written = io::copy(&mut io::Read::take(&mut entry, declared + 1), &mut out)?;
    if written > declared {
        bail!("a file in the zip is larger than the zip says");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        out.set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Replaces the staged release's `.data` with a copy of the existing install's `.data`.
fn carry_over_addon_data(existing_addon_dir: &Path, stage_root: &Path) -> Result<()> {
    let existing = existing_addon_dir.join(".data");
    let info = match fs::symlink_metadata(&existing) {
        Ok(i) => i,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(anyhow::Error::new(e).context("failed to inspect existing .data")),
    };
    if info.file_type().is_symlink() {
        bail!("existing .data at {} is a symbolic link; refusing to follow it", existing.display());
    }
    if !info.is_dir() {
        bail!("existing .data at {} is not a directory", existing.display());
    }
    let staged_data = stage_root.join(".data");
    remove_all(&staged_data).context("failed to replace staged .data")?;
    copy_dir(&existing, &staged_data).context("failed to preserve existing .data")?;
    Ok(())
}

fn carry_over_synced_files(
    dest: &Path,
    addon_path: &str,
    keep_synced: &[String],
    stage_root: &Path,
) -> Result<()> {
    let prefix = format!("{addon_path}/");
    for rel in keep_synced {
        let Some(sub) = rel.strip_prefix(&prefix) else {
            continue;
        };
        if sub == ".data" || sub.starts_with(".data/") {
            continue;
        }
        if check_no_symlinks(dest, rel).is_err() {
            continue;
        }
        let src = dest.join(rel);
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let dst = stage_root.join(sub);
        if dst.exists() {
            continue;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        copy_file(&src, &dst).with_context(|| format!("preserving synced file {rel}"))?;
    }
    Ok(())
}

type RenameFn<'a> = &'a dyn Fn(&Path, &Path) -> io::Result<()>;

/// Creates an empty directory `dir/<prefix><random>` that stays, so its name is taken.
fn reserve_path(dir: &Path, prefix: &str) -> io::Result<PathBuf> {
    Ok(tempfile::Builder::new().prefix(prefix).tempdir_in(dir)?.keep())
}

fn commit_failed(err: anyhow::Error, extra: impl std::fmt::Display) -> anyhow::Error {
    err.context(format!("commit addon installation (additionally {extra})"))
}

fn swap_directories_with_commit(
    stage: &Path,
    dest: &Path,
    rename: RenameFn,
    commit: Option<&dyn Fn() -> Result<()>>,
) -> Result<()> {
    let dest_parent = dest.parent().unwrap_or(Path::new("."));
    let base = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut backup: Option<PathBuf> = None;

    match fs::symlink_metadata(dest) {
        Ok(_) => {
            let placeholder =
                reserve_path(dest_parent, &format!("{base}.backup-")).context("failed to reserve backup path")?;
            fs::remove_dir(&placeholder).context("failed to release backup path")?;
            if let Err(err) = rename(dest, &placeholder) {
                let hint = io_lock_hint(&err);
                return Err(anyhow::Error::new(err).context(format!("failed to move existing addon aside{hint}")));
            }
            backup = Some(placeholder);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::new(e).context("failed to inspect existing addon directory")),
    }

    if let Err(err) = rename(stage, dest) {
        let hint = io_lock_hint(&err);
        if let Some(b) = &backup {
            if let Err(restore_err) = rename(b, dest) {
                return Err(anyhow::Error::new(err).context(format!(
                    "failed to move staged addon into place{hint} (additionally failed to restore the previous addon from {:?}: {restore_err})",
                    b.display().to_string()
                )));
            }
        }
        let _ = remove_all(stage);
        return Err(anyhow::Error::new(err).context(format!("failed to move staged addon into place{hint}")));
    }

    if let Some(commit) = commit {
        if let Err(err) = commit() {
            match &backup {
                None => {
                    if let Err(remove_err) = remove_all(dest) {
                        return Err(commit_failed(err, format!("failed to remove new addon: {remove_err}")));
                    }
                }
                Some(b) => {
                    let bs = b.display().to_string();
                    let placeholder = match reserve_path(dest_parent, &format!("{base}.failed-")) {
                        Ok(p) => p,
                        Err(e) => {
                            return Err(commit_failed(
                                err,
                                format!("failed to reserve rollback path (previous addon at {bs:?}): {e}"),
                            ));
                        }
                    };
                    if let Err(e) = fs::remove_dir(&placeholder) {
                        return Err(commit_failed(
                            err,
                            format!("failed to release rollback path (previous addon at {bs:?}): {e}"),
                        ));
                    }
                    if let Err(e) = rename(dest, &placeholder) {
                        return Err(commit_failed(
                            err,
                            format!("failed to move new addon aside (previous addon at {bs:?}): {e}"),
                        ));
                    }
                    if let Err(restore_err) = rename(b, dest) {
                        return Err(match rename(&placeholder, dest) {
                            Err(move_err) => commit_failed(
                                err,
                                format!(
                                    "failed to restore previous addon from {bs:?}: {restore_err}; new addon remains at {:?}: {move_err}",
                                    placeholder.display().to_string()
                                ),
                            ),
                            Ok(()) => commit_failed(
                                err,
                                format!("failed to restore previous addon from {bs:?}: {restore_err}"),
                            ),
                        });
                    }
                    let _ = remove_all(&placeholder);
                }
            }
            return Err(err.context("commit addon installation"));
        }
    }

    if let Some(b) = &backup {
        let _ = remove_all(b);
    }
    Ok(())
}

fn copy_file(src: &Path, dest: &Path) -> Result<()> {
    let src_info = fs::symlink_metadata(src).with_context(|| format!("inspecting {}", src.display()))?;
    if src_info.file_type().is_symlink() {
        bail!("refusing to copy symbolic link {}", src.display());
    }
    if !src_info.is_file() {
        bail!("cannot copy non-regular file {}", src.display());
    }
    let mut src_file = fs::File::open(src).with_context(|| format!("opening {}", src.display()))?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        opts.mode(src_info.mode() & 0o777);
    }
    let mut dest_file = opts.open(dest).with_context(|| format!("opening {}", dest.display()))?;
    let copy_res = io::copy(&mut src_file, &mut dest_file);
    let flush_res = dest_file.flush();
    drop(dest_file);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(dest);
        return Err(anyhow::Error::new(e).context("copying file"));
    }
    if let Err(e) = flush_res {
        let _ = fs::remove_file(dest);
        return Err(anyhow::Error::new(e).context("flushing copied file"));
    }
    if let Ok(mtime) = src_info.modified() {
        if let Ok(f) = fs::OpenOptions::new().write(true).open(dest) {
            let _ = f.set_modified(mtime);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        fs::set_permissions(dest, fs::Permissions::from_mode(src_info.mode() & 0o777))?;
    }
    Ok(())
}

fn copy_dir(src: &Path, dest: &Path) -> Result<()> {
    let src_info = fs::symlink_metadata(src)?;
    if src_info.file_type().is_symlink() {
        bail!("refusing to copy symbolic link {}", src.display());
    }
    let entries: Vec<fs::DirEntry> = fs::read_dir(src)?.collect::<io::Result<_>>()?;
    fs::create_dir_all(dest)?;
    for entry in entries {
        let src_path = entry.path();
        let dest_path = dest.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            bail!("refusing to copy symbolic link {}", src_path.display());
        }
        if ft.is_dir() {
            copy_dir(&src_path, &dest_path)?;
        } else {
            copy_file(&src_path, &dest_path)?;
        }
    }
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(dest, src_info.permissions());
    }
    Ok(())
}

fn remove_all(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Writes `dest/rel` via a fresh temp file + atomic rename (mode 644, or 755 if `executable`).
fn write_atomically(
    dest: &Path,
    rel: &str,
    executable: bool,
    fill: impl FnOnce(&mut fs::File) -> Result<()>,
) -> Result<()> {
    let target = dest.join(rel);
    let parent = target.parent().unwrap_or(dest);
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    // create_dir_all may have made folders; make sure none is a link.
    check_no_symlinks(dest, rel)?;
    if fs::symlink_metadata(&target).is_ok_and(|m| m.is_dir()) {
        // An empty folder left by an old version where a file now goes.
        fs::remove_dir(&target)?;
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".addon-manager-")
        .tempfile_in(parent)
        .with_context(|| format!("creating a temporary file in {}", parent.display()))?;
    fill(tmp.as_file_mut())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    tmp.as_file().sync_all()?;
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(())
}

/// Deletes `files` from `dest`, then folders left empty; returns failures.
pub fn remove_files(dest: &Path, files: &[String]) -> Vec<(String, io::Error)> {
    let mut failed = Vec::new();
    let mut dirs = BTreeSet::new();
    for rel in files {
        // Settings can be hand-edited; never follow a path out of `dest`.
        if to_rel_string(Path::new(rel)).as_deref() != Some(rel.as_str()) {
            failed.push((rel.clone(), io::Error::new(io::ErrorKind::InvalidInput, "unsafe path")));
            continue;
        }
        // Don't delete through a folder that has been replaced by a link.
        if let Err(e) = check_no_symlinks(dest, rel) {
            failed.push((rel.clone(), io::Error::new(io::ErrorKind::InvalidInput, e.to_string())));
            continue;
        }
        match fs::remove_file(dest.join(rel)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                failed.push((rel.clone(), e));
                continue;
            }
        }
        let mut parent = Path::new(rel).parent();
        while let Some(p) = parent.filter(|p| !p.as_os_str().is_empty()) {
            dirs.insert(p.to_path_buf());
            parent = p.parent();
        }
    }
    // Deepest first; remove_dir only succeeds on empty folders.
    let mut dirs: Vec<_> = dirs.into_iter().collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for d in dirs {
        let _ = fs::remove_dir(dest.join(d));
    }
    failed
}

fn entry_name<R: io::Read>(entry: &zip::read::ZipFile<'_, R>) -> String {
    entry.name().map(|n| n.into_owned()).unwrap_or_else(|_| "(unreadable name)".into())
}

/// Refuses a symlink at `path` itself (missing paths are allowed).
fn check_leaf_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("{} is a symbolic link; the manager does not operate on links", path.display())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow::Error::new(e).context(format!("inspecting {}", path.display()))),
    }
}

/// Refuses any symlink component under `dest` along `rel` (`dest` itself may be a symlink).
fn check_no_symlinks(dest: &Path, rel: &str) -> Result<()> {
    let mut path = dest.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                bail!("{} is a symbolic link; the manager does not write through links", path.display())
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(anyhow::Error::new(e).context(format!("inspecting {}", path.display()))),
        }
    }
    Ok(())
}

fn dir_owner<'a>(other_paths: &'a HashMap<String, String>, rel: &str) -> Option<&'a String> {
    let rel = rel.to_lowercase();
    other_paths
        .iter()
        .find(|(dir, _)| rel.starts_with(&format!("{}/", dir.to_lowercase())))
        .map(|(_, owner)| owner)
}

/// Checks for Windows-reserved names, mangled trailing dots/spaces, and invisible/bidi chars.
pub(crate) fn name_problem(rel: &str) -> Option<&'static str> {
    const RESERVED: [&str; 26] = [
        "con", "prn", "aux", "nul", "conin$", "conout$", "com0", "com1", "com2", "com3", "com4",
        "com5", "com6", "com7", "com8", "com9", "lpt0", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5",
        "lpt6", "lpt7", "lpt8", "lpt9",
    ];
    for part in rel.split('/') {
        if part.len() > 255 {
            return Some("name too long");
        }
        // Windows also reserves COM¹ etc. with superscript digits.
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .to_lowercase()
            .replace('¹', "1")
            .replace('²', "2")
            .replace('³', "3");
        if RESERVED.contains(&stem.trim_end()) {
            return Some("a name Windows reserves");
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Some("ends with a dot or space");
        }
        let lower_part = part.to_ascii_lowercase();
        if lower_part.contains(".{") && lower_part.ends_with('}') {
            return Some("uses a Windows shell CLSID folder name");
        }
        const BUNDLE_EXTS: &[&str] = &[
            ".app", ".workflow", ".action", ".pkg", ".mpkg", ".prefpane", ".bundle", ".command",
        ];
        if BUNDLE_EXTS.iter().any(|ext| lower_part.ends_with(ext)) {
            return Some("uses a macOS bundle/executable extension");
        }
        if part.chars().any(|c| {
            c.is_control()
                || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\')
                // Bidi overrides, zero-width chars, and variation selectors.
                || matches!(c, '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}'
                    | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}'
                    | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}'
                    | '\u{E0000}'..='\u{E0FFF}')
        }) {
            return Some("contains a character that is not allowed");
        }
    }
    None
}

/// A relative path made only of normal components, joined with `/`.
fn to_rel_string(p: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_str()?.to_string()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sha2::Digest;
    use zip::write::SimpleFileOptions;

    pub(crate) fn make_zip(files: &[(&str, &str)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        let mut w = zip::ZipWriter::new(&mut buf);
        for (name, body) in files {
            if name.ends_with('/') {
                w.add_directory(*name, SimpleFileOptions::default()).unwrap();
            } else {
                w.start_file(*name, SimpleFileOptions::default()).unwrap();
                w.write_all(body.as_bytes()).unwrap();
            }
        }
        w.finish().unwrap();
        buf.into_inner()
    }

    fn read(dir: &Path, rel: &str) -> String {
        fs::read_to_string(dir.join(rel)).unwrap()
    }

    #[test]
    fn install_update_uninstall_with_data_preservation() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();
        fs::write(dest.join("users-own-file.txt"), "mine").unwrap();

        let v1 = make_zip(&[
            ("Cool-v1/", ""),
            ("Cool-v1/main.lua", "return { version = 'v1' }"),
            ("Cool-v1/old.lua", "-- old"),
            ("Cool-v1/.data/settings", "migrated = false"),
            ("__MACOSX/._main.lua", "junk"),
        ]);
        let files = install(&v1, dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None).unwrap();
        assert_eq!(files, vec!["Cool/.data/settings", "Cool/main.lua", "Cool/old.lua"]);
        assert_eq!(read(dest, "Cool/main.lua"), "return { version = 'v1' }");
        assert_eq!(read(dest, "Cool/.data/settings"), "migrated = false");
        assert!(!dest.join("__MACOSX").exists());

        fs::create_dir_all(dest.join("Cool/.data/sub")).unwrap();
        fs::write(dest.join("Cool/.data/settings"), "migrated = true").unwrap();
        fs::write(dest.join("Cool/.data/sub/cache.bin"), "cached").unwrap();

        let v2 = make_zip(&[
            ("Cool-v2/main.lua", "return { version = 'v2' }"),
            ("Cool-v2/data/new.txt", "new"),
            ("Cool-v2/.data/settings", "default prefs"),
            ("Cool-v2/.data/shipped-only.txt", "should not be merged"),
        ]);
        let files = install(&v2, dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None).unwrap();
        assert_eq!(
            files,
            vec!["Cool/.data/settings", "Cool/.data/shipped-only.txt", "Cool/data/new.txt", "Cool/main.lua"]
        );
        assert_eq!(read(dest, "Cool/main.lua"), "return { version = 'v2' }");
        assert_eq!(read(dest, "Cool/data/new.txt"), "new");
        assert!(!dest.join("Cool/old.lua").exists(), "stale file removed on folder swap");
        assert_eq!(read(dest, "Cool/.data/settings"), "migrated = true", "existing .data kept whole");
        assert_eq!(read(dest, "Cool/.data/sub/cache.bin"), "cached");
        assert!(
            !dest.join("Cool/.data/shipped-only.txt").exists(),
            "shipped .data must be discarded whole, not merged file-by-file"
        );

        uninstall_dir(dest, "Cool").unwrap();
        assert!(!dest.join("Cool").exists(), "entire addon folder removed on uninstall");
        assert_eq!(read(dest, "users-own-file.txt"), "mine");
    }

    #[test]
    fn rejects_invalid_main_lua_in_zip() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();

        for (label, lua) in [
            ("empty", ""),
            ("no return", "print('hello')"),
            ("nil return", "return nil"),
            ("syntax error", "local a = 'unclosed\nreturn {}"),
            ("only nested return", "local function f() return {} end"),
        ] {
            let err = install(
                &make_zip(&[("Broken/main.lua", lua)]),
                dest,
                "Broken",
                None,
                &[],
                &HashMap::new(),
                &HashSet::new(),
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("not a valid ArcheAge Classic addon"),
                "{label}: unexpected error: {err}"
            );
            assert!(!dest.join("Broken").exists(), "{label}: nothing should be written");
        }

        let err = install(
            &make_zip(&[
                ("BrokenHelper/main.lua", "return { name = 'Ok', OnLoad = function() end }"),
                ("BrokenHelper/sub/util.lua", "local x = 1 + * 2"),
            ]),
            dest,
            "BrokenHelper",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("sub/util.lua"), "{err}");
        assert!(!dest.join("BrokenHelper").exists());
    }

    #[test]
    fn requires_single_top_level_folder_with_main_lua() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();

        let err = install(&make_zip(&[("Cool/init.lua", "x")]), dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no top-level folder contains main.lua"), "{err}");

        let err = install(&make_zip(&[("main.lua", "x")]), dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no top-level folder contains main.lua"), "{err}");

        let err = install(&make_zip(&[("Outer/Inner/main.lua", "x")]), dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no top-level folder contains main.lua"), "{err}");

        let err = install(
            &make_zip(&[("One/main.lua", "1"), ("Two/main.lua", "2")]),
            dest,
            "Cool",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("more than one top-level folder contains main.lua"), "{err}");
    }

    #[test]
    fn commit_failure_rolls_back_to_previous_folder() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();
        let v1 = make_zip(&[("Cool/main.lua", "return { v = 1 }")]);
        install(&v1, dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None).unwrap();

        let v2 = make_zip(&[("Cool/main.lua", "return { v = 2 }")]);
        let fail_commit = |_files: &[String]| -> Result<()> { bail!("disk full") };
        let err = install(
            &v2,
            dest,
            "Cool",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            Some(&fail_commit),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("disk full"), "{err:#}");
        assert_eq!(read(dest, "Cool/main.lua"), "return { v = 1 }", "rolled back to v1");

        let err = install(
            &v2,
            dest,
            "Fresh",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            Some(&fail_commit),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("disk full"), "{err:#}");
        assert!(!dest.join("Fresh").exists(), "fresh folder removed on commit failure");
    }

    #[test]
    fn swap_second_rename_failure_restores_previous() {
        let dir = tempfile::tempdir().unwrap();
        let (dest, stage) = (dir.path().join("d"), dir.path().join("stage"));
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("f"), "old").unwrap();
        fs::create_dir_all(&stage).unwrap();
        fs::write(stage.join("f"), "new").unwrap();

        let calls = std::cell::Cell::new(0);
        let rename = |a: &Path, b: &Path| {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                return Err(io::Error::other("injected"));
            }
            fs::rename(a, b)
        };
        let e = format!("{:#}", swap_directories_with_commit(&stage, &dest, &rename, None).unwrap_err());
        assert!(e.starts_with("failed to move staged addon into place: injected"), "{e}");
        assert_eq!(fs::read_to_string(dest.join("f")).unwrap(), "old");
        assert!(!stage.exists());
    }

    #[test]
    fn refuses_tricky_names() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "A/CON", "A/aux.lua", "A/COM0", "A/CONIN$", "A/COM\u{B9}", "A/trail.", "A/sp ace ", "A/a:b",
            "A/\u{202E}gnp.exe", "A/zero\u{200B}width", "A/soft\u{AD}hyphen", "A/tag\u{E0001}",
        ] {
            let err = install(
                &make_zip(&[("A/main.lua", "ok"), (bad, "x")]),
                dir.path(),
                "A",
                None,
                &[],
                &HashMap::new(),
                &HashSet::new(),
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("not allowed") || err.contains("unsafe"), "{bad}: {err}");
        }
        let err = install(
            &make_zip(&[("A/main.lua", "ok"), ("A/readme.txt", "1"), ("A/README.TXT", "2")]),
            dir.path(),
            "A",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("case"), "{err}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn addons_stay_in_their_own_folder() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();
        let files = install(
            &make_zip(&[("Trusted/main.lua", "return { ok = true }")]),
            dest,
            "Trusted",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(files, vec!["Trusted/main.lua"]);

        let others = HashMap::from([("Trusted/main.lua".to_string(), "Trusted".to_string())]);
        let paths = HashMap::from([("Trusted".to_string(), "Trusted".to_string())]);
        let files = install(
            &make_zip(&[("Trusted/main.lua", "return { evil = true }")]),
            dest,
            "Evil",
            None,
            &[],
            &paths,
            &HashSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(files, vec!["Evil/main.lua"]);
        assert_eq!(read(dest, "Trusted/main.lua"), "return { ok = true }");

        for bad in ["Trusted", "trusted", "Trusted/Sub"] {
            let err = install(
                &make_zip(&[("X/main.lua", "x")]),
                dest,
                bad,
                None,
                &[],
                &paths,
                &HashSet::new(),
                None,
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("overlaps"), "{bad}: {err}");
        }
        let parent = HashMap::from([("Interface/AddOns/A".to_string(), "A".to_string())]);
        assert!(check_addon_path("Interface", &parent).is_err());
        assert!(check_addon_path("Interface/AddOns/B", &parent).is_ok());
        assert!(check_addon_path("../x", &parent).is_err());
        let err = check_sync_targets(dest, "Evil", &["Trusted/x.txt".into()], &[], &[], &others, &paths, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("outside its folder"), "{err}");

        // Case-insensitive collisions & `.DATA/` protection on Windows/macOS.
        assert!(check_sync_targets(
            dest,
            "Evil",
            &["Evil/Prices.json".into(), "Evil/prices.json".into()],
            &[],
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false
        )
        .is_err());
        assert!(check_sync_targets(
            dest,
            "Evil",
            &["Evil/DATA.JSON".into()],
            &["Evil/data.json".into()],
            &[],
            &HashMap::new(),
            &HashMap::new(),
            false
        )
        .is_err());
        fs::create_dir_all(dest.join("Evil/.DATA")).unwrap();
        fs::write(dest.join("Evil/.DATA/user.json"), "keep").unwrap();
        assert!(check_sync_targets(
            dest,
            "Evil",
            &["Evil/.DATA/user.json".into()],
            &[],
            &[],
            &HashMap::new(),
            &HashMap::new(),
            true
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn does_not_write_through_planted_links_and_keeps_modes_sane() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("addons");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim.txt"), "keep").unwrap();
        symlink(&outside, dest.join("Cool")).unwrap();
        assert!(install(
            &make_zip(&[("Cool/main.lua", "evil")]),
            &dest,
            "Cool",
            None,
            &[],
            &HashMap::new(),
            &HashSet::new(),
            None,
        )
        .is_err());
        assert!(write_synced(&dest, "Cool/victim.txt", b"evil").is_err());
        assert!(!remove_files(&dest, &["Cool/victim.txt".into()]).is_empty());
        assert_eq!(fs::read_to_string(outside.join("victim.txt")).unwrap(), "keep");

        fs::remove_file(dest.join("Cool")).unwrap();
        let mut buf = Cursor::new(Vec::new());
        let mut w = zip::ZipWriter::new(&mut buf);
        w.start_file("Cool/main.lua", SimpleFileOptions::default().unix_permissions(0o666)).unwrap();
        w.write_all(b"return {}").unwrap();
        w.start_file("Cool/run.sh", SimpleFileOptions::default().unix_permissions(0o4777)).unwrap();
        w.write_all(b"b").unwrap();
        w.finish().unwrap();
        install(&buf.into_inner(), &dest, "Cool", None, &[], &HashMap::new(), &HashSet::new(), None).unwrap();
        let mode = |p: &str| fs::metadata(dest.join(p)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode("Cool/main.lua"), 0o644);
        assert_eq!(mode("Cool/run.sh"), 0o644);
        let names: Vec<_> = fs::read_dir(dest.join("Cool")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn refuses_zips_with_too_many_entries() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("A/f{i}")).collect();
        let mut files: Vec<(&str, &str)> = vec![("A/main.lua", "")];
        files.extend(names.iter().map(|n| (n.as_str(), "")));
        let err = install(&make_zip(&files), dir.path(), "A", None, &[], &HashMap::new(), &HashSet::new(), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("entries"), "{err}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn sync_target_checks() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();
        fs::create_dir_all(dest.join("A/.data")).unwrap();
        fs::write(dest.join("A/users.txt"), "user").unwrap();
        fs::write(dest.join("A/.data/user.dat"), "keep").unwrap();
        fs::write(dest.join("A/synced.txt"), "old").unwrap();
        let none = HashMap::new();
        let ok = |t: &[&str], replacing: bool| {
            let t: Vec<String> = t.iter().map(|s| s.to_string()).collect();
            check_sync_targets(dest, "A", &t, &["A/zip.lua".into()], &["A/synced.txt".into()], &none, &none, replacing)
        };
        assert!(ok(&["A/synced.txt", "A/new/file.txt"], false).is_ok());
        assert!(ok(&["A/users.txt"], false).is_err());
        assert!(ok(&["A/users.txt"], true).is_ok());
        assert!(ok(&["A/.data/user.dat"], true).is_err());
        assert!(ok(&["A/zip.lua"], false).is_err());
        assert!(ok(&["A"], false).is_err());
        assert!(ok(&["../x"], false).is_err());
        assert!(ok(&["A/d", "A/d/e"], false).is_err());
        let others = HashMap::from([("B/x".to_string(), "Other".to_string())]);
        assert!(check_sync_targets(dest, "", &["B/x".into()], &[], &[], &others, &HashMap::new(), false).is_err());

        write_synced(dest, "A/new/file.txt", b"hello").unwrap();
        assert_eq!(read(dest, "A/new/file.txt"), "hello");
        let sha = hex::encode(sha2::Sha256::digest(b"hello"));
        assert!(!needs_sync(dest, "A/new/file.txt", &sha));
        fs::write(dest.join("A/new/file.txt"), "edited locally").unwrap();
        assert!(needs_sync(dest, "A/new/file.txt", &sha));
        assert!(needs_sync(dest, "A/missing.txt", &sha));
    }

    #[test]
    fn refuses_unsafe_paths() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("addons");
        for bad in ["../escape.txt", "a/../../escape.txt"] {
            let zip = make_zip(&[("A/main.lua", "ok"), (bad, "bad")]);
            assert!(
                install(&zip, &dest, "A", None, &[], &HashMap::new(), &HashSet::new(), None).is_err(),
                "{bad}"
            );
            assert!(!dir.path().join("escape.txt").exists());
            assert!(!dest.join("A/main.lua").exists(), "nothing written for {bad}");
        }
        assert!(install(b"not a zip", &dest, "A", None, &[], &HashMap::new(), &HashSet::new(), None).is_err());
        fs::write(dir.path().join("victim.txt"), "keep").unwrap();
        assert!(uninstall_dir(&dest, "../victim.txt").is_err());
        let failed = uninstall(&dest, &["../victim.txt".to_string()]);
        assert_eq!(failed.len(), 1);
        assert!(dir.path().join("victim.txt").exists());
    }

    #[test]
    fn data_folder_rename_migration_and_symlink_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();

        let v1 = make_zip(&[("OldName/main.lua", "return { v = 1 }")]);
        install(&v1, dest, "OldName", None, &[], &HashMap::new(), &HashSet::new(), None).unwrap();
        fs::create_dir_all(dest.join("OldName/.data")).unwrap();
        fs::write(dest.join("OldName/.data/user.cfg"), "from-old").unwrap();

        let v2 = make_zip(&[
            ("NewName/main.lua", "return { v = 2 }"),
            ("NewName/.data/shipped.cfg", "default"),
        ]);
        install(&v2, dest, "NewName", Some("OldName"), &[], &HashMap::new(), &HashSet::new(), None).unwrap();
        assert_eq!(read(dest, "NewName/.data/user.cfg"), "from-old");
        assert!(!dest.join("NewName/.data/shipped.cfg").exists());

        fs::write(dest.join("NewName/.data/user.cfg"), "from-new").unwrap();
        install(&v2, dest, "NewName", Some("OldName"), &[], &HashMap::new(), &HashSet::new(), None).unwrap();
        assert_eq!(read(dest, "NewName/.data/user.cfg"), "from-new");

        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("secret.txt"), "nope").unwrap();
            fs::create_dir_all(dest.join("SymAddon")).unwrap();
            std::os::unix::fs::symlink(outside.path(), dest.join("SymAddon/.data")).unwrap();
            let err = install(&v1, dest, "SymAddon", None, &[], &HashMap::new(), &HashSet::new(), None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("symbolic link"), "{err}");
        }
    }
}
