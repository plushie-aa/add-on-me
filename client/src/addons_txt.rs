//! `addons.txt`: the installed addons in load order, one folder name per line.
//!
//! Maintained inside each addon install directory alongside the addon folders,
//! matching how `classic-addon-manager` registers and unregisters addons.

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use anyhow::{anyhow, Context, Result};

/// Serialises read-modify-write operations on `addons.txt` within this process.
static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

pub fn path(dest: &Path) -> PathBuf {
    dest.join("addons.txt")
}

/// Validates that an addon folder name can safely live on a single line of `addons.txt`.
fn validate_entry(name: &str) -> Result<()> {
    if name.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return Err(anyhow!(
            "addon folder name {name:?} contains invalid control or path separator characters"
        ));
    }
    if name.trim().is_empty() {
        return Err(anyhow!("addon folder name cannot be blank"));
    }
    Ok(())
}

/// Refuses to read or replace `addons.txt` if it is a symbolic link.
fn reject_symlink(target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to follow symlink for addons.txt",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Reads `dest/addons.txt` as non-empty lines (splitting on `\n` and stripping `\r`).
fn read_lines(dest: &Path) -> io::Result<Vec<String>> {
    let target = path(dest);
    reject_symlink(&target)?;
    let data = fs::read(target)?;
    let text = String::from_utf8_lossy(&data);
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_owned)
        .collect())
}

fn read_lines_or_empty(dest: &Path) -> Result<Vec<String>> {
    match read_lines(dest) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        result => result.with_context(|| format!("reading {}", path(dest).display())),
    }
}

/// Checks that `dest/addons.txt` is readable if it exists. Called before an
/// addon's folder is replaced so an unreadable `addons.txt` fails early with
/// the addon's files untouched.
pub fn check_readable(dest: &Path) -> Result<()> {
    let _guard = lock();
    let _ = read_lines_or_empty(dest)?;
    Ok(())
}

/// Appends `addon_name` to `dest/addons.txt` unless it is already listed.
/// Creates `addons.txt` (and `dest`) if missing.
pub fn add(dest: &Path, addon_name: &str) -> Result<()> {
    if addon_name.is_empty() {
        return Ok(());
    }
    validate_entry(addon_name)?;
    let _guard = lock();
    let mut names = read_lines_or_empty(dest)?;
    if names.iter().any(|n| n == addon_name) {
        // Still ensure the file exists if somehow empty/new.
        return Ok(());
    }
    names.push(addon_name.to_string());
    write_lines(dest, &names)
}

/// Replaces `old_name` with `new_name` in `dest/addons.txt` (preserving order
/// where possible), or appends `new_name` if `old_name` wasn't listed.
pub fn replace(dest: &Path, old_name: &str, new_name: &str) -> Result<()> {
    if !new_name.is_empty() {
        validate_entry(new_name)?;
    }
    if old_name.is_empty() || old_name == new_name {
        return add(dest, new_name);
    }
    let _guard = lock();
    let mut names = read_lines_or_empty(dest)?;
    let mut replaced = false;
    let mut out = Vec::with_capacity(names.len() + 1);
    for n in names.drain(..) {
        if n == old_name {
            if !replaced && !new_name.is_empty() && !out.iter().any(|x| x == new_name) {
                out.push(new_name.to_string());
            }
            replaced = true;
        } else if n == new_name {
            if !out.iter().any(|x| x == new_name) {
                out.push(n);
            }
            replaced = true;
        } else {
            out.push(n);
        }
    }
    if !replaced && !new_name.is_empty() && !out.iter().any(|x| x == new_name) {
        out.push(new_name.to_string());
    }
    write_lines(dest, &out)
}

/// Returns the entries currently listed in `dest/addons.txt` (empty if the file
/// doesn't exist yet).
pub fn list(dest: &Path) -> Result<Vec<String>> {
    let _guard = lock();
    read_lines_or_empty(dest)
}

/// Removes `addon_name` from `dest/addons.txt` if present. A missing file is a
/// no-op.
pub fn remove(dest: &Path, addon_name: &str) -> Result<()> {
    if addon_name.is_empty() {
        return Ok(());
    }
    let _guard = lock();
    let mut names = match read_lines(dest) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result.with_context(|| format!("reading {}", path(dest).display()))?,
    };
    let before = names.len();
    names.retain(|n| n != addon_name);
    if names.len() == before {
        return Ok(());
    }
    write_lines(dest, &names)
}

/// Orders `names` so every addon appears after all addons it (transitively)
/// depends on. Only edges whose target is also in `names` are followed.
/// Unrelated entries keep their existing order. A cycle yields an error.
pub fn resolve_load_order(
    names: &[String],
    deps_by_name: &HashMap<String, Vec<String>>,
) -> Result<Vec<String>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Color {
        White,
        Gray,
        Black,
    }
    fn visit(
        name: &str,
        trail: &mut Vec<String>,
        present: &HashSet<&str>,
        deps: &HashMap<String, Vec<String>>,
        color: &mut HashMap<String, Color>,
        ordered: &mut Vec<String>,
    ) -> Result<()> {
        match color.get(name).copied().unwrap_or(Color::White) {
            Color::Black => return Ok(()),
            Color::Gray => {
                let mut cycle = trail.clone();
                cycle.push(name.to_string());
                return Err(anyhow!("circular dependency detected: {}", cycle.join(" -> ")));
            }
            Color::White => {}
        }
        color.insert(name.to_string(), Color::Gray);
        if let Some(list) = deps.get(name) {
            for dep in list {
                if !present.contains(dep.as_str()) {
                    continue;
                }
                trail.push(name.to_string());
                let r = visit(dep, trail, present, deps, color, ordered);
                trail.pop();
                r?;
            }
        }
        color.insert(name.to_string(), Color::Black);
        ordered.push(name.to_string());
        Ok(())
    }

    let present: HashSet<&str> = names.iter().map(String::as_str).collect();
    let mut color = HashMap::new();
    let mut ordered = Vec::with_capacity(names.len());
    for name in names {
        visit(name, &mut Vec::new(), &present, deps_by_name, &mut color, &mut ordered)?;
    }
    Ok(ordered)
}

/// Rewrites `dest/addons.txt` so dependencies load before their dependents.
/// Only reorders listed addons; a missing file is a no-op.
pub fn sort(dest: &Path, deps_by_name: &HashMap<String, Vec<String>>) -> Result<()> {
    let _guard = lock();
    let names = match read_lines(dest) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result.with_context(|| format!("reading {}", path(dest).display()))?,
    };
    if names.is_empty() {
        return Ok(());
    }
    let ordered = resolve_load_order(&names, deps_by_name)?;
    if ordered == names {
        return Ok(());
    }
    write_lines(dest, &ordered)
}

fn write_lines(dest: &Path, names: &[String]) -> Result<()> {
    let target = path(dest);
    let data = names.join("\n");
    write_atomic(&target, data.as_bytes()).with_context(|| format!("writing {}", target.display()))
}

/// Writes `data` to a temporary file next to `target`, syncs it, and renames
/// it into place. Preserves Unix permission bits on existing files, or uses
/// mode `0o644` for new ones.
fn write_atomic(target: &Path, data: &[u8]) -> Result<()> {
    let dir = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    reject_symlink(target).with_context(|| format!("checking {}", target.display()))?;

    #[cfg(unix)]
    let preserved_mode = {
        use std::os::unix::fs::MetadataExt;
        match fs::symlink_metadata(target) {
            Ok(meta) => Some(meta.mode() & 0o777),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(anyhow::Error::new(e).context("inspecting existing addons.txt")),
        }
    };

    let prefix = format!(
        ".{}.tmp-",
        target.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
    );
    let mut tmp = tempfile::Builder::new()
        .prefix(&prefix)
        .tempfile_in(dir)
        .with_context(|| format!("creating temporary file in {}", dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = preserved_mode.unwrap_or(0o644);
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .context("setting addons.txt permissions")?;
    }

    tmp.write_all(data).context("writing temporary addons.txt")?;
    tmp.as_file().sync_all().context("syncing temporary addons.txt")?;
    tmp.persist(target).map_err(|e| e.error).context("replacing addons.txt")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_replace_and_remove_preserve_other_entries() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();

        check_readable(dest).unwrap();
        add(dest, "Alpha").unwrap();
        add(dest, "Beta").unwrap();
        add(dest, "Alpha").unwrap(); // no duplicates
        assert_eq!(fs::read_to_string(path(dest)).unwrap(), "Alpha\nBeta");

        // Unmanaged entries and CRLF line endings survive updates.
        fs::write(path(dest), "Manual\r\nAlpha\r\n\r\nBeta\r\n").unwrap();
        replace(dest, "Alpha", "AlphaRenamed").unwrap();
        assert_eq!(fs::read_to_string(path(dest)).unwrap(), "Manual\nAlphaRenamed\nBeta");

        remove(dest, "AlphaRenamed").unwrap();
        assert_eq!(fs::read_to_string(path(dest)).unwrap(), "Manual\nBeta");

        // Removing a missing entry is a no-op.
        remove(dest, "NotThere").unwrap();
        assert_eq!(fs::read_to_string(path(dest)).unwrap(), "Manual\nBeta");
    }

    #[test]
    fn unreadable_addons_txt_fails_early() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(path(dir.path())).unwrap();
        assert!(check_readable(dir.path()).is_err());
    }

    #[test]
    fn topological_sort_orders_dependencies_first_and_detects_cycles() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();
        add(dest, "Top").unwrap();
        add(dest, "Mid").unwrap();
        add(dest, "Base").unwrap();
        let deps = HashMap::from([
            ("Top".to_string(), vec!["Mid".to_string()]),
            ("Mid".to_string(), vec!["Base".to_string()]),
        ]);
        sort(dest, &deps).unwrap();
        assert_eq!(fs::read_to_string(path(dest)).unwrap(), "Base\nMid\nTop");

        // Circular dependency fails without touching the file.
        let cycle = HashMap::from([
            ("Top".to_string(), vec!["Base".to_string()]),
            ("Base".to_string(), vec!["Top".to_string()]),
        ]);
        let err = sort(dest, &cycle).unwrap_err().to_string();
        assert!(err.contains("circular dependency"), "{err}");
        assert_eq!(fs::read_to_string(path(dest)).unwrap(), "Base\nMid\nTop");
    }

    #[test]
    fn rejects_control_chars_separators_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path();
        assert!(add(dest, "Good\nInjected").is_err());
        assert!(add(dest, "Bad\rLine").is_err());
        assert!(add(dest, "Null\0Byte").is_err());
        assert!(add(dest, "../Escape").is_err());
        assert!(add(dest, "Sub\\Name").is_err());
        assert!(replace(dest, "Old", "New\nLine").is_err());

        #[cfg(unix)]
        {
            let target = dir.path().join("outside.txt");
            fs::write(&target, "Alpha\n").unwrap();
            std::os::unix::fs::symlink(&target, path(dest)).unwrap();
            assert!(list(dest).is_err());
            assert!(add(dest, "Beta").is_err());
        }
    }
}
