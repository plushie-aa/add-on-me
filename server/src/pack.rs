//! Packaging a local addon directory into a validated <id>.zip and <id>.kdl.

use std::{
    io::Write,
    path::{Path, PathBuf},
};

use addon_shared::config::parse_config;
use addon_shared::{clean_rel_path, is_valid_id, kdl_quote, AddonInfo};
use anyhow::Context;

use crate::catalog::{ICON_EXTENSIONS, MAX_ICON_BYTES};
use crate::signing::{
    brace_delta, set_top_level_kdl_node, sign_addons_with_options, write_replacing, SignOptions,
};
/// Options for [`pack_addon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackOptions {
    /// Source addon folder containing `main.lua`.
    pub addon_dir: PathBuf,
    /// Server output folder where `<id>.zip` and `<id>.kdl` are written.
    pub out_dir: PathBuf,
    /// Override addon id (defaults to folder name).
    pub id: Option<String>,
    /// Override in-game folder name inside the zip and `path` in `<id>.kdl`
    /// (defaults to folder name).
    pub path: Option<String>,
    /// Override `version` in `<id>.kdl` (otherwise pulled from `main.lua`).
    pub version: Option<String>,
    /// Increment `release` in `<id>.kdl` when signing (or set `release 1` if missing).
    pub bump: bool,
    /// Allow replacing a different key in `publisher.pub` when signing.
    pub replace_key: bool,
}

/// Summary returned by [`pack_addon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackReport {
    pub id: String,
    pub path: String,
    pub zip_path: PathBuf,
    pub kdl_path: PathBuf,
    pub file_count: usize,
    pub skipped_symlinks: usize,
    pub version: Option<String>,
    pub signed: Option<AddonInfo>,
    pub warnings: Vec<String>,
}

/// Validates `<addon_dir>/main.lua`, zips `<addon_dir>` cleanly (excluding
/// `.data/`, `.git/`, and symlinks) into `<out_dir>/<id>.zip`, creates or
/// updates `<out_dir>/<id>.kdl` preserving existing fields, and optionally
/// signs the release when `sign_key` is provided.
pub async fn pack_addon(
    opts: &PackOptions,
    sign_key: Option<&ed25519_dalek::SigningKey>,
) -> anyhow::Result<PackReport> {
    let dir_meta = std::fs::symlink_metadata(&opts.addon_dir)
        .with_context(|| format!("inspecting {}", opts.addon_dir.display()))?;
    if dir_meta.file_type().is_symlink() {
        anyhow::bail!("refusing to pack symlink folder {}", opts.addon_dir.display());
    }
    if !dir_meta.is_dir() {
        anyhow::bail!("{} is not a directory", opts.addon_dir.display());
    }

    let main_status = addon_shared::main_lua::inspect_addon_dir(&opts.addon_dir);
    if let Some(problem) = main_status.problem() {
        anyhow::bail!("{} cannot be packed: {problem}", opts.addon_dir.display());
    }
    let lua_meta = main_status.info().cloned().unwrap_or_default();

    let canonical = opts
        .addon_dir
        .canonicalize()
        .unwrap_or_else(|_| opts.addon_dir.clone());
    let folder_name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("could not determine addon folder name; pass --id and --path")?
        .to_string();

    let addon_path = match &opts.path {
        Some(p) => p.trim().to_string(),
        None => folder_name.clone(),
    };
    if addon_path.contains('/') || addon_path.contains('\\') || clean_rel_path(&addon_path).as_deref() != Some(addon_path.as_str()) {
        anyhow::bail!("invalid addon folder path {addon_path:?}");
    }

    let id = match &opts.id {
        Some(explicit) => explicit.trim().to_string(),
        None => sanitize_id(&folder_name),
    };
    if !is_valid_id(&id) {
        anyhow::bail!(
            "invalid addon id {id:?} (only letters, digits, '-', '_' and '.' are allowed; pass --id)"
        );
    }

    std::fs::create_dir_all(&opts.out_dir)
        .with_context(|| format!("creating {}", opts.out_dir.display()))?;
    let canonical_out = opts
        .out_dir
        .canonicalize()
        .unwrap_or_else(|_| opts.out_dir.clone());
    if canonical_out == canonical || canonical_out.starts_with(&canonical) {
        anyhow::bail!(
            "output folder {} cannot be inside the addon folder {}",
            opts.out_dir.display(),
            opts.addon_dir.display()
        );
    }

    // Collect regular files recursively (skipping .data/, .git/, OS junk, and symlinks).
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut skipped_symlinks = 0usize;
    collect_pack_files(&opts.addon_dir, "", &mut files, &mut skipped_symlinks)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let zip_path = opts.out_dir.join(format!("{id}.zip"));
    let tmp = tempfile::Builder::new()
        .prefix(&format!(".{id}.zip-"))
        .tempfile_in(&opts.out_dir)
        .with_context(|| format!("creating temp zip in {}", opts.out_dir.display()))?;
    {
        let mut writer = zip::ZipWriter::new(tmp.as_file());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (rel, full) in &files {
            let entry_name = format!("{addon_path}/{rel}");
            writer
                .start_file(&entry_name, options)
                .with_context(|| format!("adding {entry_name} to zip"))?;
            let mut src = std::fs::File::open(full)
                .with_context(|| format!("reading {}", full.display()))?;
            std::io::copy(&mut src, &mut writer)
                .with_context(|| format!("writing {entry_name} to zip"))?;
        }
        let mut finished = writer.finish().context("finishing addon zip")?;
        finished.flush().context("flushing addon zip")?;
        finished.sync_all().context("syncing addon zip")?;
    }
    tmp.persist(&zip_path)
        .map_err(|e| e.error)
        .with_context(|| format!("replacing {}", zip_path.display()))?;

    // Create or update <out_dir>/<id>.kdl, preserving existing fields.
    let kdl_path = opts.out_dir.join(format!("{id}.kdl"));
    let existing_text = match std::fs::read_to_string(&kdl_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", kdl_path.display())),
    };
    let existing_cfg = parse_config(&existing_text, &id)
        .with_context(|| format!("parsing existing {}", kdl_path.display()))?;

    let mut updated = existing_text;
    if existing_cfg.name.is_none() {
        if let Some(ref name) = lua_meta.name {
            updated = set_top_level_kdl_node(&updated, "name", &format!("name {}", kdl_quote(name)));
        }
    }
    if existing_cfg.author.is_none() {
        if let Some(ref author) = lua_meta.author {
            updated = set_top_level_kdl_node(&updated, "author", &format!("author {}", kdl_quote(author)));
        }
    }
    if existing_cfg.description.is_none() {
        if let Some(ref desc) = lua_meta.description {
            updated = set_top_level_kdl_node(
                &updated,
                "description",
                &format!("description {}", kdl_quote(desc)),
            );
        }
    }
    let effective_version = opts
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| lua_meta.version.clone());
    if let Some(ref ver) = effective_version {
        updated = set_top_level_kdl_node(&updated, "version", &format!("version {}", kdl_quote(ver)));
    }
    if !has_top_level_kdl_node(&updated, "path") {
        updated = set_top_level_kdl_node(&updated, "path", &format!("path {}", kdl_quote(&addon_path)));
    }
    if !has_top_level_kdl_node(&updated, "release") && sign_key.is_none() {
        updated = set_top_level_kdl_node(&updated, "release", "release 1");
    }
    parse_config(&updated, &id).with_context(|| format!("validating {}", kdl_path.display()))?;
    write_replacing(&kdl_path, updated.as_bytes())?;

    // If the addon folder ships a root icon.{png,webp,jpg,jpeg} and <id>.kdl
    // does not specify a custom icon, publish it next to <id>.zip so addon-server
    // serves it automatically at GET /api/addons/{id}/icon.
    if existing_cfg.icon.is_none() {
        if let Some((ext, src_icon)) = find_root_icon(&files) {
            if let Ok(meta) = std::fs::symlink_metadata(&src_icon) {
                if !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0 && meta.len() <= MAX_ICON_BYTES {
                    let bytes = std::fs::read(&src_icon)
                        .with_context(|| format!("reading addon icon {}", src_icon.display()))?;
                    let dest = opts.out_dir.join(format!("{id}.{ext}"));
                    write_replacing(&dest, &bytes)?;
                    for other_ext in ICON_EXTENSIONS {
                        if *other_ext != ext {
                            let stale = opts.out_dir.join(format!("{id}.{other_ext}"));
                            if stale.is_file() {
                                let _ = std::fs::remove_file(stale);
                            }
                        }
                    }
                }
            }
        }
    }

    let signed = if let Some(key) = sign_key {
        let should_bump = opts.bump || existing_cfg.release.is_none();
        let report = sign_addons_with_options(
            &opts.out_dir,
            key,
            std::slice::from_ref(&id),
            &SignOptions {
                replace_key: opts.replace_key,
                bump: should_bump,
                only_changed: false,
                version: None,
                ..SignOptions::default()
            },
        )
        .await?;
        report.signed.into_iter().next()
    } else {
        None
    };

    let warnings: Vec<String> = lua_meta
        .warnings_for(existing_cfg.library)
        .into_iter()
        .map(str::to_string)
        .collect();

    Ok(PackReport {
        id,
        path: addon_path,
        zip_path,
        kdl_path,
        file_count: files.len(),
        skipped_symlinks,
        version: effective_version,
        signed,
        warnings,
    })
}

fn sanitize_id(folder_name: &str) -> String {
    if is_valid_id(folder_name) {
        return folder_name.to_string();
    }
    let mut out = String::with_capacity(folder_name.len());
    for c in folder_name.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else if c.is_whitespace() {
            out.push('-');
        }
    }
    out.trim_matches('.').to_string()
}

fn has_top_level_kdl_node(text: &str, key: &str) -> bool {
    let mut depth: i32 = 0;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_start();
        if depth == 0
            && trimmed
                .strip_prefix(key)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
        {
            return true;
        }
        depth += brace_delta(trimmed);
        if depth < 0 {
            depth = 0;
        }
    }
    false
}

fn collect_pack_files(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
    skipped_symlinks: &mut usize,
) -> anyhow::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("listing {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), ".data" | ".git" | ".DS_Store" | "Thumbs.db") {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting {}", path.display()))?;
        if meta.file_type().is_symlink() {
            *skipped_symlinks += 1;
            continue;
        }
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if meta.is_dir() {
            collect_pack_files(&path, &rel, out, skipped_symlinks)?;
        } else if meta.is_file() {
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Finds a root-level `icon.{png,webp,jpg,jpeg}` (case-insensitive) among
/// collected pack files, returning `(lowercase_ext, full_path)`.
fn find_root_icon(files: &[(String, PathBuf)]) -> Option<(&'static str, PathBuf)> {
    for ext in ICON_EXTENSIONS {
        let wanted = format!("icon.{ext}");
        if let Some((_, full)) = files.iter().find(|(rel, _)| rel.eq_ignore_ascii_case(&wanted)) {
            return Some((ext, full.clone()));
        }
    }
    None
}
