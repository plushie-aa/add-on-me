//! Packaging a local addon directory into a validated <id>.zip and <id>.kdl.

use std::{io::Write, path::PathBuf};

use addon_shared::config::parse_config;
use addon_shared::{clean_rel_path, is_valid_id, kdl_quote, AddonInfo};
use anyhow::Context;

use crate::catalog::{ICON_EXTENSIONS, MAX_ICON_BYTES};
use crate::signing::{set_top_level_kdl_node, sign_addons_with_options, write_replacing, SignOptions};
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackOptions {
    pub addon_dir: PathBuf,
    pub out_dir: PathBuf,
    pub id: Option<String>,
    pub path: Option<String>,
    pub version: Option<String>,
    pub bump: bool,
    pub replace_key: bool,
    /// Optionally check all `.lua` files against ArcheAge Classic's `api.lua` (advisory notes only).
    pub check_api: bool,
    /// Optional custom/updated `api.lua` path (implies `check_api`; defaults to the bundled snapshot).
    pub api_spec: Option<PathBuf>,
}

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
    /// Optional, non-blocking advisory notes from checking Lua files against AAC `api.lua`.
    pub api_notes: Vec<String>,
}

/// Validates `main.lua`, zips `addon_dir`, updates `<id>.kdl`, and optionally signs the release.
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

    let canonical = opts.addon_dir.canonicalize().unwrap_or_else(|_| opts.addon_dir.clone());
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
    if addon_path.contains('/')
        || addon_path.contains('\\')
        || clean_rel_path(&addon_path).as_deref() != Some(addon_path.as_str())
        || addon_shared::path_segment_problem(&addon_path).is_some()
    {
        anyhow::bail!("invalid addon folder path {addon_path:?}");
    }

    let walked = addon_shared::collect_addon_pack_files(
        &canonical,
        &addon_shared::PackWalkOptions {
            max_files: MAX_PACK_FILES,
            max_depth: MAX_PACK_DEPTH,
            max_unpacked_bytes: None,
            symlinks: addon_shared::PackSymlinkPolicy::Skip,
            reject_special_files: false,
        },
    )?;
    let mut files = walked.files;
    let skipped_symlinks = walked.skipped_symlinks;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let api_spec: Option<std::borrow::Cow<'_, addon_shared::api_check::ApiSpec>> =
        if opts.check_api || opts.api_spec.is_some() {
            Some(match &opts.api_spec {
                Some(path) => std::borrow::Cow::Owned(
                    addon_shared::api_check::ApiSpec::load_file(path)
                        .map_err(|e| anyhow::anyhow!("loading --api-spec {}: {e}", path.display()))?,
                ),
                None => std::borrow::Cow::Borrowed(addon_shared::api_check::ApiSpec::default_bundled()),
            })
        } else {
            None
        };
    let rel_files: Vec<String> = files.iter().map(|(rel, _)| rel.clone()).collect();
    let (main_status, api_findings) =
        addon_shared::main_lua::inspect_addon_dir_with_files_and_api(&canonical, &rel_files, api_spec.as_deref());
    if let Some(problem) = main_status.problem() {
        anyhow::bail!("{} cannot be packed: {problem}", opts.addon_dir.display());
    }
    let lua_meta = main_status.info().cloned().unwrap_or_default();

    let id = match &opts.id {
        Some(explicit) => explicit.trim().to_string(),
        None => sanitize_id(&folder_name),
    };
    if !is_valid_id(&id) {
        anyhow::bail!("invalid addon id {id:?} (only letters, digits, '-', '_' and '.' are allowed; pass --id)");
    }
    if crate::publish::is_reserved_addon_id(&id) {
        anyhow::bail!("addon id {id:?} is reserved; choose a different --id");
    }

    std::fs::create_dir_all(&opts.out_dir).with_context(|| format!("creating {}", opts.out_dir.display()))?;
    let canonical_out = opts.out_dir.canonicalize().unwrap_or_else(|_| opts.out_dir.clone());
    if canonical_out == canonical || canonical_out.starts_with(&canonical) {
        anyhow::bail!(
            "output folder {} cannot be inside the addon folder {}",
            opts.out_dir.display(),
            opts.addon_dir.display()
        );
    }

    // Read and validate `<id>.kdl` before overwriting `<id>.zip` so a malformed KDL never leaves a half-packed release.
    let kdl_path = opts.out_dir.join(format!("{id}.kdl"));
    let existing_text = match std::fs::read_to_string(&kdl_path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", kdl_path.display())),
    };
    let existing_cfg =
        parse_config(&existing_text, &id).with_context(|| format!("parsing existing {}", kdl_path.display()))?;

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
            updated = set_top_level_kdl_node(&updated, "description", &format!("description {}", kdl_quote(desc)));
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
    if opts.path.is_some() || existing_cfg.path != addon_path {
        updated = set_top_level_kdl_node(&updated, "path", &format!("path {}", kdl_quote(&addon_path)));
    }
    if existing_cfg.release.is_none() && sign_key.is_none() {
        updated = set_top_level_kdl_node(&updated, "release", "release 1");
    }
    parse_config(&updated, &id).with_context(|| format!("validating {}", kdl_path.display()))?;

    let zip_path = opts.out_dir.join(format!("{id}.zip"));
    let tmp = tempfile::Builder::new()
        .prefix(&format!(".{id}.zip-"))
        .tempfile_in(&opts.out_dir)
        .with_context(|| format!("creating temp zip in {}", opts.out_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting permissions for {}", zip_path.display()))?;
    }
    {
        let mut writer = zip::ZipWriter::new(std::io::BufWriter::with_capacity(64 * 1024, tmp.as_file()));
        let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (rel, full) in &files {
            let entry_name = format!("{addon_path}/{rel}");
            writer
                .start_file(&entry_name, options)
                .with_context(|| format!("adding {entry_name} to zip"))?;
            let mut src = std::fs::File::open(full).with_context(|| format!("reading {}", full.display()))?;
            std::io::copy(&mut src, &mut writer).with_context(|| format!("writing {entry_name} to zip"))?;
        }
        let mut finished = writer.finish().context("finishing addon zip")?;
        finished.flush().context("flushing addon zip")?;
        finished.get_ref().sync_all().context("syncing addon zip")?;
    }
    tmp.persist(&zip_path)
        .map_err(|e| e.error)
        .with_context(|| format!("replacing {}", zip_path.display()))?;
    write_replacing(&kdl_path, updated.as_bytes())?;

    if existing_cfg.icon.is_none() {
        if let Some((ext, src_icon)) = find_root_icon(&files) {
            if let Ok(bytes) = addon_shared::read_bounded_no_symlink(&src_icon, MAX_ICON_BYTES, "addon icon") {
                if !bytes.is_empty() && addon_shared::has_valid_image_magic(ext, &bytes) {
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

    let mut warnings: Vec<String> = lua_meta
        .warnings_for(existing_cfg.library)
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut exec_paths: Vec<&str> = files
        .iter()
        .map(|(rel, _)| rel.as_str())
        .filter(|rel| crate::publish::is_disallowed_native_executable(rel))
        .collect();
    if !exec_paths.is_empty() {
        exec_paths.sort_unstable();
        let preview: Vec<&str> = exec_paths.iter().take(5).copied().collect();
        let suffix = if exec_paths.len() > 5 {
            format!(" (+{} more)", exec_paths.len() - 5)
        } else {
            String::new()
        };
        warnings.insert(
            0,
            format!(
                "Warning: directory contains executables ({}{suffix}) — only install/run if you trust this author.",
                preview.join(", ")
            ),
        );
    }

    let api_notes: Vec<String> = api_findings.into_iter().map(|f| f.to_string()).collect();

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
        api_notes,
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

const MAX_PACK_FILES: usize = 20_000;
const MAX_PACK_DEPTH: usize = 32;

fn find_root_icon(files: &[(String, PathBuf)]) -> Option<(&'static str, PathBuf)> {
    for ext in ICON_EXTENSIONS {
        let wanted = format!("icon.{ext}");
        if let Some((_, full)) = files.iter().find(|(rel, _)| rel.eq_ignore_ascii_case(&wanted)) {
            return Some((ext, full.clone()));
        }
    }
    None
}
