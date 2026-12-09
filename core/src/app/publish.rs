//! Client-side addon publishing, Ed25519 author key linking, collaborators, and moderator reviews.

use std::{
    collections::HashSet,
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use addon_shared::{
    clean_rel_path,
    config::{parse_config_with_default_path, SyncConfigEntry},
    is_safe_live_data_path, is_valid_discord_snowflake, is_valid_git_branch, is_valid_github_repo, is_valid_id,
    main_lua,
    publish::{
        key_registration_payload, sign_addon_manage_action, sign_collaborator_action, sign_key_registration,
        sign_submit_with_sync, sign_sync_file_remove, sign_sync_file_upsert, AddonHistoryResponse,
        CollaboratorActionRequest, PublishStatus, PublishSubmitRequest, PublishSubmitResponse, PublishSubmitSyncFile,
        PublishSyncFileRemoveRequest, PublishSyncFileUpsertRequest, RegisterKeyRequest, ReviewDecisionRequest,
        RollbackAddonRequest, SubmissionFilesResponse, SubmitSyncDigestEntry, SubmitVerifyInput, TransferOwnerRequest,
        UnpublishAddonRequest, UpdateAddonPolicyRequest, MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_SYNC_FILE_BYTES,
        MAX_PUBLISH_ZIP_BYTES,
    },
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

use crate::{api::Api, installer, RwLockExt};

use super::{ops::refresh_source, Shared};

const ICON_EXTENSIONS: &[&str] = &["png", "webp", "jpg", "jpeg"];
const ZIP_ICON_PREFIX: &str = "zip:";
const MAX_META_FILE_BYTES: usize = 256 * 1024;
const MAX_FOLDER_PACK_FILES: usize = 20_000;
const MAX_FOLDER_PACK_DEPTH: usize = 32;
const MAX_FOLDER_UNPACKED_BYTES: u64 = 256 * 1024 * 1024;

/// One synced file attached to a Publish Studio draft (auto-populated from `addon.kdl` or added manually).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DraftSyncFile {
    pub target: String,
    pub live: bool,
    pub file_path: String,
    pub size: u64,
    pub included: bool,
}

/// Form values submitted from the client's Publish Studio.
#[derive(Debug, Clone, Default)]
pub struct PublishDraft {
    pub id: String,
    pub name: String,
    pub version: String,
    pub path: String,
    pub description: String,
    pub author: String,
    pub repo: String,
    pub branch: String,
    pub tags: Vec<String>,
    pub keywords: Vec<String>,
    pub dependencies: Vec<String>,
    pub library: bool,
    pub kofi: String,
    pub notes: String,
    pub zip_path: String,
    pub icon_path: String,
    pub sync_files: Vec<DraftSyncFile>,
}

/// Auto-extracted metadata when an author selects a `.zip` file or addon folder to publish.
#[derive(Debug, Clone, Default)]
pub struct DraftZipMeta {
    pub is_folder: bool,
    pub suggested_id: String,
    pub path: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub repo: String,
    pub branch: String,
    pub tags: Vec<String>,
    pub keywords: Vec<String>,
    pub dependencies: Vec<String>,
    pub library: bool,
    pub kofi: String,
    /// Local path (for folder sources) or `zip:<rel_path>` (for icons embedded in a zip).
    pub icon_path: String,
    /// Raw bytes of the auto-detected icon for rendering a live preview thumbnail.
    pub icon_bytes: Option<Vec<u8>>,
    /// Synced files declared in `addon.kdl` (with local paths auto-resolved when inspecting a folder).
    pub sync_files: Vec<DraftSyncFile>,
    pub warnings: Vec<String>,
    pub metadata_sources: Vec<String>,
}

/// Trims whitespace and one optional pair of surrounding quotes (e.g. Windows "Copy as path").
pub fn clean_user_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].trim().to_string()
    } else {
        trimmed.to_string()
    }
}

/// Inspects a local `.zip` archive or addon folder to validate it and pre-fill Publish form fields.
pub fn inspect_draft_source(source_path: &Path) -> Result<DraftZipMeta> {
    let meta = std::fs::symlink_metadata(source_path)
        .with_context(|| format!("could not inspect addon source {}", source_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlink for addon source ({})",
            source_path.display()
        );
    }
    if meta.is_dir() {
        inspect_draft_folder(source_path)
    } else if meta.is_file() {
        inspect_draft_zip_file(source_path)
    } else {
        bail!("{} is not a regular .zip file or folder", source_path.display())
    }
}

#[derive(Debug, Default)]
struct ExtraMetadata {
    id: Option<String>,
    path: Option<String>,
    name: Option<String>,
    version: Option<String>,
    author: Option<String>,
    description: Option<String>,
    repo: Option<String>,
    branch: Option<String>,
    tags: Vec<String>,
    keywords: Vec<String>,
    dependencies: Vec<String>,
    library: bool,
    kofi: Option<String>,
    icon_rel: Option<String>,
    sync_entries: Vec<SyncConfigEntry>,
    sources: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct JsonAddonManifest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    author: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    desc: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    tags: Option<serde_json::Value>,
    #[serde(default)]
    keywords: Option<serde_json::Value>,
    #[serde(default)]
    dependencies: Option<serde_json::Value>,
    #[serde(default)]
    library: Option<bool>,
    #[serde(default)]
    kofi: Option<String>,
    #[serde(default)]
    icon: Option<String>,
}

impl ExtraMetadata {
    fn merge_kdl(&mut self, file_label: &str, text: &str, default_id: &str, default_path: &str) {
        let declared_id = addon_shared::config::extract_kdl_declared_id(text);
        let parse_id = declared_id.as_deref().unwrap_or(default_id);
        let Ok(cfg) = parse_config_with_default_path(text, parse_id, default_path) else {
            return;
        };
        let mut contributed = false;
        if self.id.is_none() {
            if let Some(id) = declared_id {
                self.id = Some(id);
                contributed = true;
            }
        }
        if self.path.is_none() && !cfg.path.is_empty() && !cfg.path.contains('/') && cfg.path != default_path {
            self.path = Some(cfg.path.clone());
            contributed = true;
        }
        if self.name.is_none() {
            if let Some(v) = cfg.name.filter(|s| !s.trim().is_empty()) {
                self.name = Some(v);
                contributed = true;
            }
        }
        if self.version.is_none() {
            if let Some(v) = cfg.version.filter(|s| !s.trim().is_empty()) {
                self.version = Some(v);
                contributed = true;
            }
        }
        if self.author.is_none() {
            if let Some(v) = cfg.author.filter(|s| !s.trim().is_empty()) {
                self.author = Some(v);
                contributed = true;
            }
        }
        if self.description.is_none() {
            if let Some(v) = cfg.description.filter(|s| !s.trim().is_empty()) {
                self.description = Some(v);
                contributed = true;
            }
        }
        if self.repo.is_none() {
            if let Some(v) = cfg.repo.as_deref().and_then(normalize_repo_field) {
                self.repo = Some(v);
                contributed = true;
            }
        }
        if self.branch.is_none() {
            if let Some(v) = cfg.branch.filter(|b| is_valid_git_branch(b)) {
                self.branch = Some(v);
                contributed = true;
            }
        }
        if self.tags.is_empty() && !cfg.tags.is_empty() {
            let tags = normalize_tags(cfg.tags);
            if !tags.is_empty() {
                self.tags = tags;
                contributed = true;
            }
        }
        if self.keywords.is_empty() && !cfg.keywords.is_empty() {
            let keywords = normalize_list(cfg.keywords, 24, 64);
            if !keywords.is_empty() {
                self.keywords = keywords;
                contributed = true;
            }
        }
        if self.dependencies.is_empty() && !cfg.dependencies.is_empty() {
            let deps: Vec<String> = normalize_list(cfg.dependencies, 32, 64)
                .into_iter()
                .filter(|d| is_valid_id(d))
                .collect();
            if !deps.is_empty() {
                self.dependencies = deps;
                contributed = true;
            }
        }
        if !self.library && cfg.library {
            self.library = true;
            contributed = true;
        }
        if self.kofi.is_none() {
            if let Some(v) = clean_non_empty(cfg.kofi.as_deref()) {
                self.kofi = Some(v);
                contributed = true;
            }
        }
        if self.icon_rel.is_none() {
            if let Some(icon) = cfg.icon.as_deref().filter(|i| !i.starts_with("https://")) {
                if let Some(clean) = clean_rel_path(icon) {
                    self.icon_rel = Some(clean);
                    contributed = true;
                }
            }
        }
        if self.sync_entries.is_empty() && !cfg.sync.is_empty() {
            self.sync_entries = cfg.sync;
            contributed = true;
        }
        if contributed {
            self.sources.push(file_label.to_string());
        }
    }

    fn merge_json(&mut self, file_label: &str, text: &str) {
        let Ok(doc) = serde_json::from_str::<JsonAddonManifest>(text) else {
            return;
        };
        let mut contributed = false;
        if self.id.is_none() {
            if let Some(id) = doc
                .id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && is_valid_id(s))
            {
                self.id = Some(id.to_string());
                contributed = true;
            }
        }
        if self.name.is_none() {
            if let Some(v) = clean_non_empty(doc.name.as_deref()) {
                self.name = Some(v);
                contributed = true;
            }
        }
        if self.version.is_none() {
            if let Some(v) = clean_non_empty(doc.version.as_deref()) {
                self.version = Some(v);
                contributed = true;
            }
        }
        if self.author.is_none() {
            if let Some(v) = clean_non_empty(doc.author.as_deref()) {
                self.author = Some(v);
                contributed = true;
            }
        }
        if self.description.is_none() {
            if let Some(v) = clean_non_empty(doc.description.as_deref().or(doc.desc.as_deref())) {
                self.description = Some(v);
                contributed = true;
            }
        }
        if self.repo.is_none() {
            if let Some(v) = doc
                .repo
                .as_deref()
                .or(doc.repository.as_deref())
                .and_then(normalize_repo_field)
            {
                self.repo = Some(v);
                contributed = true;
            }
        }
        if self.branch.is_none() {
            if let Some(v) = clean_non_empty(doc.branch.as_deref()).filter(|b| is_valid_git_branch(b)) {
                self.branch = Some(v);
                contributed = true;
            }
        }
        if self.tags.is_empty() {
            if let Some(raw_tags) = doc.tags {
                let tags = normalize_tags(parse_json_string_list(raw_tags));
                if !tags.is_empty() {
                    self.tags = tags;
                    contributed = true;
                }
            }
        }
        if self.keywords.is_empty() {
            if let Some(raw_kw) = doc.keywords {
                let keywords = normalize_list(parse_json_string_list(raw_kw), 24, 64);
                if !keywords.is_empty() {
                    self.keywords = keywords;
                    contributed = true;
                }
            }
        }
        if self.dependencies.is_empty() {
            if let Some(raw_deps) = doc.dependencies {
                let deps: Vec<String> = normalize_list(parse_json_string_list(raw_deps), 32, 64)
                    .into_iter()
                    .filter(|d| is_valid_id(d))
                    .collect();
                if !deps.is_empty() {
                    self.dependencies = deps;
                    contributed = true;
                }
            }
        }
        if !self.library && doc.library == Some(true) {
            self.library = true;
            contributed = true;
        }
        if self.kofi.is_none() {
            if let Some(v) = clean_non_empty(doc.kofi.as_deref()) {
                self.kofi = Some(v);
                contributed = true;
            }
        }
        if self.icon_rel.is_none() {
            if let Some(icon) = clean_non_empty(doc.icon.as_deref()) {
                if !icon.starts_with("https://") && !icon.starts_with("http://") {
                    if let Some(clean) = clean_rel_path(&icon) {
                        self.icon_rel = Some(clean);
                        contributed = true;
                    }
                }
            }
        }
        if contributed {
            self.sources.push(file_label.to_string());
        }
    }
}

fn inspect_draft_zip_file(zip_path: &Path) -> Result<DraftZipMeta> {
    let bytes = read_bounded_no_symlink(zip_path, MAX_PUBLISH_ZIP_BYTES, "addon zip")?;
    let scanned = installer::inspect_zip(&bytes).with_context(|| format!("in {}", zip_path.display()))?;
    let root = scanned.root_name().to_string();
    let lua = scanned.main_lua();
    let default_id = sanitize_id(&root);

    let mut extra = ExtraMetadata::default();
    let mut archive = ZipArchive::new(Cursor::new(bytes.as_slice())).context("reading addon zip")?;
    let root_kdl = format!("{root}.kdl");
    for kdl_name in ["addon.kdl", root_kdl.as_str()] {
        if let Some((label, raw)) = read_zip_subfile_ci(&mut archive, &root, kdl_name, MAX_META_FILE_BYTES) {
            if let Ok(text) = std::str::from_utf8(&raw) {
                extra.merge_kdl(&label, text, &default_id, &root);
            }
        }
    }
    for json_name in ["manifest.json", "addon.json"] {
        if let Some((label, raw)) = read_zip_subfile_ci(&mut archive, &root, json_name, MAX_META_FILE_BYTES) {
            if let Ok(text) = std::str::from_utf8(&raw) {
                extra.merge_json(&label, text);
            }
        }
    }

    let mut icon_path = String::new();
    let mut icon_source: Option<String> = None;
    let mut icon_bytes: Option<Vec<u8>> = None;
    let mut icon_candidates: Vec<String> = Vec::new();
    if let Some(ref rel) = extra.icon_rel {
        icon_candidates.push(rel.clone());
    }
    for ext in ICON_EXTENSIONS {
        icon_candidates.push(format!("icon.{ext}"));
    }
    for candidate in icon_candidates {
        if let Some((actual_rel, raw)) = read_zip_subfile_ci(&mut archive, &root, &candidate, MAX_PUBLISH_ICON_BYTES) {
            if let Some(ext) = valid_icon_extension(Path::new(&actual_rel)) {
                if !raw.is_empty() && has_valid_image_magic(&ext, &raw) {
                    icon_path = format!("{ZIP_ICON_PREFIX}{actual_rel}");
                    icon_source = Some(actual_rel);
                    icon_bytes = Some(raw);
                    break;
                }
            }
        }
    }

    let sync_files: Vec<DraftSyncFile> = extra
        .sync_entries
        .iter()
        .map(|entry| DraftSyncFile {
            target: entry.target.clone(),
            live: entry.live,
            file_path: String::new(),
            size: 0,
            included: false,
        })
        .collect();

    Ok(assemble_draft_meta(DraftSourceParts {
        is_folder: false,
        root,
        default_id,
        lua,
        extra,
        icon_path,
        icon_source,
        icon_bytes,
        sync_files,
    }))
}

fn inspect_draft_folder(dir_path: &Path) -> Result<DraftZipMeta> {
    let (addon_dir, root) = resolve_addon_folder(dir_path)?;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_files_lower = HashSet::new();
    let mut seen_dirs_lower = HashSet::new();
    let mut total_bytes: u64 = 0;
    collect_folder_files(
        &addon_dir,
        "",
        0,
        &mut files,
        &mut seen_files_lower,
        &mut seen_dirs_lower,
        &mut total_bytes,
    )?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let rel_files: Vec<String> = files.iter().map(|(rel, _)| rel.clone()).collect();
    let status = main_lua::inspect_addon_dir_with_files(&addon_dir, &rel_files);
    if let Some(problem) = status.problem() {
        bail!(
            "{} is not a valid ArcheAge Classic addon ({problem})",
            addon_dir.display()
        );
    }
    let lua = status.info().cloned().unwrap_or_default();
    let default_id = sanitize_id(&root);

    let mut extra = ExtraMetadata::default();
    let root_kdl = format!("{root}.kdl");
    for kdl_name in ["addon.kdl", root_kdl.as_str()] {
        if let Some((rel, full)) = find_folder_file_ci(&files, kdl_name) {
            if let Ok(raw) = read_bounded_no_symlink(full, MAX_META_FILE_BYTES, kdl_name) {
                if let Ok(text) = std::str::from_utf8(&raw) {
                    extra.merge_kdl(rel, text, &default_id, &root);
                }
            }
        }
    }
    for json_name in ["manifest.json", "addon.json"] {
        if let Some((rel, full)) = find_folder_file_ci(&files, json_name) {
            if let Ok(raw) = read_bounded_no_symlink(full, MAX_META_FILE_BYTES, json_name) {
                if let Ok(text) = std::str::from_utf8(&raw) {
                    extra.merge_json(rel, text);
                }
            }
        }
    }

    let mut icon_path = String::new();
    let mut icon_source: Option<String> = None;
    let mut icon_bytes: Option<Vec<u8>> = None;
    let mut icon_candidates: Vec<String> = Vec::new();
    if let Some(ref rel) = extra.icon_rel {
        icon_candidates.push(rel.clone());
    }
    for ext in ICON_EXTENSIONS {
        icon_candidates.push(format!("icon.{ext}"));
    }
    for candidate in icon_candidates {
        if let Some((actual_rel, full)) = find_folder_file_ci(&files, &candidate) {
            if let Some(ext) = valid_icon_extension(full) {
                if let Ok(raw) = read_bounded_no_symlink(full, MAX_PUBLISH_ICON_BYTES, "addon icon") {
                    if !raw.is_empty() && has_valid_image_magic(&ext, &raw) {
                        icon_path = full.to_string_lossy().into_owned();
                        icon_source = Some(actual_rel.to_string());
                        icon_bytes = Some(raw);
                        break;
                    }
                }
            }
        }
    }

    let effective_root = extra.path.clone().unwrap_or(root);
    let sync_files: Vec<DraftSyncFile> = extra
        .sync_entries
        .iter()
        .map(|entry| {
            let resolved = resolve_local_sync_file(&addon_dir, &effective_root, entry);
            match resolved {
                Some((full_path, size)) => DraftSyncFile {
                    target: entry.target.clone(),
                    live: entry.live,
                    file_path: full_path.to_string_lossy().into_owned(),
                    size,
                    included: true,
                },
                None => DraftSyncFile {
                    target: entry.target.clone(),
                    live: entry.live,
                    file_path: String::new(),
                    size: 0,
                    included: false,
                },
            }
        })
        .collect();

    Ok(assemble_draft_meta(DraftSourceParts {
        is_folder: true,
        root: effective_root,
        default_id,
        lua: &lua,
        extra,
        icon_path,
        icon_source,
        icon_bytes,
        sync_files,
    }))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn check_no_symlinks_under(base: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(base) else {
        return false;
    };
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                let Ok(meta) = std::fs::symlink_metadata(&cur) else {
                    return false;
                };
                if meta.file_type().is_symlink() {
                    return false;
                }
            }
            std::path::Component::CurDir => {}
            _ => return false,
        }
    }
    true
}

fn resolve_local_sync_file(addon_dir: &Path, root: &str, entry: &SyncConfigEntry) -> Option<(PathBuf, u64)> {
    let prefix = format!("{root}/");
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(rel) = strip_prefix_ci(&entry.target, &prefix) {
        candidates.push(addon_dir.join(rel));
    }
    if let Some((_, rel)) = entry.target.split_once('/') {
        candidates.push(addon_dir.join(rel));
    }
    if let Some(rel) = strip_prefix_ci(&entry.path, &prefix) {
        candidates.push(addon_dir.join(rel));
    }
    candidates.push(addon_dir.join(&entry.path));
    candidates.push(addon_dir.join(".data").join(&entry.path));
    if let Some(leaf) = entry.target.rsplit('/').next().filter(|s| !s.is_empty()) {
        candidates.push(addon_dir.join(".data").join(leaf));
    }
    for cand in candidates {
        if !check_no_symlinks_under(addon_dir, &cand) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&cand) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let len = meta.len();
        if len <= MAX_PUBLISH_SYNC_FILE_BYTES as u64 {
            return Some((cand, len));
        }
    }
    None
}

struct DraftSourceParts<'a> {
    is_folder: bool,
    root: String,
    default_id: String,
    lua: &'a main_lua::MainLuaInfo,
    extra: ExtraMetadata,
    icon_path: String,
    icon_source: Option<String>,
    icon_bytes: Option<Vec<u8>>,
    sync_files: Vec<DraftSyncFile>,
}

fn assemble_draft_meta(parts: DraftSourceParts<'_>) -> DraftZipMeta {
    let DraftSourceParts {
        is_folder,
        root,
        default_id,
        lua,
        extra,
        icon_path,
        icon_source,
        icon_bytes,
        sync_files,
    } = parts;
    let mut metadata_sources: Vec<String> = Vec::new();
    if lua.name.is_some() || lua.version.is_some() || lua.author.is_some() || lua.description.is_some() {
        metadata_sources.push("main.lua".to_string());
    }
    for src in extra.sources {
        if !metadata_sources.iter().any(|s| s.eq_ignore_ascii_case(&src)) {
            metadata_sources.push(src);
        }
    }
    if let Some(icon_label) = icon_source {
        if !metadata_sources.iter().any(|s| s.eq_ignore_ascii_case(&icon_label)) {
            metadata_sources.push(icon_label);
        }
    }

    let suggested_id = extra.id.unwrap_or(default_id);
    let name = extra.name.or_else(|| lua.name.clone()).unwrap_or_else(|| root.clone());
    let version = extra.version.or_else(|| lua.version.clone()).unwrap_or_default();
    let author = extra.author.or_else(|| lua.author.clone()).unwrap_or_default();
    let description = extra
        .description
        .or_else(|| lua.description.clone())
        .unwrap_or_default();

    DraftZipMeta {
        is_folder,
        suggested_id,
        path: root,
        name,
        version,
        author,
        description,
        repo: extra.repo.unwrap_or_default(),
        branch: extra.branch.unwrap_or_default(),
        tags: extra.tags,
        keywords: extra.keywords,
        dependencies: extra.dependencies,
        library: extra.library,
        kofi: extra.kofi.unwrap_or_default(),
        icon_path,
        icon_bytes,
        sync_files,
        warnings: lua.warnings.clone(),
        metadata_sources,
    }
}

/// Packs a local addon folder into an in-memory `.zip` archive rooted at `<expected_folder>/...`.
#[cfg(test)]
pub fn pack_folder_to_zip_bytes(dir_path: &Path, expected_folder: &str) -> Result<Vec<u8>> {
    pack_folder_to_zip_bytes_excluding(dir_path, expected_folder, &[])
}

fn sync_paths_overlap_ci(a: &str, b: &str) -> bool {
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
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_files_lower = HashSet::new();
    let mut seen_dirs_lower = HashSet::new();
    let mut total_bytes: u64 = 0;
    collect_folder_files(
        &addon_dir,
        "",
        0,
        &mut files,
        &mut seen_files_lower,
        &mut seen_dirs_lower,
        &mut total_bytes,
    )?;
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

fn resolve_addon_folder(dir_path: &Path) -> Result<(PathBuf, String)> {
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

fn is_skipped_pack_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(".data")
        || name.eq_ignore_ascii_case(".git")
        || name.eq_ignore_ascii_case("__macosx")
        || name.eq_ignore_ascii_case(".ds_store")
        || name.eq_ignore_ascii_case("thumbs.db")
}

fn collect_folder_files(
    dir: &Path,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
    seen_files_lower: &mut HashSet<String>,
    seen_dirs_lower: &mut HashSet<String>,
    total_bytes: &mut u64,
) -> Result<()> {
    if depth > MAX_FOLDER_PACK_DEPTH {
        bail!("Addon folder nesting exceeds {MAX_FOLDER_PACK_DEPTH} levels.");
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("listing {}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            bail!("Refusing to pack non-UTF-8 file name in {}.", dir.display());
        };
        if is_skipped_pack_name(name) {
            continue;
        }
        if let Some(why) = installer::name_problem(name) {
            bail!(
                "Refusing to pack disallowed file name {name:?} in {}: {why}",
                dir.display()
            );
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).with_context(|| format!("inspecting {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "Addon folder contains a symbolic link ({}), which is not allowed.",
                path.display()
            );
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if clean_rel_path(&rel).as_deref() != Some(rel.as_str()) {
            bail!("Refusing to pack unsafe relative path {rel:?}.");
        }
        let low = rel.to_ascii_lowercase();
        if meta.is_dir() {
            if seen_files_lower.contains(&low) || !seen_dirs_lower.insert(low) {
                bail!("Addon folder contains case-colliding directory {rel:?}.");
            }
            collect_folder_files(
                &path,
                &rel,
                depth + 1,
                out,
                seen_files_lower,
                seen_dirs_lower,
                total_bytes,
            )?;
        } else if meta.is_file() {
            if !seen_files_lower.insert(low.clone()) || seen_dirs_lower.contains(&low) {
                bail!("Addon folder contains duplicate or case-colliding file {rel:?}.");
            }
            if out.len() >= MAX_FOLDER_PACK_FILES {
                bail!("Addon folder contains more than {MAX_FOLDER_PACK_FILES} files.");
            }
            *total_bytes = total_bytes.saturating_add(meta.len());
            if *total_bytes > MAX_FOLDER_UNPACKED_BYTES {
                bail!(
                    "Addon folder exceeds the {} MiB unpacked limit.",
                    MAX_FOLDER_UNPACKED_BYTES / (1024 * 1024)
                );
            }
            out.push((rel, path));
        } else {
            bail!(
                "Addon folder contains a special file ({}), which is not allowed.",
                path.display()
            );
        }
    }
    Ok(())
}

fn find_folder_file_ci<'a>(files: &'a [(String, PathBuf)], target_rel: &str) -> Option<(&'a str, &'a Path)> {
    files
        .iter()
        .find(|(rel, _)| rel.eq_ignore_ascii_case(target_rel))
        .map(|(rel, full)| (rel.as_str(), full.as_path()))
}

fn read_zip_subfile_ci(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    root: &str,
    sub_rel: &str,
    max_bytes: usize,
) -> Option<(String, Vec<u8>)> {
    let prefix = format!("{root}/");
    for i in 0..archive.len() {
        let entry = archive.by_index(i).ok()?;
        if entry.is_dir() || entry.is_symlink() {
            continue;
        }
        let enclosed = entry.enclosed_name()?;
        let rel = enclosed
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => s.to_str(),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let Some(sub) = rel.strip_prefix(&prefix) else {
            continue;
        };
        if !sub.eq_ignore_ascii_case(sub_rel) {
            continue;
        }
        let declared = entry.size();
        if declared > max_bytes as u64 {
            return None;
        }
        let mut out = Vec::with_capacity((declared as usize).min(64 * 1024));
        let limit = (max_bytes as u64).min(declared).saturating_add(1);
        entry.take(limit).read_to_end(&mut out).ok()?;
        if out.len() as u64 != declared || out.len() > max_bytes {
            return None;
        }
        return Some((sub.to_string(), out));
    }
    None
}

fn clean_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn normalize_repo_field(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    for prefix in ["https://", "http://"] {
        if s.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix)) {
            s = &s[prefix.len()..];
        }
    }
    if s.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("www.")) {
        s = &s[4..];
    }
    if s.get(..11).is_some_and(|p| p.eq_ignore_ascii_case("github.com/")) {
        s = &s[11..];
    }
    let s = s.trim_matches('/');
    let s = s.strip_suffix(".git").unwrap_or(s);
    is_valid_github_repo(s).then(|| s.to_string())
}

fn normalize_tags(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = items
        .into_iter()
        .filter_map(|raw| {
            let t = raw.trim().to_ascii_lowercase();
            let valid = !t.is_empty()
                && t.len() <= 32
                && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            valid.then_some(t)
        })
        .collect();
    out.sort();
    out.dedup();
    out.truncate(12);
    out
}

fn parse_json_string_list(val: serde_json::Value) -> Vec<String> {
    match val {
        serde_json::Value::Array(items) => items
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        serde_json::Value::String(s) => s.split(',').map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

fn normalize_list(items: Vec<String>, max_items: usize, max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().count() > max_chars {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
        {
            out.push(trimmed.to_string());
        }
        if out.len() >= max_items {
            break;
        }
    }
    out
}

/// Reads bounded icon bytes from either a local image path or a `zip:<rel>` entry inside `source_path`.
pub fn read_icon_preview_bytes(icon_path: &str, source_path: &str) -> Option<Vec<u8>> {
    let cleaned = clean_user_path(icon_path);
    if cleaned.is_empty() {
        return None;
    }
    if let Some(embedded_rel) = cleaned.strip_prefix(ZIP_ICON_PREFIX) {
        let clean_rel = clean_rel_path(embedded_rel.trim()).filter(|p| !p.is_empty())?;
        let ext = valid_icon_extension(Path::new(&clean_rel))?;
        let src = clean_user_path(source_path);
        if src.is_empty() {
            return None;
        }
        let zip_bytes = read_bounded_no_symlink(Path::new(&src), MAX_PUBLISH_ZIP_BYTES, "addon zip").ok()?;
        let scanned = installer::inspect_zip(&zip_bytes).ok()?;
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes.as_slice())).ok()?;
        let (_, bytes) = read_zip_subfile_ci(&mut archive, scanned.root_name(), &clean_rel, MAX_PUBLISH_ICON_BYTES)?;
        return (!bytes.is_empty() && has_valid_image_magic(&ext, &bytes)).then_some(bytes);
    }
    let ip = PathBuf::from(&cleaned);
    let ext = valid_icon_extension(&ip)?;
    let bytes = read_bounded_no_symlink(&ip, MAX_PUBLISH_ICON_BYTES, "addon icon").ok()?;
    (!bytes.is_empty() && has_valid_image_magic(&ext, &bytes)).then_some(bytes)
}

fn valid_icon_extension(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| ICON_EXTENSIONS.contains(&s.as_str()))
}

pub async fn fetch_publish_status(shared: &Shared, api: &Api, source_url: &str) -> Result<PublishStatus> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    let status = api.publish_status(source_url, &token, allow_http).await?;
    let pending_count = status.pending_reviews.len() + status.pending_collaborator_reviews.len();
    let mut app = shared.write_or_recover();
    // Guard against sign-out or source removal while the request was in flight.
    let session_still_matches = app.source_by_url(source_url).is_some()
        && if token.is_empty() {
            is_dev_auth_session(&app, source_url)
        } else {
            app.credentials.get(source_url).as_deref() == Some(token.as_str())
        };
    if session_still_matches {
        if let Some(auth) = app.source_auth.get_mut(source_url) {
            auth.publish_enabled = status.enabled;
            auth.is_reviewer = status.is_reviewer;
            auth.pending_reviews = if status.is_reviewer { pending_count } else { 0 };
        }
        app.publish_status.insert(source_url.to_string(), status.clone());
    }
    Ok(status)
}

/// True when `source_url` is a loopback `http://` dev server authenticated via `--dev-auth`
/// (requires client development mode `allow_http`).
pub fn is_dev_auth_session(app: &super::App, source_url: &str) -> bool {
    if !app.settings.allow_http {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(source_url) else {
        return false;
    };
    if parsed.scheme() != "http" || !parsed.host_str().is_some_and(addon_shared::is_loopback_host) {
        return false;
    }
    app.source_auth
        .get(source_url)
        .is_some_and(|a| a.enabled && a.provider.as_deref() == Some("dev") && a.user.is_some())
}

fn resolve_publish_token(app: &super::App, source_url: &str) -> Result<String> {
    if let Some(tok) = app.credentials.get(source_url) {
        return Ok(tok);
    }
    if is_dev_auth_session(app, source_url) {
        return Ok(String::new());
    }
    bail!("Sign in with Discord on this server first.")
}

/// Links a local Ed25519 author key via challenge-response; when `replace`, persists only after server confirmation.
pub async fn link_author_key(shared: &Shared, api: &Api, source_url: &str, replace: bool) -> Result<String> {
    let (token, allow_http, discord_id, signing_key, public_key, old_key, persist_after) = {
        let app = shared.read_or_recover();
        app.check_url_allowed(source_url)?;
        let token = resolve_publish_token(&app, source_url)?;
        let discord_id = app
            .source_auth
            .get(source_url)
            .and_then(|a| a.user.as_ref())
            .map(|u| u.id.clone())
            .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))?;
        let prev_key = app.credentials.get_author_key(source_url);
        let (sk, pk, persist_after) = if replace {
            let (sk, pk) = crate::credentials::CredentialStore::generate_author_key()?;
            (sk, pk, true)
        } else if let Some(existing) = prev_key.clone() {
            let pk = addon_shared::format_public_key(&existing.verifying_key());
            (existing, pk, false)
        } else {
            let (sk, pk) = crate::credentials::CredentialStore::generate_author_key()?;
            (sk, pk, true)
        };
        (
            token,
            app.settings.allow_http,
            discord_id,
            sk,
            pk,
            replace.then_some(prev_key).flatten(),
            persist_after,
        )
    };

    let challenge = api.publish_key_challenge(source_url, &token, allow_http).await?;
    let sig = sign_key_registration(&discord_id, &challenge.nonce, &signing_key);
    let old_key_signature = old_key.map(|prev| {
        use ed25519_dalek::Signer;
        let payload = key_registration_payload(&discord_id, &challenge.nonce, &public_key);
        B64.encode(prev.sign(&payload).to_bytes())
    });
    let resp = api
        .publish_key_register(
            source_url,
            &token,
            allow_http,
            &RegisterKeyRequest {
                challenge_id: challenge.challenge_id,
                public_key,
                signature: sig,
                replace,
                old_key_signature,
            },
        )
        .await?;
    if persist_after {
        shared
            .write_or_recover()
            .credentials
            .set_author_key(source_url, &signing_key)?;
    }
    let _ = fetch_publish_status(shared, api, source_url).await;
    Ok(resp.message)
}

/// Validates, signs, and submits a new addon or update to `source_url`.
pub async fn submit_addon(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    mut draft: PublishDraft,
) -> Result<PublishSubmitResponse> {
    let zip_path_str = clean_user_path(&draft.zip_path);
    if zip_path_str.is_empty() {
        bail!("Choose an addon .zip file or folder first.");
    }
    // If required fields are still blank (e.g. submitted immediately after pasting a path),
    // populate missing fields from the zip/folder metadata before validating.
    if draft.id.trim().is_empty()
        || draft.name.trim().is_empty()
        || draft.version.trim().is_empty()
        || draft.path.trim().is_empty()
    {
        let inspect_path = PathBuf::from(&zip_path_str);
        if let Ok(meta) = tokio::task::spawn_blocking(move || inspect_draft_source(&inspect_path))
            .await
            .context("inspecting addon source failed")?
        {
            if draft.id.trim().is_empty() {
                draft.id = meta.suggested_id;
            }
            if draft.path.trim().is_empty() {
                draft.path = meta.path;
            }
            if draft.name.trim().is_empty() {
                draft.name = meta.name;
            }
            if draft.version.trim().is_empty() {
                draft.version = meta.version;
            }
            if draft.author.trim().is_empty() {
                draft.author = meta.author;
            }
            if draft.description.trim().is_empty() {
                draft.description = meta.description;
            }
            if draft.repo.trim().is_empty() {
                draft.repo = meta.repo;
            }
            if draft.branch.trim().is_empty() {
                draft.branch = meta.branch;
            }
            if draft.tags.is_empty() {
                draft.tags = meta.tags;
            }
            if draft.keywords.is_empty() {
                draft.keywords = meta.keywords;
            }
            if draft.dependencies.is_empty() {
                draft.dependencies = meta.dependencies;
            }
            if !draft.library && meta.library {
                draft.library = true;
            }
            if draft.kofi.trim().is_empty() {
                draft.kofi = meta.kofi;
            }
            if draft.icon_path.trim().is_empty() {
                draft.icon_path = meta.icon_path;
            }
            if draft.sync_files.is_empty() {
                draft.sync_files = meta.sync_files;
            }
        }
    }
    let id = draft.id.trim().to_string();
    if !addon_shared::is_valid_id(&id) {
        bail!("Addon ID must be 1–64 characters using only letters, digits, hyphens, or underscores.");
    }
    let name = draft.name.trim().to_string();
    if name.is_empty() {
        bail!("Enter an addon name.");
    }
    let version = draft.version.trim().to_string();
    if version.is_empty() {
        bail!("Enter a version (e.g. 1.0.0).");
    }
    let folder = addon_shared::clean_rel_path(draft.path.trim())
        .filter(|p| !p.is_empty() && !p.contains('/'))
        .ok_or_else(|| anyhow!("Enter a single valid in-game folder name (no slashes or '..')."))?;

    // Ensure author key exists locally and is linked to Discord on this server.
    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;

    // Read (or auto-zip folder) & validate archive, optional icon, and included synced files on a blocking thread.
    let icon_path_str = clean_user_path(&draft.icon_path);
    let expected_folder = folder.clone();
    let draft_sync_files = draft.sync_files;
    let (zip_bytes, icon_pair, prepared_sync) = tokio::task::spawn_blocking(move || -> Result<_> {
        // Validate and read included synced files FIRST so folder packing can cleanly omit
        // non-`.data/` synced files from the zip instead of colliding with them on the server.
        let mut prepared_sync: Vec<(String, bool, String, String)> = Vec::new();
        let required_prefix = format!("{expected_folder}/");
        for sf in draft_sync_files {
            if !sf.included {
                continue;
            }
            let fp = clean_user_path(&sf.file_path);
            if fp.is_empty() {
                bail!("Synced file {:?} is checked for upload but has no local file chosen.", sf.target);
            }
            let normalized_raw = sf.target.trim().replace('\\', "/");
            let trimmed_raw = normalized_raw.trim_start_matches('/');
            let mut target = clean_rel_path(trimmed_raw)
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow!("Synced file target {:?} is not a safe relative path.", sf.target))?;
            if let Some(tail) = strip_prefix_ci(&target, &required_prefix) {
                target = format!("{expected_folder}/{tail}");
            } else {
                bail!("Synced file target {target:?} must be inside {expected_folder}/.");
            }
            if prepared_sync
                .iter()
                .any(|(existing, _, _, _)| sync_paths_overlap_ci(existing, &target))
            {
                bail!("Synced file target {target:?} duplicates or overlaps another synced file.");
            }
            if sf.live && !is_safe_live_data_path(&target) {
                bail!("Live synced file {target:?} must use an allowed data extension.");
            }
            let fp_path = Path::new(&fp);
            let zp_base = Path::new(&zip_path_str);
            if fp_path.starts_with(zp_base) && !check_no_symlinks_under(zp_base, fp_path) {
                bail!("refusing to follow symlinked directory or file for synced file ({})", fp_path.display());
            }
            let bytes = read_bounded_no_symlink(fp_path, MAX_PUBLISH_SYNC_FILE_BYTES, "synced file")?;
            if sf.live {
                addon_shared::validate_live_data_bytes(&target, &bytes)
                    .map_err(|why| anyhow!("Live synced file {target:?} rejected: {why}"))?;
            }
            let sha256 = hex::encode(Sha256::digest(&bytes));
            prepared_sync.push((target, sf.live, sha256, B64.encode(bytes)));
        }
        let excluded_sync_targets: Vec<String> = prepared_sync.iter().map(|(t, _, _, _)| t.clone()).collect();

        let zp = PathBuf::from(&zip_path_str);
        let src_meta = std::fs::symlink_metadata(&zp)
            .with_context(|| format!("could not inspect addon source {}", zp.display()))?;
        if src_meta.file_type().is_symlink() {
            bail!("refusing to follow symlink for addon source ({})", zp.display());
        }
        let zip_bytes = if src_meta.is_dir() {
            pack_folder_to_zip_bytes_excluding(&zp, &expected_folder, &excluded_sync_targets)
                .with_context(|| format!("zipping addon folder {}", zp.display()))?
        } else if src_meta.is_file() {
            read_bounded_no_symlink(&zp, MAX_PUBLISH_ZIP_BYTES, "addon zip")?
        } else {
            bail!("{} is not a regular .zip file or folder", zp.display());
        };
        let scanned = installer::inspect_zip(&zip_bytes).with_context(|| format!("validating {}", zp.display()))?;
        if scanned.root_name() != expected_folder {
            bail!(
                "Zip top-level folder ({:?}) does not match the in-game folder name ({:?}).",
                scanned.root_name(),
                expected_folder
            );
        }
        if !excluded_sync_targets.is_empty() {
            let mut archive = ZipArchive::new(Cursor::new(zip_bytes.as_slice()))
                .context("checking addon zip against synced files")?;
            for i in 0..archive.len() {
                let entry = archive.by_index(i).context("reading zip entry")?;
                if entry.is_dir() {
                    continue;
                }
                let Some(rel) = entry
                    .enclosed_name()
                    .and_then(|p| p.to_str().map(|s| s.replace('\\', "/")))
                else {
                    continue;
                };
                if let Some(target) = excluded_sync_targets
                    .iter()
                    .find(|t| sync_paths_overlap_ci(&rel, t))
                {
                    bail!(
                        "Archive entry {rel:?} conflicts with synced file {target:?}; remove it from the .zip or uncheck the synced file."
                    );
                }
            }
        }
        let icon_pair = if let Some(embedded_rel) = icon_path_str.strip_prefix(ZIP_ICON_PREFIX) {
            let clean_icon_rel = clean_rel_path(embedded_rel.trim())
                .filter(|p| !p.is_empty())
                .ok_or_else(|| anyhow!("Invalid embedded icon path {icon_path_str:?}."))?;
            let ext = valid_icon_extension(Path::new(&clean_icon_rel))
                .ok_or_else(|| anyhow!("Icon must be a .png, .webp, .jpg, or .jpeg file."))?;
            let mut archive = ZipArchive::new(Cursor::new(zip_bytes.as_slice()))
                .context("reading embedded icon from addon zip")?;
            let (_, bytes) = read_zip_subfile_ci(
                &mut archive,
                scanned.root_name(),
                &clean_icon_rel,
                MAX_PUBLISH_ICON_BYTES,
            )
            .ok_or_else(|| {
                anyhow!("Embedded icon {clean_icon_rel:?} was not found in the addon archive or exceeds the icon size limit.")
            })?;
            if !has_valid_image_magic(&ext, &bytes) {
                bail!("Embedded icon {clean_icon_rel:?} does not match a valid .{ext} image header.");
            }
            Some((ext, B64.encode(bytes)))
        } else if !icon_path_str.is_empty() {
            let ip = PathBuf::from(&icon_path_str);
            let ext = valid_icon_extension(&ip)
                .ok_or_else(|| anyhow!("Icon must be a .png, .webp, .jpg, or .jpeg file."))?;
            let bytes = read_bounded_no_symlink(&ip, MAX_PUBLISH_ICON_BYTES, "addon icon")?;
            if !has_valid_image_magic(&ext, &bytes) {
                bail!("Icon file {} does not match a valid .{ext} image header.", ip.display());
            }
            Some((ext, B64.encode(bytes)))
        } else {
            None
        };
        Ok((zip_bytes, icon_pair, prepared_sync))
    })
    .await
    .context("preparing addon archive failed")??;

    let zip_sha256 = hex::encode(Sha256::digest(&zip_bytes));
    let timestamp = now_unix_secs();
    let sync_digest_refs: Vec<SubmitSyncDigestEntry<'_>> = prepared_sync
        .iter()
        .map(|(target, live, sha256, _)| SubmitSyncDigestEntry {
            target: target.as_str(),
            live: *live,
            sha256: sha256.as_str(),
        })
        .collect();
    let signature = sign_submit_with_sync(
        &SubmitVerifyInput {
            discord_user_id: &discord_id,
            addon_id: &id,
            version: &version,
            path: &folder,
            zip_sha256: &zip_sha256,
            timestamp,
        },
        &sync_digest_refs,
        &signing_key,
    );
    let sync_files: Vec<PublishSubmitSyncFile> = prepared_sync
        .into_iter()
        .map(|(target, live, _, content_base64)| PublishSubmitSyncFile {
            target,
            live,
            content_base64,
        })
        .collect();

    let (icon_ext, icon_base64) = match icon_pair {
        Some((ext, b64)) => (Some(ext), Some(b64)),
        None => (None, None),
    };
    let normalized_repo = {
        let trimmed = draft.repo.trim();
        if trimmed.is_empty() {
            String::new()
        } else {
            normalize_repo_field(trimmed).unwrap_or_else(|| trimmed.to_string())
        }
    };
    let kofi = {
        let trimmed = draft.kofi.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    let req = PublishSubmitRequest {
        id,
        name,
        version,
        description: draft.description.trim().to_string(),
        long_description: String::new(),
        path: folder,
        tags: draft.tags,
        author: draft.author.trim().to_string(),
        repo: normalized_repo,
        branch: draft.branch.trim().to_string(),
        dependencies: draft.dependencies,
        keywords: draft.keywords,
        library: draft.library,
        kofi,
        notes: draft.notes.trim().to_string(),
        zip_base64: B64.encode(zip_bytes),
        icon_base64,
        icon_ext,
        sync_files,
        timestamp,
        signature,
    };

    let resp = api.publish_submit(source_url, &token, allow_http, &req).await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    if resp.status == "published" {
        let _ = refresh_source(shared, api, source_url).await;
    }
    Ok(resp)
}

/// Owner-signed request to add a collaborator (queued for moderator approval).
pub async fn request_collaborator(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    collaborator_id: &str,
    collaborator_name: &str,
) -> Result<String> {
    let collab_id = collaborator_id.trim();
    if !addon_shared::is_valid_discord_snowflake(collab_id) {
        bail!("Enter a valid 15–22 digit Discord user ID for the collaborator.");
    }
    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
    let timestamp = now_unix_secs();
    let signature = sign_collaborator_action("request", &discord_id, addon_id, collab_id, timestamp, &signing_key);
    let resp = api
        .publish_request_collaborator(
            source_url,
            &token,
            allow_http,
            &CollaboratorActionRequest {
                addon_id: addon_id.to_string(),
                collaborator_id: collab_id.to_string(),
                collaborator_name: collaborator_name.trim().to_string(),
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    Ok(resp.message)
}

/// Owner-signed immediate removal of a collaborator or pending collaborator request.
pub async fn remove_collaborator(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    collaborator_id: &str,
) -> Result<String> {
    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
    let timestamp = now_unix_secs();
    let signature = sign_collaborator_action(
        "remove",
        &discord_id,
        addon_id,
        collaborator_id,
        timestamp,
        &signing_key,
    );
    let resp = api
        .publish_remove_collaborator(
            source_url,
            &token,
            allow_http,
            &CollaboratorActionRequest {
                addon_id: addon_id.to_string(),
                collaborator_id: collaborator_id.to_string(),
                collaborator_name: String::new(),
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    Ok(resp.message)
}

/// Parameters for uploading or updating a server-synced file on a catalog addon.
pub struct SyncFileUpsertInput<'a> {
    pub source_url: &'a str,
    pub addon_id: &'a str,
    pub addon_folder: &'a str,
    pub local_file_path: &'a str,
    pub target_input: &'a str,
    pub live: bool,
}

/// Uploads or updates a server-synced file for an existing catalog addon.
pub async fn upsert_sync_file(shared: &Shared, api: &Api, input: &SyncFileUpsertInput<'_>) -> Result<String> {
    let (source_url, addon_id, addon_folder, local_file_path, target_input, live) = (
        input.source_url,
        input.addon_id,
        input.addon_folder,
        input.local_file_path,
        input.target_input,
        input.live,
    );
    let cleaned_file = clean_user_path(local_file_path);
    if cleaned_file.is_empty() {
        bail!("Choose a local file to upload first.");
    }
    let folder = clean_rel_path(addon_folder.trim())
        .filter(|p| !p.is_empty() && !p.contains('/'))
        .ok_or_else(|| anyhow!("Addon folder name is invalid."))?;

    let raw_target = target_input.trim().replace('\\', "/");
    let resolved_target = if raw_target.is_empty() {
        let fname = Path::new(&cleaned_file)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("Enter a target path inside {folder}/."))?;
        format!("{folder}/{fname}")
    } else {
        let cleaned_input = clean_rel_path(raw_target.trim_start_matches('/'))
            .filter(|p| !p.is_empty())
            .ok_or_else(|| anyhow!("Target path {raw_target:?} must be a safe relative path inside {folder}/."))?;
        if let Some((head, tail)) = cleaned_input.split_once('/') {
            if head.eq_ignore_ascii_case(&folder) && !tail.is_empty() {
                format!("{folder}/{tail}")
            } else {
                format!("{folder}/{cleaned_input}")
            }
        } else {
            format!("{folder}/{cleaned_input}")
        }
    };
    let target = clean_rel_path(&resolved_target)
        .filter(|p| p.starts_with(&format!("{folder}/")))
        .ok_or_else(|| anyhow!("Target path {resolved_target:?} must be a safe path inside {folder}/."))?;

    if live && !is_safe_live_data_path(&target) {
        bail!(
            "Live synced file {target} must use an allowed data extension (.json, .txt, .csv, .xml, .toml, .yaml, .ini, .cfg, .dat, .md, .png/.jpg/.webp, or a pure-data .lua table other than main.lua); turn off Live data for code files."
        );
    }

    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;

    let file_path_owned = cleaned_file.clone();
    let target_for_check = target.clone();
    let (bytes, sha256) = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String)> {
        let bytes = read_bounded_no_symlink(Path::new(&file_path_owned), MAX_PUBLISH_SYNC_FILE_BYTES, "synced file")?;
        if live {
            addon_shared::validate_live_data_bytes(&target_for_check, &bytes)
                .map_err(|why| anyhow!("Live synced file {target_for_check} failed data validation: {why}"))?;
        } else if main_lua::is_lua_rel_path(&target_for_check) {
            main_lua::lint_lua_script(&bytes).map_err(|why| anyhow!("Invalid Lua in {target_for_check}: {why}"))?;
        }
        let sha = hex::encode(Sha256::digest(&bytes));
        Ok((bytes, sha))
    })
    .await
    .context("reading synced file failed")??;

    let timestamp = now_unix_secs();
    let signature = sign_sync_file_upsert(&discord_id, addon_id, &target, live, &sha256, timestamp, &signing_key);
    let resp = api
        .publish_sync_file_upsert(
            source_url,
            &token,
            allow_http,
            &PublishSyncFileUpsertRequest {
                addon_id: addon_id.to_string(),
                target,
                live,
                content_base64: B64.encode(bytes),
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    let _ = refresh_source(shared, api, source_url).await;
    Ok(resp.message)
}

/// Removes a server-synced file from an existing catalog addon.
pub async fn remove_sync_file(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    target: &str,
) -> Result<String> {
    let target_clean = clean_rel_path(target.trim())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("Invalid synced file target."))?;
    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
    let timestamp = now_unix_secs();
    let signature = sign_sync_file_remove(&discord_id, addon_id, &target_clean, timestamp, &signing_key);
    let resp = api
        .publish_sync_file_remove(
            source_url,
            &token,
            allow_http,
            &PublishSyncFileRemoveRequest {
                addon_id: addon_id.to_string(),
                target: target_clean,
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    let _ = refresh_source(shared, api, source_url).await;
    Ok(resp.message)
}

/// Reviewer action: approve or reject a pending addon submission.
pub async fn review_submission(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    submission_id: &str,
    approve: bool,
    note: &str,
) -> Result<String> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    let resp = api
        .publish_review_submission(
            source_url,
            &token,
            allow_http,
            &ReviewDecisionRequest {
                id: submission_id.to_string(),
                approve,
                note: note.trim().to_string(),
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    if approve {
        let _ = refresh_source(shared, api, source_url).await;
    }
    Ok(resp.message)
}

/// Reviewer action: approve or reject a pending collaborator request.
pub async fn review_collaborator(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    request_id: &str,
    approve: bool,
    note: &str,
) -> Result<String> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    let resp = api
        .publish_review_collaborator(
            source_url,
            &token,
            allow_http,
            &ReviewDecisionRequest {
                id: request_id.to_string(),
                approve,
                note: note.trim().to_string(),
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    Ok(resp.message)
}

/// Reviewer action: fetch the file list and safe text/Lua previews of a pending submission.
pub async fn inspect_submission_files(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    submission_id: &str,
) -> Result<SubmissionFilesResponse> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    api.publish_inspect_submission_files(source_url, &token, allow_http, submission_id)
        .await
}

/// Reviewer action: download the staged `.zip` of a pending submission to disk for offline review.
pub async fn download_submission_zip(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    submission_id: &str,
    dest_path: &Path,
) -> Result<String> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    let bytes = api
        .publish_download_submission_zip(source_url, &token, allow_http, submission_id)
        .await?;
    let dest = dest_path.to_path_buf();
    let byte_len = bytes.len() as u64;
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Ok(meta) = std::fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() {
                bail!("refusing to overwrite symbolic link {}", dest.display());
            }
            if meta.is_dir() {
                bail!("{} is a directory", dest.display());
            }
        }
        std::fs::write(&dest, &bytes).with_context(|| format!("writing {}", dest.display()))?;
        Ok(())
    })
    .await
    .context("saving downloaded submission zip")??;
    Ok(format!(
        "Saved submission zip ({}) to {}",
        super::human_size(byte_len),
        dest_path.display()
    ))
}

/// Lists archived releases of a published addon available for rollback.
pub async fn fetch_addon_history(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
) -> Result<AddonHistoryResponse> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    api.publish_addon_history(source_url, &token, allow_http, addon_id)
        .await
}

/// Owner/reviewer action: roll back a live addon to an archived release.
pub async fn rollback_addon(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    target_release: u64,
    reason: &str,
) -> Result<String> {
    if target_release == 0 {
        bail!("Select a valid release number to roll back to.");
    }
    let is_reviewer = {
        let app = shared.read_or_recover();
        app.publish_status.get(source_url).is_some_and(|s| s.is_reviewer)
            || app.source_auth.get(source_url).is_some_and(|a| a.is_reviewer)
    };
    let (token, allow_http, timestamp, signature) = if is_reviewer {
        let (tok, http) = auth_context(shared, source_url)?;
        (tok, http, 0, String::new())
    } else {
        let (tok, http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
        let ts = now_unix_secs();
        let target_str = target_release.to_string();
        let sig = sign_addon_manage_action("rollback", &discord_id, addon_id, &target_str, ts, &signing_key);
        (tok, http, ts, sig)
    };
    let resp = api
        .publish_rollback_addon(
            source_url,
            &token,
            allow_http,
            &RollbackAddonRequest {
                addon_id: addon_id.to_string(),
                target_release,
                reason: reason.trim().to_string(),
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    let _ = refresh_source(shared, api, source_url).await;
    Ok(resp.message)
}

/// Owner/reviewer action: transfer ownership of a published addon (or adopt a disk-only addon) to another Discord user.
pub async fn transfer_addon_owner(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    new_owner_id: &str,
) -> Result<String> {
    let new_owner_id = new_owner_id.trim();
    if !is_valid_discord_snowflake(new_owner_id) {
        bail!("New owner Discord User ID must be a 15–22 digit number.");
    }
    let is_reviewer = {
        let app = shared.read_or_recover();
        app.publish_status.get(source_url).is_some_and(|s| s.is_reviewer)
            || app.source_auth.get(source_url).is_some_and(|a| a.is_reviewer)
    };
    let (token, allow_http, timestamp, signature) = if is_reviewer {
        let (tok, http) = auth_context(shared, source_url)?;
        (tok, http, 0, String::new())
    } else {
        let (tok, http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
        let ts = now_unix_secs();
        let sig = sign_addon_manage_action("transfer", &discord_id, addon_id, new_owner_id, ts, &signing_key);
        (tok, http, ts, sig)
    };
    let resp = api
        .publish_transfer_owner(
            source_url,
            &token,
            allow_http,
            &TransferOwnerRequest {
                addon_id: addon_id.to_string(),
                new_owner_id: new_owner_id.to_string(),
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    Ok(resp.message)
}

/// Owner/reviewer action: unpublish (remove) a live addon from the server catalog.
pub async fn unpublish_addon(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    reason: &str,
) -> Result<String> {
    let is_reviewer = {
        let app = shared.read_or_recover();
        app.publish_status.get(source_url).is_some_and(|s| s.is_reviewer)
            || app.source_auth.get(source_url).is_some_and(|a| a.is_reviewer)
    };
    let (token, allow_http, timestamp, signature) = if is_reviewer {
        let (tok, http) = auth_context(shared, source_url)?;
        (tok, http, 0, String::new())
    } else {
        let (tok, http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
        let ts = now_unix_secs();
        let sig = sign_addon_manage_action("unpublish", &discord_id, addon_id, "", ts, &signing_key);
        (tok, http, ts, sig)
    };
    let resp = api
        .publish_unpublish_addon(
            source_url,
            &token,
            allow_http,
            &UnpublishAddonRequest {
                addon_id: addon_id.to_string(),
                reason: reason.trim().to_string(),
                timestamp,
                signature,
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    let _ = refresh_source(shared, api, source_url).await;
    Ok(resp.message)
}

/// Reviewer action: update per-addon access gating (`require-auth`, `require-roles`) and operator `warning`.
pub async fn update_addon_policy(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    require_auth: bool,
    roles_csv: &str,
    warning: &str,
) -> Result<String> {
    let mut require_roles = Vec::new();
    for part in roles_csv.split([',', ' ', '\n', '\r', '\t']) {
        let role = part.trim();
        if role.is_empty() {
            continue;
        }
        if !is_valid_discord_snowflake(role) {
            bail!("Discord role ID {role:?} must be a 15–22 digit number.");
        }
        if !require_roles.iter().any(|r| r == role) {
            require_roles.push(role.to_string());
        }
    }
    let (token, allow_http) = auth_context(shared, source_url)?;
    let resp = api
        .publish_update_addon_policy(
            source_url,
            &token,
            allow_http,
            &UpdateAddonPolicyRequest {
                addon_id: addon_id.trim().to_string(),
                require_auth: require_auth || !require_roles.is_empty(),
                require_roles,
                warning: warning.trim().to_string(),
            },
        )
        .await?;
    let _ = fetch_publish_status(shared, api, source_url).await;
    let _ = refresh_source(shared, api, source_url).await;
    Ok(resp.message)
}

fn auth_context(shared: &Shared, source_url: &str) -> Result<(String, bool)> {
    let app = shared.read_or_recover();
    app.check_url_allowed(source_url)?;
    let token = resolve_publish_token(&app, source_url)?;
    Ok((token, app.settings.allow_http))
}

/// Links on first use; refuses silently overwriting a different key linked from another PC.
async fn ensure_ready_signing_key(
    shared: &Shared,
    api: &Api,
    source_url: &str,
) -> Result<(String, bool, String, ed25519_dalek::SigningKey)> {
    let (token, allow_http, discord_id, signing_key, local_pub, cached_server_key) = {
        let app = shared.read_or_recover();
        app.check_url_allowed(source_url)?;
        let token = resolve_publish_token(&app, source_url)?;
        let discord_id = app
            .source_auth
            .get(source_url)
            .and_then(|a| a.user.as_ref())
            .map(|u| u.id.clone())
            .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))?;
        let (sk, pk, _) = app.credentials.ensure_author_key(source_url)?;
        let cached = app
            .publish_status
            .get(source_url)
            .and_then(|s| s.registered_key.clone());
        (token, app.settings.allow_http, discord_id, sk, pk, cached)
    };

    let server_key = match cached_server_key {
        Some(ref k) if k == &local_pub => Some(k.clone()),
        _ => {
            let fresh = api.publish_status(source_url, &token, allow_http).await?;
            let rk = fresh.registered_key.clone();
            shared
                .write_or_recover()
                .publish_status
                .insert(source_url.to_string(), fresh);
            rk
        }
    };

    match server_key {
        Some(ref k) if k == &local_pub => {}
        Some(_) => {
            bail!(
                "This Discord account already has a different author signing key linked on this server. \
                 Press \"Rotate / Replace key\" in the Publish dialog to link this device's key."
            );
        }
        None => {
            let challenge = api.publish_key_challenge(source_url, &token, allow_http).await?;
            let sig = sign_key_registration(&discord_id, &challenge.nonce, &signing_key);
            api.publish_key_register(
                source_url,
                &token,
                allow_http,
                &RegisterKeyRequest {
                    challenge_id: challenge.challenge_id,
                    public_key: local_pub,
                    signature: sig,
                    replace: false,
                    old_key_signature: None,
                },
            )
            .await?;
        }
    }

    Ok((token, allow_http, discord_id, signing_key))
}

fn read_bounded_no_symlink(path: &Path, max_bytes: usize, what: &str) -> Result<Vec<u8>> {
    addon_shared::read_bounded_no_symlink(path, max_bytes as u64, what)
}

fn sanitize_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, ' ' | '.') && !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '_').to_string();
    if trimmed.is_empty() {
        "addon".into()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn has_valid_image_magic(ext: &str, bytes: &[u8]) -> bool {
    addon_shared::has_valid_image_magic(ext, bytes)
}

fn now_unix_secs() -> i64 {
    addon_shared::now_unix_secs()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const TINY_PNG: &[u8] = &[
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89,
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
}
