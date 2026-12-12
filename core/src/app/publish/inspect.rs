//! Local draft zip/folder metadata extraction, sync-file resolution, and icon preview.

use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use addon_shared::{
    clean_rel_path,
    config::{parse_config_with_default_path, SyncConfigEntry},
    is_valid_git_branch, is_valid_github_repo, is_valid_id, main_lua,
    publish::{MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_SYNC_FILE_BYTES, MAX_PUBLISH_ZIP_BYTES},
};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use zip::ZipArchive;

use super::ops::{has_valid_image_magic, read_bounded_no_symlink, sanitize_id};
use super::pack::{collect_folder_files, resolve_addon_folder};
use super::*;
use crate::installer;

/// Inspects a local `.zip` archive or addon folder to validate it and pre-fill Publish form fields.
pub fn inspect_draft_source(source_path: &Path) -> Result<DraftZipMeta> {
    inspect_draft_source_with_api(source_path, None)
}

/// Same as [`inspect_draft_source`], optionally running non-blocking AAC `api.lua` checks
/// across all Lua files in the draft and recording advisory findings in `api_notes`.
pub fn inspect_draft_source_with_api(
    source_path: &Path,
    api_spec: Option<&addon_shared::api_check::ApiSpec>,
) -> Result<DraftZipMeta> {
    let meta = std::fs::symlink_metadata(source_path)
        .with_context(|| format!("could not inspect addon source {}", source_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to follow symlink for addon source ({})",
            source_path.display()
        );
    }
    if meta.is_dir() {
        inspect_draft_folder(source_path, api_spec)
    } else if meta.is_file() {
        inspect_draft_zip_file(source_path, api_spec)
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

fn inspect_draft_zip_file(
    zip_path: &Path,
    api_spec: Option<&addon_shared::api_check::ApiSpec>,
) -> Result<DraftZipMeta> {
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

    let mut meta = assemble_draft_meta(DraftSourceParts {
        is_folder: false,
        root: root.clone(),
        default_id,
        lua,
        extra,
        icon_path,
        icon_source,
        icon_bytes,
        sync_files,
    });
    if let Some(spec) = api_spec {
        const MAX_LUA_SCRIPTS: usize = 512;
        const MAX_TOTAL_LUA_BYTES: u64 = 32 * 1024 * 1024;
        let mut session = addon_shared::api_check::ApiCheckSession::new(spec);
        let prefix = format!("{root}/");
        let mut lua_count: usize = 0;
        let mut lua_bytes_total: u64 = 0;
        let mut buf: Vec<u8> = Vec::new();
        for i in 0..archive.len() {
            if lua_count >= MAX_LUA_SCRIPTS || lua_bytes_total >= MAX_TOTAL_LUA_BYTES {
                break;
            }
            let Ok(entry) = archive.by_index(i) else { continue };
            if entry.is_dir() || entry.is_symlink() || entry.size() > main_lua::MAX_MAIN_LUA_BYTES as u64 {
                continue;
            }
            let Some(enclosed) = entry.enclosed_name() else {
                continue;
            };
            let raw = enclosed.to_string_lossy().replace('\\', "/");
            let Some(rel) = raw.strip_prefix(&prefix) else {
                continue;
            };
            if rel.is_empty() || !main_lua::is_lua_rel_path(rel) || main_lua::is_skipped_addon_subpath(rel) {
                continue;
            }
            let remaining = MAX_TOTAL_LUA_BYTES.saturating_sub(lua_bytes_total);
            let max_read = (main_lua::MAX_MAIN_LUA_BYTES as u64).min(remaining);
            if entry.size() > max_read {
                continue;
            }
            buf.clear();
            if entry.take(max_read.saturating_add(1)).read_to_end(&mut buf).is_ok() && buf.len() as u64 <= max_read {
                lua_count += 1;
                lua_bytes_total = lua_bytes_total.saturating_add(buf.len() as u64);
                session.check_bytes(rel, &buf);
            }
        }
        for finding in session.finish() {
            meta.api_notes.push(finding.to_string());
        }
    }
    Ok(meta)
}

fn inspect_draft_folder(dir_path: &Path, api_spec: Option<&addon_shared::api_check::ApiSpec>) -> Result<DraftZipMeta> {
    let (addon_dir, root) = resolve_addon_folder(dir_path)?;
    let mut files = collect_folder_files(&addon_dir)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let rel_files: Vec<String> = files.iter().map(|(rel, _)| rel.clone()).collect();
    let (status, api_findings) = main_lua::inspect_addon_dir_with_files_and_api(&addon_dir, &rel_files, api_spec);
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

    let mut meta = assemble_draft_meta(DraftSourceParts {
        is_folder: true,
        root: effective_root,
        default_id,
        lua: &lua,
        extra,
        icon_path,
        icon_source,
        icon_bytes,
        sync_files,
    });
    for finding in api_findings {
        meta.api_notes.push(finding.to_string());
    }
    Ok(meta)
}

pub(super) fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s.is_char_boundary(prefix.len()) && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

pub(super) fn check_no_symlinks_under(base: &Path, target: &Path) -> bool {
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

pub(super) fn resolve_local_sync_file(addon_dir: &Path, root: &str, entry: &SyncConfigEntry) -> Option<(PathBuf, u64)> {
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
        api_notes: Vec::new(),
        metadata_sources,
    }
}

fn find_folder_file_ci<'a>(files: &'a [(String, PathBuf)], target_rel: &str) -> Option<(&'a str, &'a Path)> {
    files
        .iter()
        .find(|(rel, _)| rel.eq_ignore_ascii_case(target_rel))
        .map(|(rel, full)| (rel.as_str(), full.as_path()))
}

pub(super) fn read_zip_subfile_ci(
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

pub(super) fn normalize_repo_field(raw: &str) -> Option<String> {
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

pub(super) fn valid_icon_extension(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| ICON_EXTENSIONS.contains(&s.as_str()))
}
