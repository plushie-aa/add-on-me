//! Async network and Ed25519 signing operations for Publish Studio and moderator reviews.

use std::{
    io::Cursor,
    path::{Path, PathBuf},
};

use addon_shared::{
    clean_rel_path, has_valid_image_magic, is_safe_live_data_path, is_valid_discord_snowflake, main_lua, now_unix_secs,
    parse_role_tokens,
    publish::{
        key_registration_payload, sign_addon_manage_action, sign_collaborator_action, sign_key_registration,
        sign_submit_with_sync, sign_sync_file_remove, sign_sync_file_upsert, AddonHistoryResponse,
        CollaboratorActionRequest, PublishStatus, PublishSubmitRequest, PublishSubmitResponse, PublishSubmitSyncFile,
        PublishSyncFileRemoveRequest, PublishSyncFileUpsertRequest, RegisterKeyRequest, ReviewDecisionRequest,
        RollbackAddonRequest, SubmissionFilesResponse, SubmitSyncDigestEntry, SubmitVerifyInput, TransferOwnerRequest,
        UnpublishAddonRequest, UpdateAddonPolicyRequest, MAX_PUBLISH_ICON_BYTES, MAX_PUBLISH_SYNC_FILE_BYTES,
        MAX_PUBLISH_ZIP_BYTES,
    },
    read_bounded_no_symlink,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

use super::super::{human_size, ops::refresh_source, App, Shared};
use super::inspect::{
    check_no_symlinks_under, normalize_repo_field, read_zip_subfile_ci, strip_prefix_ci, valid_icon_extension,
};
use super::pack::{pack_folder_to_zip_bytes_excluding, sync_paths_overlap_ci};
use super::*;
use crate::{api::Api, installer, RwLockExt};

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
pub fn is_dev_auth_session(app: &App, source_url: &str) -> bool {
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

fn resolve_publish_token(app: &App, source_url: &str) -> Result<String> {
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
        let discord_id = authed_discord_id(&app, source_url)?;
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

    let resp = register_key_challenge(
        api,
        PublishAuth(source_url, &token, allow_http),
        &discord_id,
        &signing_key,
        public_key,
        replace,
        old_key.as_ref(),
    )
    .await?;
    if persist_after {
        shared
            .write_or_recover()
            .credentials
            .set_author_key(source_url, &signing_key)?;
    }
    finish_publish_action(shared, api, source_url, false, resp.message).await
}

struct ValidatedSubmitDraft {
    zip_path: String,
    id: String,
    name: String,
    version: String,
    folder: String,
    draft: PublishDraft,
}

struct PreparedSyncFile {
    target: String,
    live: bool,
    sha256: String,
    content_base64: String,
}

struct PackagedSubmission {
    zip_bytes: Vec<u8>,
    icon_pair: Option<(String, String)>,
    prepared_sync: Vec<PreparedSyncFile>,
}

/// Auto-populates missing draft fields from the source zip/folder and validates required metadata.
async fn populate_and_validate_draft(mut draft: PublishDraft) -> Result<ValidatedSubmitDraft> {
    let zip_path = clean_user_path(&draft.zip_path);
    if zip_path.is_empty() {
        bail!("Choose an addon .zip file or folder first.");
    }
    // If required fields are still blank (e.g. submitted immediately after pasting a path),
    // populate missing fields from the zip/folder metadata before validating.
    if draft.id.trim().is_empty()
        || draft.name.trim().is_empty()
        || draft.version.trim().is_empty()
        || draft.path.trim().is_empty()
    {
        let inspect_path = PathBuf::from(&zip_path);
        if let Ok(meta) = tokio::task::spawn_blocking(move || inspect_draft_source(&inspect_path))
            .await
            .context("inspecting addon source failed")?
        {
            for (dst, src) in [
                (&mut draft.id, meta.suggested_id),
                (&mut draft.path, meta.path),
                (&mut draft.name, meta.name),
                (&mut draft.version, meta.version),
                (&mut draft.author, meta.author),
                (&mut draft.description, meta.description),
                (&mut draft.repo, meta.repo),
                (&mut draft.branch, meta.branch),
                (&mut draft.kofi, meta.kofi),
                (&mut draft.icon_path, meta.icon_path),
            ] {
                if dst.trim().is_empty() {
                    *dst = src;
                }
            }
            for (dst, src) in [
                (&mut draft.tags, meta.tags),
                (&mut draft.keywords, meta.keywords),
                (&mut draft.dependencies, meta.dependencies),
            ] {
                if dst.is_empty() {
                    *dst = src;
                }
            }
            draft.library |= meta.library;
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
    Ok(ValidatedSubmitDraft {
        zip_path,
        id,
        name,
        version,
        folder,
        draft,
    })
}

/// Validates and reads included synced files so folder packing can omit them cleanly without collisions.
fn prepare_draft_sync_files(
    draft_sync_files: Vec<DraftSyncFile>,
    zip_path_str: &str,
    expected_folder: &str,
) -> Result<Vec<PreparedSyncFile>> {
    let mut prepared_sync: Vec<PreparedSyncFile> = Vec::new();
    let required_prefix = format!("{expected_folder}/");
    let zp_base = Path::new(zip_path_str);
    for sf in draft_sync_files {
        if !sf.included {
            continue;
        }
        let fp = clean_user_path(&sf.file_path);
        if fp.is_empty() {
            bail!(
                "Synced file {:?} is checked for upload but has no local file chosen.",
                sf.target
            );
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
            .any(|existing| sync_paths_overlap_ci(&existing.target, &target))
        {
            bail!("Synced file target {target:?} duplicates or overlaps another synced file.");
        }
        if sf.live && !is_safe_live_data_path(&target) {
            bail!("Live synced file {target:?} must use an allowed data extension.");
        }
        let fp_path = Path::new(&fp);
        if fp_path.starts_with(zp_base) && !check_no_symlinks_under(zp_base, fp_path) {
            bail!(
                "refusing to follow symlinked directory or file for synced file ({})",
                fp_path.display()
            );
        }
        let bytes = read_bounded_no_symlink(fp_path, MAX_PUBLISH_SYNC_FILE_BYTES as u64, "synced file")?;
        if sf.live {
            addon_shared::validate_live_data_bytes(&target, &bytes)
                .map_err(|why| anyhow!("Live synced file {target:?} rejected: {why}"))?;
        }
        let sha256 = hex::encode(Sha256::digest(&bytes));
        prepared_sync.push(PreparedSyncFile {
            target,
            live: sf.live,
            sha256,
            content_base64: B64.encode(bytes),
        });
    }
    Ok(prepared_sync)
}

/// Packs a folder or reads a `.zip`, verifies structure/root folder, and checks for synced-file conflicts.
fn load_and_validate_zip(
    zip_path_str: &str,
    expected_folder: &str,
    excluded_sync_targets: &[String],
) -> Result<(Vec<u8>, String)> {
    let zp = PathBuf::from(zip_path_str);
    let src_meta =
        std::fs::symlink_metadata(&zp).with_context(|| format!("could not inspect addon source {}", zp.display()))?;
    if src_meta.file_type().is_symlink() {
        bail!("refusing to follow symlink for addon source ({})", zp.display());
    }
    let zip_bytes = if src_meta.is_dir() {
        pack_folder_to_zip_bytes_excluding(&zp, expected_folder, excluded_sync_targets)
            .with_context(|| format!("zipping addon folder {}", zp.display()))?
    } else if src_meta.is_file() {
        read_bounded_no_symlink(&zp, MAX_PUBLISH_ZIP_BYTES as u64, "addon zip")?
    } else {
        bail!("{} is not a regular .zip file or folder", zp.display());
    };
    let scanned = installer::inspect_zip(&zip_bytes).with_context(|| format!("validating {}", zp.display()))?;
    let root_name = scanned.root_name().to_string();
    if root_name != expected_folder {
        bail!(
            "Zip top-level folder ({:?}) does not match the in-game folder name ({:?}).",
            root_name,
            expected_folder
        );
    }
    if !excluded_sync_targets.is_empty() {
        let mut archive =
            ZipArchive::new(Cursor::new(zip_bytes.as_slice())).context("checking addon zip against synced files")?;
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
            if let Some(target) = excluded_sync_targets.iter().find(|t| sync_paths_overlap_ci(&rel, t)) {
                bail!(
                    "Archive entry {rel:?} conflicts with synced file {target:?}; remove it from the .zip or uncheck the synced file."
                );
            }
        }
    }
    Ok((zip_bytes, root_name))
}

/// Reads and validates an optional icon from either an embedded `zip:` path or a standalone file on disk.
fn load_submission_icon(icon_path_str: &str, zip_bytes: &[u8], root_name: &str) -> Result<Option<(String, String)>> {
    if let Some(embedded_rel) = icon_path_str.strip_prefix(ZIP_ICON_PREFIX) {
        let clean_icon_rel = clean_rel_path(embedded_rel.trim())
            .filter(|p| !p.is_empty())
            .ok_or_else(|| anyhow!("Invalid embedded icon path {icon_path_str:?}."))?;
        let ext = valid_icon_extension(Path::new(&clean_icon_rel))
            .ok_or_else(|| anyhow!("Icon must be a .png, .webp, .jpg, or .jpeg file."))?;
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).context("reading embedded icon from addon zip")?;
        let (_, bytes) = read_zip_subfile_ci(&mut archive, root_name, &clean_icon_rel, MAX_PUBLISH_ICON_BYTES)
            .ok_or_else(|| {
                anyhow!("Embedded icon {clean_icon_rel:?} was not found in the addon archive or exceeds the icon size limit.")
            })?;
        if !has_valid_image_magic(&ext, &bytes) {
            bail!("Embedded icon {clean_icon_rel:?} does not match a valid .{ext} image header.");
        }
        Ok(Some((ext, B64.encode(bytes))))
    } else if !icon_path_str.is_empty() {
        let ip = PathBuf::from(icon_path_str);
        let ext =
            valid_icon_extension(&ip).ok_or_else(|| anyhow!("Icon must be a .png, .webp, .jpg, or .jpeg file."))?;
        let bytes = read_bounded_no_symlink(&ip, MAX_PUBLISH_ICON_BYTES as u64, "addon icon")?;
        if !has_valid_image_magic(&ext, &bytes) {
            bail!("Icon file {} does not match a valid .{ext} image header.", ip.display());
        }
        Ok(Some((ext, B64.encode(bytes))))
    } else {
        Ok(None)
    }
}

/// Packages and validates the addon archive, optional icon, and included synced files on a blocking thread.
async fn package_submission_payload(
    zip_path_str: String,
    expected_folder: String,
    icon_path_str: String,
    draft_sync_files: Vec<DraftSyncFile>,
) -> Result<PackagedSubmission> {
    tokio::task::spawn_blocking(move || -> Result<PackagedSubmission> {
        let prepared_sync = prepare_draft_sync_files(draft_sync_files, &zip_path_str, &expected_folder)?;
        let excluded_sync_targets: Vec<String> = prepared_sync.iter().map(|s| s.target.clone()).collect();
        let (zip_bytes, root_name) = load_and_validate_zip(&zip_path_str, &expected_folder, &excluded_sync_targets)?;
        let icon_pair = load_submission_icon(&icon_path_str, &zip_bytes, &root_name)?;
        Ok(PackagedSubmission {
            zip_bytes,
            icon_pair,
            prepared_sync,
        })
    })
    .await
    .context("preparing addon archive failed")?
}

/// Signs the archive and synced-file digests and builds the upload request payload.
fn build_signed_submit_request(
    validated: ValidatedSubmitDraft,
    packaged: PackagedSubmission,
    discord_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
) -> PublishSubmitRequest {
    let ValidatedSubmitDraft {
        id,
        name,
        version,
        folder,
        draft,
        ..
    } = validated;
    let PackagedSubmission {
        zip_bytes,
        icon_pair,
        prepared_sync,
    } = packaged;

    let zip_sha256 = hex::encode(Sha256::digest(&zip_bytes));
    let timestamp = now_unix_secs();
    let sync_digest_refs: Vec<SubmitSyncDigestEntry<'_>> = prepared_sync
        .iter()
        .map(|s| SubmitSyncDigestEntry {
            target: s.target.as_str(),
            live: s.live,
            sha256: s.sha256.as_str(),
        })
        .collect();
    let signature = sign_submit_with_sync(
        &SubmitVerifyInput {
            discord_user_id: discord_id,
            addon_id: &id,
            version: &version,
            path: &folder,
            zip_sha256: &zip_sha256,
            timestamp,
        },
        &sync_digest_refs,
        signing_key,
    );
    let sync_files: Vec<PublishSubmitSyncFile> = prepared_sync
        .into_iter()
        .map(|s| PublishSubmitSyncFile {
            target: s.target,
            live: s.live,
            content_base64: s.content_base64,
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
    PublishSubmitRequest {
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
    }
}

/// Validates, signs, and submits a new addon or update to `source_url`.
pub async fn submit_addon(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    draft: PublishDraft,
) -> Result<PublishSubmitResponse> {
    let mut validated = populate_and_validate_draft(draft).await?;

    // Ensure author key exists locally and is linked to Discord on this server.
    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;

    let icon_path_str = clean_user_path(&validated.draft.icon_path);
    let draft_sync_files = std::mem::take(&mut validated.draft.sync_files);
    let packaged = package_submission_payload(
        validated.zip_path.clone(),
        validated.folder.clone(),
        icon_path_str,
        draft_sync_files,
    )
    .await?;

    let req = build_signed_submit_request(validated, packaged, &discord_id, &signing_key);
    let resp = api.publish_submit(source_url, &token, allow_http, &req).await?;
    let _ = finish_publish_action(shared, api, source_url, resp.status == "published", String::new()).await;
    Ok(resp)
}

async fn finish_publish_action(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    refresh_catalog: bool,
    message: String,
) -> Result<String> {
    let _ = fetch_publish_status(shared, api, source_url).await;
    if refresh_catalog {
        let _ = refresh_source(shared, api, source_url).await;
    }
    Ok(message)
}

async fn collaborator_action(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    action: &str,
    addon_id: &str,
    collaborator_id: &str,
    collaborator_name: &str,
) -> Result<String> {
    let (token, allow_http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
    let timestamp = now_unix_secs();
    let signature = sign_collaborator_action(action, &discord_id, addon_id, collaborator_id, timestamp, &signing_key);
    let req = CollaboratorActionRequest {
        addon_id: addon_id.to_string(),
        collaborator_id: collaborator_id.to_string(),
        collaborator_name: collaborator_name.trim().to_string(),
        timestamp,
        signature,
    };
    let resp = if action == "request" {
        api.publish_request_collaborator(source_url, &token, allow_http, &req)
            .await?
    } else {
        api.publish_remove_collaborator(source_url, &token, allow_http, &req)
            .await?
    };
    finish_publish_action(shared, api, source_url, false, resp.message).await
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
    if !is_valid_discord_snowflake(collab_id) {
        bail!("Enter a valid 15–22 digit Discord user ID for the collaborator.");
    }
    collaborator_action(
        shared,
        api,
        source_url,
        "request",
        addon_id,
        collab_id,
        collaborator_name,
    )
    .await
}

/// Owner-signed immediate removal of a collaborator or pending collaborator request.
pub async fn remove_collaborator(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    collaborator_id: &str,
) -> Result<String> {
    collaborator_action(shared, api, source_url, "remove", addon_id, collaborator_id, "").await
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
        let bytes = read_bounded_no_symlink(
            Path::new(&file_path_owned),
            MAX_PUBLISH_SYNC_FILE_BYTES as u64,
            "synced file",
        )?;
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
    finish_publish_action(shared, api, source_url, true, resp.message).await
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
    finish_publish_action(shared, api, source_url, true, resp.message).await
}

async fn review_decision(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    is_submission: bool,
    id: &str,
    approve: bool,
    note: &str,
) -> Result<String> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    let req = ReviewDecisionRequest {
        id: id.to_string(),
        approve,
        note: note.trim().to_string(),
    };
    let resp = if is_submission {
        api.publish_review_submission(source_url, &token, allow_http, &req)
            .await?
    } else {
        api.publish_review_collaborator(source_url, &token, allow_http, &req)
            .await?
    };
    finish_publish_action(shared, api, source_url, is_submission && approve, resp.message).await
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
    review_decision(shared, api, source_url, true, submission_id, approve, note).await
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
    review_decision(shared, api, source_url, false, request_id, approve, note).await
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
        crate::write_atomic_file(&dest, &bytes, false).with_context(|| format!("writing {}", dest.display()))?;
        Ok(())
    })
    .await
    .context("saving downloaded submission zip")??;
    Ok(format!(
        "Saved submission zip ({}) to {}",
        human_size(byte_len),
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

async fn signed_manage_auth(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    action: &str,
    addon_id: &str,
    target: &str,
) -> Result<(String, bool, i64, String)> {
    let is_reviewer = {
        let app = shared.read_or_recover();
        app.publish_status.get(source_url).is_some_and(|s| s.is_reviewer)
            || app.source_auth.get(source_url).is_some_and(|a| a.is_reviewer)
    };
    if is_reviewer {
        let (tok, http) = auth_context(shared, source_url)?;
        Ok((tok, http, 0, String::new()))
    } else {
        let (tok, http, discord_id, signing_key) = ensure_ready_signing_key(shared, api, source_url).await?;
        let ts = now_unix_secs();
        let sig = sign_addon_manage_action(action, &discord_id, addon_id, target, ts, &signing_key);
        Ok((tok, http, ts, sig))
    }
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
    let target_str = target_release.to_string();
    let (token, allow_http, timestamp, signature) =
        signed_manage_auth(shared, api, source_url, "rollback", addon_id, &target_str).await?;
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
    finish_publish_action(shared, api, source_url, true, resp.message).await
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
    let (token, allow_http, timestamp, signature) =
        signed_manage_auth(shared, api, source_url, "transfer", addon_id, new_owner_id).await?;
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
    finish_publish_action(shared, api, source_url, false, resp.message).await
}

/// Owner/reviewer action: unpublish (remove) a live addon from the server catalog.
pub async fn unpublish_addon(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    addon_id: &str,
    reason: &str,
) -> Result<String> {
    let (token, allow_http, timestamp, signature) =
        signed_manage_auth(shared, api, source_url, "unpublish", addon_id, "").await?;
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
    finish_publish_action(shared, api, source_url, true, resp.message).await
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
    let require_roles = parse_role_tokens(roles_csv);
    for role in &require_roles {
        if !is_valid_discord_snowflake(role) {
            bail!("Discord role ID {role:?} must be a 15–22 digit number.");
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
    finish_publish_action(shared, api, source_url, true, resp.message).await
}

fn auth_context(shared: &Shared, source_url: &str) -> Result<(String, bool)> {
    let app = shared.read_or_recover();
    app.check_url_allowed(source_url)?;
    let token = resolve_publish_token(&app, source_url)?;
    Ok((token, app.settings.allow_http))
}

fn authed_discord_id(app: &App, source_url: &str) -> Result<String> {
    app.source_auth
        .get(source_url)
        .and_then(|a| a.user.as_ref())
        .map(|u| u.id.clone())
        .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))
}

struct PublishAuth<'a>(&'a str, &'a str, bool);

async fn register_key_challenge(
    api: &Api,
    PublishAuth(source_url, token, allow_http): PublishAuth<'_>,
    discord_id: &str,
    signing_key: &ed25519_dalek::SigningKey,
    public_key: String,
    replace: bool,
    old_key: Option<&ed25519_dalek::SigningKey>,
) -> Result<addon_shared::publish::RegisterKeyResponse> {
    let challenge = api.publish_key_challenge(source_url, token, allow_http).await?;
    let signature = sign_key_registration(discord_id, &challenge.nonce, signing_key);
    let old_key_signature = old_key.map(|prev| {
        use ed25519_dalek::Signer;
        let payload = key_registration_payload(discord_id, &challenge.nonce, &public_key);
        B64.encode(prev.sign(&payload).to_bytes())
    });
    api.publish_key_register(
        source_url,
        token,
        allow_http,
        &RegisterKeyRequest {
            challenge_id: challenge.challenge_id,
            public_key,
            signature,
            replace,
            old_key_signature,
        },
    )
    .await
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
        let discord_id = authed_discord_id(&app, source_url)?;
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
            register_key_challenge(
                api,
                PublishAuth(source_url, &token, allow_http),
                &discord_id,
                &signing_key,
                local_pub,
                false,
                None,
            )
            .await?;
        }
    }

    Ok((token, allow_http, discord_id, signing_key))
}

pub(super) fn sanitize_id(raw: &str) -> String {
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
