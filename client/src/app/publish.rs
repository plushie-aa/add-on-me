//! Client-side per-server addon publishing, automatic Ed25519 author key
//! linking, collaborator requests, and moderator review queue operations.

use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use addon_shared::publish::{
    sign_collaborator_action, sign_key_registration, sign_submit, CollaboratorActionRequest, PublishStatus,
    PublishSubmitRequest, PublishSubmitResponse, RegisterKeyRequest, ReviewDecisionRequest, MAX_PUBLISH_ICON_BYTES,
    MAX_PUBLISH_ZIP_BYTES,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};

use crate::{api::Api, installer};

use super::{ops::refresh_source, Shared};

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
    pub notes: String,
    pub zip_path: String,
    pub icon_path: String,
}

/// Auto-extracted metadata when an author selects a `.zip` file to publish.
#[derive(Debug, Clone, Default)]
pub struct DraftZipMeta {
    pub suggested_id: String,
    pub path: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub warnings: Vec<String>,
}

/// Inspects a local `.zip` file to validate it and pre-fill Publish form fields.
pub fn inspect_draft_zip(zip_path: &Path) -> Result<DraftZipMeta> {
    let bytes = read_bounded_no_symlink(zip_path, MAX_PUBLISH_ZIP_BYTES, "addon zip")?;
    let scanned = installer::inspect_zip(&bytes).with_context(|| format!("in {}", zip_path.display()))?;
    let root = scanned.root_name().to_string();
    let lua = scanned.main_lua();
    let suggested_id = sanitize_id(&root);
    Ok(DraftZipMeta {
        suggested_id,
        path: root.clone(),
        name: lua.name.clone().unwrap_or(root),
        version: lua.version.clone().unwrap_or_default(),
        author: lua.author.clone().unwrap_or_default(),
        description: lua.description.clone().unwrap_or_default(),
        warnings: lua.warnings.clone(),
    })
}

/// Fetches the signed-in user's publishing status, owned/collaborated addons,
/// own submissions, and (for reviewers) pending queues for `source_url`.
pub async fn fetch_publish_status(shared: &Shared, api: &Api, source_url: &str) -> Result<PublishStatus> {
    let (token, allow_http) = auth_context(shared, source_url)?;
    let status = api.publish_status(source_url, &token, allow_http).await?;
    shared
        .lock()
        .unwrap()
        .publish_status
        .insert(source_url.to_string(), status.clone());
    Ok(status)
}

/// Ensures the user has a local Ed25519 author key in `CredentialStore` and links
/// its public half to their Discord account on `source_url` via challenge-response.
/// When `replace` is true, generates a fresh keypair in memory and only persists it
/// to `CredentialStore` AFTER the server confirms the rotation, so a failed network
/// call never destroys the user's existing working private key.
pub async fn link_author_key(shared: &Shared, api: &Api, source_url: &str, replace: bool) -> Result<String> {
    let (token, allow_http, discord_id, signing_key, public_key, persist_after) = {
        let app = shared.lock().unwrap();
        app.check_url_allowed(source_url)?;
        let token = app
            .credentials
            .get(source_url)
            .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))?;
        let discord_id = app
            .source_auth
            .get(source_url)
            .and_then(|a| a.user.as_ref())
            .map(|u| u.id.clone())
            .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))?;
        let (sk, pk, persist_after) = if replace {
            let (sk, pk) = crate::credentials::CredentialStore::generate_author_key()?;
            (sk, pk, true)
        } else if let Some(existing) = app.credentials.get_author_key(source_url) {
            let pk = addon_shared::format_public_key(&existing.verifying_key());
            (existing, pk, false)
        } else {
            let (sk, pk) = crate::credentials::CredentialStore::generate_author_key()?;
            (sk, pk, true)
        };
        (token, app.settings.allow_http, discord_id, sk, pk, persist_after)
    };

    let challenge = api
        .publish_key_challenge(source_url, &token, allow_http)
        .await?;
    let sig = sign_key_registration(&discord_id, &challenge.nonce, &signing_key);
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
            },
        )
        .await?;
    if persist_after {
        shared
            .lock()
            .unwrap()
            .credentials
            .set_author_key(source_url, &signing_key)?;
    }
    let _ = fetch_publish_status(shared, api, source_url).await;
    Ok(resp.message)
}

/// Validates, signs, and submits a new addon (for moderator review) or pushes an
/// update to an existing owned/collaborated addon on `source_url`.
pub async fn submit_addon(
    shared: &Shared,
    api: &Api,
    source_url: &str,
    draft: PublishDraft,
) -> Result<PublishSubmitResponse> {
    let zip_path_str = draft.zip_path.trim().to_string();
    if zip_path_str.is_empty() {
        bail!("Choose an addon .zip file first.");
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
    let (token, allow_http, discord_id, signing_key) =
        ensure_ready_signing_key(shared, api, source_url).await?;

    // Read & validate zip + optional icon on a blocking thread.
    let icon_path_str = draft.icon_path.trim().to_string();
    let expected_folder = folder.clone();
    let (zip_bytes, icon_pair) = tokio::task::spawn_blocking(move || -> Result<_> {
        let zp = PathBuf::from(&zip_path_str);
        let zip_bytes = read_bounded_no_symlink(&zp, MAX_PUBLISH_ZIP_BYTES, "addon zip")?;
        let scanned = installer::inspect_zip(&zip_bytes).with_context(|| format!("validating {}", zp.display()))?;
        if scanned.root_name() != expected_folder {
            bail!(
                "Zip top-level folder ({:?}) does not match the in-game folder name ({:?}).",
                scanned.root_name(),
                expected_folder
            );
        }
        let icon_pair = if !icon_path_str.is_empty() {
            let ip = PathBuf::from(&icon_path_str);
            let ext = ip
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "png" | "webp" | "jpg" | "jpeg"))
                .ok_or_else(|| anyhow!("Icon must be a .png, .webp, .jpg, or .jpeg file."))?;
            let bytes = read_bounded_no_symlink(&ip, MAX_PUBLISH_ICON_BYTES, "addon icon")?;
            if !has_valid_image_magic(&ext, &bytes) {
                bail!("Icon file {} does not match a valid .{ext} image header.", ip.display());
            }
            Some((ext, B64.encode(bytes)))
        } else {
            None
        };
        Ok((zip_bytes, icon_pair))
    })
    .await
    .context("reading addon zip failed")??;

    let zip_sha256 = hex::encode(Sha256::digest(&zip_bytes));
    let timestamp = now_unix_secs();
    let signature = sign_submit(&discord_id, &id, &version, &folder, &zip_sha256, timestamp, &signing_key);

    let (icon_ext, icon_base64) = match icon_pair {
        Some((ext, b64)) => (Some(ext), Some(b64)),
        None => (None, None),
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
        repo: draft.repo.trim().to_string(),
        branch: draft.branch.trim().to_string(),
        dependencies: Vec::new(),
        keywords: Vec::new(),
        library: false,
        kofi: None,
        notes: draft.notes.trim().to_string(),
        zip_base64: B64.encode(zip_bytes),
        icon_base64,
        icon_ext,
        timestamp,
        signature,
    };

    let resp = api
        .publish_submit(source_url, &token, allow_http, &req)
        .await?;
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
    let (token, allow_http, discord_id, signing_key) =
        ensure_ready_signing_key(shared, api, source_url).await?;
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
    let (token, allow_http, discord_id, signing_key) =
        ensure_ready_signing_key(shared, api, source_url).await?;
    let timestamp = now_unix_secs();
    let signature =
        sign_collaborator_action("remove", &discord_id, addon_id, collaborator_id, timestamp, &signing_key);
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

fn auth_context(shared: &Shared, source_url: &str) -> Result<(String, bool)> {
    let app = shared.lock().unwrap();
    app.check_url_allowed(source_url)?;
    let token = app
        .credentials
        .get(source_url)
        .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))?;
    Ok((token, app.settings.allow_http))
}

/// Ensures the user has a local author key AND that it is linked on `source_url`.
/// Automatically links on first use; refuses silently overwriting a different
/// key linked from another PC (prompts user to use Replace Key explicitly).
async fn ensure_ready_signing_key(
    shared: &Shared,
    api: &Api,
    source_url: &str,
) -> Result<(String, bool, String, ed25519_dalek::SigningKey)> {
    let (token, allow_http, discord_id, signing_key, local_pub, cached_server_key) = {
        let app = shared.lock().unwrap();
        app.check_url_allowed(source_url)?;
        let token = app
            .credentials
            .get(source_url)
            .ok_or_else(|| anyhow!("Sign in with Discord on this server first."))?;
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
                .lock()
                .unwrap()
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
            let challenge = api
                .publish_key_challenge(source_url, &token, allow_http)
                .await?;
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
                },
            )
            .await?;
        }
    }

    Ok((token, allow_http, discord_id, signing_key))
}

fn read_bounded_no_symlink(path: &Path, max_bytes: usize, what: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("could not inspect {what} {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to follow symlink for {what} ({})", path.display());
    }
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let file = std::fs::File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!(
            "{what} {} exceeds the {} MiB limit",
            path.display(),
            max_bytes / (1024 * 1024)
        );
    }
    Ok(bytes)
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
    match ext {
        "png" => bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "jpg" | "jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "webp" => bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
