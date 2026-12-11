//! Client-side addon publishing, Ed25519 author key linking, collaborators, and moderator reviews.

mod inspect;
mod ops;
mod pack;
#[cfg(test)]
mod tests;

pub use inspect::{inspect_draft_source, inspect_draft_source_with_api, read_icon_preview_bytes};
pub use ops::{
    download_submission_zip, fetch_addon_history, fetch_publish_status, inspect_submission_files, is_dev_auth_session,
    link_author_key, remove_collaborator, remove_sync_file, request_collaborator, review_collaborator,
    review_submission, rollback_addon, submit_addon, transfer_addon_owner, unpublish_addon, update_addon_policy,
    upsert_sync_file, SyncFileUpsertInput,
};
#[cfg(test)]
pub use pack::pack_folder_to_zip_bytes;
pub use pack::pack_folder_to_zip_bytes_excluding;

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
    /// Optional, non-blocking advisory notes from checking Lua files against AAC `api.lua`.
    pub api_notes: Vec<String>,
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
