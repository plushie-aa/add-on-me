//! addon-server library: the Axum router that hands out the addon .zip files
//! kept in one folder, and the HTTPS (or development-only HTTP) server around
//! it. The `addon-server` binary wraps it in a command line.
//!
//! Routes:
//! - `GET /healthz`                       liveness probe
//! - `GET /api/addons`                    JSON list of addons
//! - `GET /api/addons/{id}`               JSON for one addon
//! - `GET /api/addons/{id}/download`      the zip itself
//! - `GET /api/addons/{id}/files/{path}`  a file listed under `sync`
//! - `GET /api/publisher-key`             the text of `publisher.pub`
//! - `GET /api/data-key`                  the text of `data.pub`
//! - `GET /api/client/release`            signed app self-update manifest
//! - `GET /api/client/download/{target}`  app self-update binary
//! - `GET /api/auth/info`                 optional Discord auth discovery

pub mod auth;
mod catalog;
mod pack;
pub mod publish;
mod routes;
mod signing;
mod tls;

#[cfg(test)]
mod tests;

pub use auth::{AccessPolicy, AuthFailure, DiscordAuth, DiscordAuthConfig, VerifiedMember};
pub use catalog::{read_addon, read_addons};
pub use pack::{pack_addon, PackOptions, PackReport};
pub use publish::{PublishConfig, PublishService};
pub use routes::{router, router_with_auth, router_with_options};
pub use signing::{
    has_client_release, sign_addons, sign_addons_with_options, sign_client_release,
    sign_client_release_with_options, sign_data_addons, snapshot_live_files, verify_dir,
    wait_for_stable_live_files, SignDataReport, SignOptions, SignReport, VerifyEntry, VerifyReport, VerifyStatus,
};
pub use tls::{load_tls, serve, serve_with, serve_with_auth, serve_with_options, zeroize_bytes, Limits, Transport};

/// File in the addon folder holding the publisher's public key
/// (`ed25519:<base64>`), served at [`addon_shared::PUBLISHER_KEY_PATH`].
pub const PUBLISHER_KEY_FILE: &str = "publisher.pub";

/// File in the addon folder holding the live-data signing public key
/// (`ed25519:<base64>`), served at [`addon_shared::DATA_KEY_PATH`].
pub const DATA_KEY_FILE: &str = "data.pub";

/// Subfolder inside the server folder holding self-update client releases.
pub const CLIENT_DIR: &str = "client";
/// Manifest inside [`CLIENT_DIR`] describing the latest client release.
pub const CLIENT_RELEASE_FILE: &str = "release.kdl";
/// Signature file inside [`CLIENT_DIR`] signed with the publisher key.
pub const CLIENT_SIGNATURE_FILE: &str = "release.sig";
/// Optional dedicated public key inside [`CLIENT_DIR`] for client self-updates
/// (when present, separates app-update trust from addon-signing trust).
pub const CLIENT_PUBLISHER_KEY_FILE: &str = "client.pub";
/// Largest KDL config accepted on disk (prevents OOM from malformed files).
pub const MAX_KDL_BYTES: u64 = 256 * 1024;
/// Largest `.sig` or `.pub` file accepted on disk.
pub const MAX_SIG_BYTES: u64 = 4 * 1024;
