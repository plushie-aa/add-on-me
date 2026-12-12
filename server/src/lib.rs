//! Axum router and HTTPS server for hosting signed addon archives and client updates.

#![forbid(unsafe_code)]

pub mod auth;
mod catalog;
pub mod metrics;
mod pack;
pub mod publish;
mod publish_db;
mod routes;
mod signing;
mod tls;

#[cfg(test)]
mod tests;

pub use auth::{AccessPolicy, AuthFailure, DiscordAuth, DiscordAuthConfig, TrustedProxyNet, VerifiedMember};
pub use catalog::{read_addon, read_addons, validate_server_icon_path};
pub use metrics::ServerMetrics;
pub use pack::{pack_addon, PackOptions, PackReport};
pub use publish::{read_audit_actions, verify_publish_consistency, PublishConfig, PublishQuotas, PublishService};
pub use routes::{router, router_with_auth, router_with_metrics, router_with_options, router_with_server_icon};
pub use signing::{
    has_client_release, sign_addons, sign_addons_with_options, sign_client_release, sign_client_release_with_options,
    sign_data_addons, sign_data_addons_with_expiry, sign_data_addons_with_rolling_expiry, snapshot_live_files,
    verify_dir, verify_dir_with_publish, wait_for_stable_live_files, SignDataReport, SignOptions, SignReport,
    VerifyEntry, VerifyReport, VerifyStatus,
};
pub use tls::{load_tls, serve, serve_with, serve_with_auth, serve_with_options, zeroize_bytes, Limits, Transport};

pub const PUBLISHER_KEY_FILE: &str = "publisher.pub";
pub const DATA_KEY_FILE: &str = "data.pub";
pub const CLIENT_DIR: &str = "client";
pub const CLIENT_RELEASE_FILE: &str = "release.kdl";
pub const CLIENT_SIGNATURE_FILE: &str = "release.sig";
/// Optional dedicated key in [`CLIENT_DIR`] separating app-update trust from addon trust.
pub const CLIENT_PUBLISHER_KEY_FILE: &str = "client.pub";
pub const MAX_KDL_BYTES: u64 = 256 * 1024;
pub const MAX_SIG_BYTES: u64 = 4 * 1024;
