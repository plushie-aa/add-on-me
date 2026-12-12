//! Lightweight Prometheus text-format metrics for `addon-server`.

use std::{
    fmt::Write as _,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use subtle::ConstantTimeEq;

/// Cache-line padded wrapper to prevent false sharing between hot atomics on multi-core servers.
#[derive(Debug, Default)]
#[repr(align(64))]
pub struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Process-wide HTTP & connection counters shared across the router and TCP acceptor.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub http_2xx: CachePadded<AtomicU64>,
    pub http_3xx: CachePadded<AtomicU64>,
    pub http_4xx: CachePadded<AtomicU64>,
    pub http_5xx: CachePadded<AtomicU64>,
    pub active_connections: CachePadded<AtomicU64>,
    pub total_connections: CachePadded<AtomicU64>,
    pub rejected_connections: CachePadded<AtomicU64>,
}

impl ServerMetrics {
    pub fn record_status(&self, code: u16) {
        let counter = match code {
            200..=299 => &self.http_2xx,
            300..=399 => &self.http_3xx,
            400..=499 => &self.http_4xx,
            _ => &self.http_5xx,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_connection(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_connection(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_rejected_connection(&self) {
        self.rejected_connections.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AuthMetricsSnapshot {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cached_members: u64,
    pub discord_429_total: u64,
    pub backoff_remaining_secs: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PublishMetricsSnapshot {
    pub addons_total: u64,
    pub author_keys_total: u64,
    pub pending_submissions: u64,
    pub pending_collabs: u64,
    pub staged_bytes: u64,
    pub history_bytes: u64,
    pub expired_submissions_total: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct CatalogMetricsSnapshot {
    pub zip_count: u64,
    pub zip_bytes: u64,
}

pub fn scan_catalog_metrics(dir: &Path) -> CatalogMetricsSnapshot {
    let mut snap = CatalogMetricsSnapshot::default();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return snap;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("zip") {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.is_file() && !meta.file_type().is_symlink() {
                snap.zip_count += 1;
                snap.zip_bytes = snap.zip_bytes.saturating_add(meta.len());
            }
        }
    }
    snap
}

/// Constant-time check for `Authorization: Bearer <token>` against the configured metrics token.
pub fn verify_metrics_bearer(expected: &str, header_val: Option<&str>) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    expected.len() == token.len() && bool::from(expected.as_bytes().ct_eq(token.as_bytes()))
}

fn write_metrics(out: &mut String, items: &[(&str, &str, &str, u64)]) {
    for &(name, kind, help, val) in items {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}\n{name} {val}");
    }
}

/// Formats all server, auth, catalog, and publishing metrics in Prometheus 0.0.4 text format.
pub fn render_prometheus(
    server: &ServerMetrics,
    catalog: CatalogMetricsSnapshot,
    auth: Option<AuthMetricsSnapshot>,
    publish: Option<PublishMetricsSnapshot>,
) -> String {
    let mut out = String::with_capacity(2048);

    let _ = writeln!(
        out,
        "# HELP addon_server_http_requests_total Total HTTP responses by status class.\n\
         # TYPE addon_server_http_requests_total counter\n\
         addon_server_http_requests_total{{class=\"2xx\"}} {}\n\
         addon_server_http_requests_total{{class=\"3xx\"}} {}\n\
         addon_server_http_requests_total{{class=\"4xx\"}} {}\n\
         addon_server_http_requests_total{{class=\"5xx\"}} {}",
        server.http_2xx.load(Ordering::Relaxed),
        server.http_3xx.load(Ordering::Relaxed),
        server.http_4xx.load(Ordering::Relaxed),
        server.http_5xx.load(Ordering::Relaxed),
    );

    write_metrics(
        &mut out,
        &[
            (
                "addon_server_active_connections",
                "gauge",
                "Currently open TCP connections.",
                server.active_connections.load(Ordering::Relaxed),
            ),
            (
                "addon_server_connections_total",
                "counter",
                "Total accepted TCP connections.",
                server.total_connections.load(Ordering::Relaxed),
            ),
            (
                "addon_server_connections_rejected_total",
                "counter",
                "Connections rejected by limits.",
                server.rejected_connections.load(Ordering::Relaxed),
            ),
            (
                "addon_server_catalog_addons",
                "gauge",
                "Number of live addon zip archives in catalog.",
                catalog.zip_count,
            ),
            (
                "addon_server_catalog_bytes",
                "gauge",
                "Total bytes of live addon zip archives.",
                catalog.zip_bytes,
            ),
        ],
    );

    if let Some(a) = auth {
        write_metrics(
            &mut out,
            &[
                (
                    "addon_server_auth_cache_hits_total",
                    "counter",
                    "Discord role cache hits.",
                    a.cache_hits,
                ),
                (
                    "addon_server_auth_cache_misses_total",
                    "counter",
                    "Discord role cache misses.",
                    a.cache_misses,
                ),
                (
                    "addon_server_auth_cached_members",
                    "gauge",
                    "Current Discord role cache size.",
                    a.cached_members,
                ),
                (
                    "addon_server_auth_discord_429_total",
                    "counter",
                    "Discord API 429 rate-limit responses.",
                    a.discord_429_total,
                ),
                (
                    "addon_server_auth_backoff_remaining_seconds",
                    "gauge",
                    "Active Discord rate-limit backoff seconds.",
                    a.backoff_remaining_secs,
                ),
            ],
        );
    }

    if let Some(p) = publish {
        write_metrics(
            &mut out,
            &[
                (
                    "addon_server_publish_addons",
                    "gauge",
                    "Managed published addons in SQLite.",
                    p.addons_total,
                ),
                (
                    "addon_server_publish_author_keys",
                    "gauge",
                    "Linked Ed25519 author keys.",
                    p.author_keys_total,
                ),
                (
                    "addon_server_publish_pending_submissions",
                    "gauge",
                    "Submissions awaiting review.",
                    p.pending_submissions,
                ),
                (
                    "addon_server_publish_pending_collaborators",
                    "gauge",
                    "Collaborator requests awaiting review.",
                    p.pending_collabs,
                ),
                (
                    "addon_server_publish_staged_bytes",
                    "gauge",
                    "Disk bytes used by staged submissions.",
                    p.staged_bytes,
                ),
                (
                    "addon_server_publish_history_bytes",
                    "gauge",
                    "Disk bytes used by rollback history.",
                    p.history_bytes,
                ),
                (
                    "addon_server_publish_expired_submissions_total",
                    "counter",
                    "Submissions automatically expired by TTL.",
                    p.expired_submissions_total,
                ),
            ],
        );
    }

    out
}
