//! HTTPS / TLS loading, connection limits, and write-idle timeouts.

use std::{
    collections::HashMap,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::Context;
use axum_server::{
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
    Handle,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
};

use crate::{auth::DiscordAuth, metrics::ServerMetrics, publish::PublishService, routes::router_with_freshness};
pub enum Transport {
    Https(RustlsConfig),
    /// Plain HTTP for development or local reverse-proxy use only.
    DevHttp,
}

#[derive(Clone)]
pub struct Limits {
    pub max_connections: usize,
    /// Per-IP cap (`0` disables per-IP limiting, e.g. behind a reverse proxy).
    pub max_connections_per_ip: usize,
    pub tls_handshake_timeout: Duration,
    pub header_read_timeout: Duration,
    pub write_timeout: Duration,
    /// HTTP/2 `(ping_interval, ping_timeout)`.
    pub http2_keep_alive: (Duration, Duration),
    /// Optional Bearer token required for `/metrics` (when `None`, `/metrics` allows loopback only).
    pub metrics_token: Option<String>,
    /// Optional server emblem image path served publicly at `/api/icon` as pre-login branding
    /// (PNG/WebP/JPEG; falls back to `<dir>/icon.<ext>`). Served without auth even when
    /// `--require-auth` is enabled, alongside `/api/auth/info`.
    pub server_icon: Option<PathBuf>,
    /// Minimum interval between disk-timestamp re-verifications for cached `/api/addons` listings
    /// (`Duration::ZERO` verifies every cache check via single-flight; production `serve` uses 500ms).
    pub listing_verify_freshness: Duration,
}

impl std::fmt::Debug for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limits")
            .field("max_connections", &self.max_connections)
            .field("max_connections_per_ip", &self.max_connections_per_ip)
            .field("tls_handshake_timeout", &self.tls_handshake_timeout)
            .field("header_read_timeout", &self.header_read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("http2_keep_alive", &self.http2_keep_alive)
            .field("metrics_token", &self.metrics_token.as_ref().map(|_| "<redacted>"))
            .field("server_icon", &self.server_icon)
            .field("listing_verify_freshness", &self.listing_verify_freshness)
            .finish()
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 512,
            max_connections_per_ip: 32,
            tls_handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(30),
            http2_keep_alive: (Duration::from_secs(20), Duration::from_secs(10)),
            metrics_token: None,
            server_icon: None,
            listing_verify_freshness: Duration::ZERO,
        }
    }
}

/// Serves `dir` over plain HTTP with default [`Limits`] (dev/tests only).
pub async fn serve(listener: tokio::net::TcpListener, dir: PathBuf) -> std::io::Result<()> {
    serve_with(listener, dir, Transport::DevHttp, Limits::default(), Handle::new()).await
}

/// Serves `dir` on `listener` until `handle` shuts down.
pub async fn serve_with(
    listener: tokio::net::TcpListener,
    dir: PathBuf,
    transport: Transport,
    limits: Limits,
    handle: Handle<SocketAddr>,
) -> std::io::Result<()> {
    serve_with_auth(listener, dir, transport, limits, handle, None).await
}

/// Serves `dir` on `listener` with optional Discord auth.
pub async fn serve_with_auth(
    listener: tokio::net::TcpListener,
    dir: PathBuf,
    transport: Transport,
    limits: Limits,
    handle: Handle<SocketAddr>,
    auth: Option<Arc<DiscordAuth>>,
) -> std::io::Result<()> {
    serve_with_options(listener, dir, transport, limits, handle, auth, None).await
}

/// Serves `dir` on `listener` with optional Discord auth and addon publishing.
pub async fn serve_with_options(
    listener: tokio::net::TcpListener,
    dir: PathBuf,
    transport: Transport,
    limits: Limits,
    handle: Handle<SocketAddr>,
    auth: Option<Arc<DiscordAuth>>,
    publish: Option<Arc<PublishService>>,
) -> std::io::Result<()> {
    let mut server = axum_server::Server::from_listener(listener)
        .handle(handle)
        .first_request_timeout(limits.header_read_timeout);
    server
        .http_builder()
        .http1()
        .header_read_timeout(limits.header_read_timeout)
        .max_buf_size(16 * 1024);
    server
        .http_builder()
        .http2()
        .keep_alive_interval(limits.http2_keep_alive.0)
        .keep_alive_timeout(limits.http2_keep_alive.1)
        .max_concurrent_streams(64);
    let is_https = matches!(transport, Transport::Https(_));
    let metrics = Arc::new(ServerMetrics::default());
    let metrics_token = limits
        .metrics_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Arc::new(s.to_string()));
    // Periodically sweep expired pending submissions and trim idle auth/publish caches & SQLite WAL.
    let _ttl_sweeper = (publish.is_some() || auth.is_some()).then(|| {
        let pub_svc = publish.as_ref().map(Arc::clone);
        let auth_svc = auth.as_ref().map(Arc::clone);
        AbortOnDrop(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15 * 60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                if let Some(ref svc) = pub_svc {
                    let expired = svc.sweep_expired_submissions().await;
                    if expired > 0 {
                        println!("publish TTL sweeper: expired {expired} abandoned pending submission(s)");
                    }
                    svc.sweep_idle_memory().await;
                }
                if let Some(ref a) = auth_svc {
                    a.sweep_idle_memory().await;
                }
            }
        }))
    });
    let mut app_router = router_with_freshness(
        dir,
        auth,
        publish,
        Arc::clone(&metrics),
        metrics_token,
        limits.server_icon.clone(),
        limits.listing_verify_freshness,
    );
    if is_https {
        app_router = app_router.layer(axum::middleware::from_fn(hsts_header));
    }
    let app = app_router.into_make_service_with_connect_info::<SocketAddr>();
    let h2_min_idle = limits
        .http2_keep_alive
        .0
        .saturating_add(limits.http2_keep_alive.1)
        .saturating_add(Duration::from_secs(5));
    let limit = ConnectionLimit {
        permits: Arc::new(Semaphore::new(limits.max_connections)),
        per_ip: Arc::default(),
        max_per_ip: limits.max_connections_per_ip,
        idle_read_timeout: limits.write_timeout.max(h2_min_idle).max(Duration::from_secs(60)),
        write_timeout: limits.write_timeout,
        metrics,
    };
    match transport {
        Transport::Https(config) => {
            let acceptor = RustlsAcceptor::new(config)
                .handshake_timeout(limits.tls_handshake_timeout)
                .acceptor(limit);
            server.acceptor(acceptor).serve(app).await
        }
        Transport::DevHttp => server.acceptor(limit).serve(app).await,
    }
}

/// Loads a PEM certificate chain and private key for [`Transport::Https`] (ALPN `h2`, `http/1.1`).
pub fn load_tls(cert_path: &Path, key_path: &Path) -> anyhow::Result<RustlsConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let cert_pem = std::fs::read(cert_path).with_context(|| format!("reading {}", cert_path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("{} is not a PEM certificate file", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!(
            "{} holds no certificate (expected -----BEGIN CERTIFICATE-----)",
            cert_path.display()
        );
    }
    let key_pem =
        zeroize::Zeroizing::new(std::fs::read(key_path).with_context(|| format!("reading {}", key_path.display()))?);
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .with_context(|| format!("{} holds no PEM private key", key_path.display()))?;
    drop(key_pem);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("setting up TLS")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("the TLS certificate and key don't belong together, or aren't supported")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(RustlsConfig::from_config(Arc::new(config)))
}

/// Clears `buf` in place using `zeroize`.
pub fn zeroize_bytes(buf: &mut [u8]) {
    zeroize::Zeroize::zeroize(buf);
}

async fn hsts_header(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        axum::http::header::STRICT_TRANSPORT_SECURITY,
        axum::http::HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    res
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const PER_IP_SHARDS: usize = 16;

fn ip_shard_index(ip: IpAddr) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut h);
    (h.finish() as usize) & (PER_IP_SHARDS - 1)
}

#[derive(Clone)]
struct ConnectionLimit {
    permits: Arc<Semaphore>,
    per_ip: Arc<[Mutex<HashMap<IpAddr, usize>>; PER_IP_SHARDS]>,
    max_per_ip: usize,
    idle_read_timeout: Duration,
    write_timeout: Duration,
    metrics: Arc<ServerMetrics>,
}

impl ConnectionLimit {
    fn admit(&self, stream: &TcpStream) -> std::io::Result<(OwnedSemaphorePermit, Option<IpSlot>, ConnMetricGuard)> {
        // Disable Nagle's algorithm so multi-chunk streamed responses (ZIPs, icons, TLS records)
        // never stall behind TCP delayed ACKs (~40 ms per response on Linux).
        let _ = stream.set_nodelay(true);
        let permit = match self.permits.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.metrics.inc_rejected_connection();
                return Err(std::io::Error::other("too many open connections"));
            }
        };
        if self.max_per_ip == 0 {
            self.metrics.inc_connection();
            return Ok((
                permit,
                None,
                ConnMetricGuard {
                    metrics: Arc::clone(&self.metrics),
                },
            ));
        }
        let ip = stream.peer_addr()?.ip().to_canonical();
        let shard = ip_shard_index(ip);
        let mut counts = self.per_ip[shard].lock().unwrap();
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            self.metrics.inc_rejected_connection();
            return Err(std::io::Error::other(format!("too many open connections from {ip}")));
        }
        *count += 1;
        self.metrics.inc_connection();
        Ok((
            permit,
            Some(IpSlot {
                counts: Arc::clone(&self.per_ip),
                shard,
                ip,
            }),
            ConnMetricGuard {
                metrics: Arc::clone(&self.metrics),
            },
        ))
    }
}

impl<S> Accept<TcpStream, S> for ConnectionLimit {
    type Stream = Limited<TcpStream>;
    type Service = S;
    type Future = std::future::Ready<std::io::Result<(Limited<TcpStream>, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        std::future::ready(self.admit(&stream).map(|(permit, slot, conn_guard)| {
            (
                Limited {
                    io: stream,
                    _permit: permit,
                    _slot: slot,
                    _conn_guard: conn_guard,
                    idle_read_timeout: self.idle_read_timeout,
                    read_deadline: None,
                    read_armed_at: None,
                    read_active: false,
                    write_timeout: self.write_timeout,
                    write_deadline: None,
                    write_armed_at: None,
                    write_active: false,
                },
                service,
            )
        }))
    }
}

struct ConnMetricGuard {
    metrics: Arc<ServerMetrics>,
}

impl Drop for ConnMetricGuard {
    fn drop(&mut self) {
        self.metrics.dec_connection();
    }
}

struct IpSlot {
    counts: Arc<[Mutex<HashMap<IpAddr, usize>>; PER_IP_SHARDS]>,
    shard: usize,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = self.counts[self.shard].lock().unwrap();
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
                if counts.capacity() > 64 && counts.len() * 4 < counts.capacity() {
                    counts.shrink_to(64);
                }
            }
        }
    }
}

/// Reusable per-connection read/write timeout wrapper.
/// Keeps `Sleep` futures allocated once per connection and resets them with coarsened
/// granularity so high-RPS keep-alive traffic avoids per-request heap allocs and timer-wheel churn.
struct Limited<I> {
    io: I,
    _permit: OwnedSemaphorePermit,
    _slot: Option<IpSlot>,
    _conn_guard: ConnMetricGuard,
    idle_read_timeout: Duration,
    read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    read_armed_at: Option<tokio::time::Instant>,
    read_active: bool,
    write_timeout: Duration,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    write_armed_at: Option<tokio::time::Instant>,
    write_active: bool,
}

fn timeout_reset_granularity(timeout: Duration) -> Duration {
    (timeout / 4).min(Duration::from_secs(1))
}

impl<I> Limited<I> {
    fn poll_read_timeout(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.idle_read_timeout.is_zero() {
            return Poll::Pending;
        }
        let now = tokio::time::Instant::now();
        let gran = timeout_reset_granularity(self.idle_read_timeout);
        let sleep = match self.read_deadline.as_mut() {
            Some(s) => {
                if !self.read_active {
                    self.read_active = true;
                    let needs_reset = self
                        .read_armed_at
                        .is_none_or(|armed| now.saturating_duration_since(armed) >= gran);
                    if needs_reset {
                        s.as_mut().reset(now + self.idle_read_timeout);
                        self.read_armed_at = Some(now);
                    }
                }
                s
            }
            None => {
                self.read_active = true;
                self.read_armed_at = Some(now);
                self.read_deadline
                    .insert(Box::pin(tokio::time::sleep_until(now + self.idle_read_timeout)))
            }
        };
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.read_active = false;
                self.read_armed_at = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "connection idle read timed out",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_timeout(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.write_timeout.is_zero() {
            return Poll::Pending;
        }
        let now = tokio::time::Instant::now();
        let gran = timeout_reset_granularity(self.write_timeout);
        let sleep = match self.write_deadline.as_mut() {
            Some(s) => {
                if !self.write_active {
                    self.write_active = true;
                    let needs_reset = self
                        .write_armed_at
                        .is_none_or(|armed| now.saturating_duration_since(armed) >= gran);
                    if needs_reset {
                        s.as_mut().reset(now + self.write_timeout);
                        self.write_armed_at = Some(now);
                    }
                }
                s
            }
            None => {
                self.write_active = true;
                self.write_armed_at = Some(now);
                self.write_deadline
                    .insert(Box::pin(tokio::time::sleep_until(now + self.write_timeout)))
            }
        };
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.write_active = false;
                self.write_armed_at = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "write timed out",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for Limited<I> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(res) => {
                this.read_active = false;
                Poll::Ready(res)
            }
            Poll::Pending => match this.poll_read_timeout(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Pending,
            },
        }
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Limited<I> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_write(cx, buf) {
            Poll::Ready(res) => {
                this.write_active = false;
                if matches!(res, Ok(n) if n > 0) {
                    this.read_active = false;
                }
                Poll::Ready(res)
            }
            Poll::Pending => match this.poll_write_timeout(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Pending,
            },
        }
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_write_vectored(cx, bufs) {
            Poll::Ready(res) => {
                this.write_active = false;
                if matches!(res, Ok(n) if n > 0) {
                    this.read_active = false;
                }
                Poll::Ready(res)
            }
            Poll::Pending => match this.poll_write_timeout(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Pending,
            },
        }
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_flush(cx) {
            Poll::Ready(res) => {
                this.write_active = false;
                Poll::Ready(res)
            }
            Poll::Pending => match this.poll_write_timeout(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                _ => Poll::Pending,
            },
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
