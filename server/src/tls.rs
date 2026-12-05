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

use crate::{auth::DiscordAuth, publish::PublishService, routes::router_with_options};
/// How the server talks to clients.
pub enum Transport {
    /// HTTPS with the given certificate (see [`load_tls`]).
    Https(RustlsConfig),
    /// Plain HTTP. For development only: anyone on the network path can read
    /// and change what clients download.
    DevHttp,
}

/// Limits that keep slow, idle or very many clients from tying the server up.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Most connections open at once. Connections beyond it are closed as
    /// soon as they are accepted.
    pub max_connections: usize,
    /// Most connections open at once from one IP address, so one client
    /// can't take up all of `max_connections`. Set to `0` to disable per-IP
    /// limiting (recommended when running behind a reverse proxy that already
    /// enforces per-client limits).
    pub max_connections_per_ip: usize,
    /// Time a client gets to finish the TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// Time a client gets to send a complete request head: after connecting
    /// (or the TLS handshake), and between requests on a kept-alive HTTP/1
    /// connection. Idle and trickling connections are closed after it.
    pub header_read_timeout: Duration,
    /// Maximum time a stalled write (e.g. a client that stops reading during a
    /// download) may block before the connection is closed.
    pub write_timeout: Duration,
    /// How often an HTTP/2 connection is pinged, and how long the client has
    /// to answer before the connection is closed.
    pub http2_keep_alive: (Duration, Duration),
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 512,
            max_connections_per_ip: 32,
            tls_handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(30),
            http2_keep_alive: (Duration::from_secs(30), Duration::from_secs(10)),
        }
    }
}

/// Serves the addons in `dir` over plain HTTP on `listener`, with the default
/// [`Limits`], until the future is dropped. For development and tests; use
/// [`serve_with`] and [`Transport::Https`] for real use.
pub async fn serve(listener: tokio::net::TcpListener, dir: PathBuf) -> std::io::Result<()> {
    serve_with(listener, dir, Transport::DevHttp, Limits::default(), Handle::new()).await
}

/// Serves the addons in `dir` on `listener` until `handle` is told to shut
/// down (or the future is dropped).
pub async fn serve_with(
    listener: tokio::net::TcpListener,
    dir: PathBuf,
    transport: Transport,
    limits: Limits,
    handle: Handle<SocketAddr>,
) -> std::io::Result<()> {
    serve_with_auth(listener, dir, transport, limits, handle, None).await
}

/// Serves the addons in `dir` on `listener` with optional Discord auth.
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

/// Serves the addons in `dir` on `listener` with optional Discord auth and
/// optional per-server addon publishing & review.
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
        // Covers a new connection until its first request head has arrived,
        // including while HTTP/1 vs HTTP/2 is being detected.
        .first_request_timeout(limits.header_read_timeout);
    server.http_builder().http1().header_read_timeout(limits.header_read_timeout);
    server
        .http_builder()
        .http2()
        .keep_alive_interval(limits.http2_keep_alive.0)
        .keep_alive_timeout(limits.http2_keep_alive.1)
        .max_concurrent_streams(64);
    let app = router_with_options(dir, auth, publish).into_make_service_with_connect_info::<SocketAddr>();
    let limit = ConnectionLimit {
        permits: Arc::new(Semaphore::new(limits.max_connections)),
        per_ip: Arc::default(),
        max_per_ip: limits.max_connections_per_ip,
        write_timeout: limits.write_timeout,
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

/// Reads a PEM certificate chain and private key for [`Transport::Https`].
/// Uses rustls with the aws-lc-rs crypto provider; offers HTTP/2 and HTTP/1.1.
pub fn load_tls(cert_path: &Path, key_path: &Path) -> anyhow::Result<RustlsConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let cert_pem = std::fs::read(cert_path).with_context(|| format!("reading {}", cert_path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("{} is not a PEM certificate file", cert_path.display()))?;
    if certs.is_empty() {
        anyhow::bail!("{} holds no certificate (expected -----BEGIN CERTIFICATE-----)", cert_path.display());
    }
    let mut key_pem = std::fs::read(key_path).with_context(|| format!("reading {}", key_path.display()))?;
    let key_res = PrivateKeyDer::from_pem_slice(&key_pem)
        .with_context(|| format!("{} holds no PEM private key", key_path.display()));
    zeroize_bytes(&mut key_pem);
    let key = key_res?;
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

/// Overwrites `buf` in place using volatile writes so secret key material is
/// cleared before the buffer is freed.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Acceptor that closes a new connection straight away when
/// [`Limits::max_connections`] are already open, or
/// [`Limits::max_connections_per_ip`] from the same address.
#[derive(Clone)]
struct ConnectionLimit {
    permits: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
    write_timeout: Duration,
}

impl ConnectionLimit {
    fn admit(&self, stream: &TcpStream) -> std::io::Result<(OwnedSemaphorePermit, Option<IpSlot>)> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| std::io::Error::other("too many open connections"))?;
        if self.max_per_ip == 0 {
            return Ok((permit, None));
        }
        let ip = stream.peer_addr()?.ip().to_canonical();
        let mut counts = self.per_ip.lock().unwrap();
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            return Err(std::io::Error::other(format!("too many open connections from {ip}")));
        }
        *count += 1;
        Ok((permit, Some(IpSlot { counts: self.per_ip.clone(), ip })))
    }
}

impl<S> Accept<TcpStream, S> for ConnectionLimit {
    type Stream = Limited<TcpStream>;
    type Service = S;
    type Future = std::future::Ready<std::io::Result<(Limited<TcpStream>, S)>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        // On error the stream is dropped, which closes the connection.
        std::future::ready(self.admit(&stream).map(|(permit, slot)| {
            (
                Limited {
                    io: stream,
                    _permit: permit,
                    _slot: slot,
                    write_timeout: self.write_timeout,
                    write_deadline: None,
                },
                service,
            )
        }))
    }
}

/// One connection counted against its IP address until dropped.
struct IpSlot {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap();
        if let Some(count) = counts.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

/// A connection that holds a [`ConnectionLimit`] permit while open and enforces
/// a write-idle timeout so stalled downloads cannot hold slots indefinitely.
struct Limited<I> {
    io: I,
    _permit: OwnedSemaphorePermit,
    _slot: Option<IpSlot>,
    write_timeout: Duration,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<I> Limited<I> {
    fn poll_write_timeout(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.write_timeout.is_zero() {
            return Poll::Pending;
        }
        let sleep = self
            .write_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.write_timeout)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => {
                self.write_deadline = None;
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
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Limited<I> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.io).poll_write(cx, buf) {
            Poll::Ready(res) => {
                this.write_deadline = None;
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
                this.write_deadline = None;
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
                this.write_deadline = None;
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
