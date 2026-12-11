//! C10K concurrency, latency, throughput, and server-RSS benchmark utility for `addon-server`.
//!
//! Usage (run in release mode with raised file-descriptor limit, e.g. `ulimit -n 65536`):
//!   cargo build --release -p addon-server --bin addon-server --example bench_c10k
//!   ./target/release/examples/bench_c10k --connections 10000 --waves 3 --path /api/addons
//!   ./target/release/examples/bench_c10k --connections 10000 --waves 3 --path /api/addons --etag
//!   ./target/release/examples/bench_c10k --addr 127.0.0.1:3000 --connections 5000 --waves 5

use std::{
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use anyhow::{bail, Context};
use clap::Parser;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Barrier, Semaphore},
};

#[derive(Parser, Debug)]
#[command(
    name = "bench_c10k",
    about = "C10K keep-alive & throughput benchmark for addon-server"
)]
struct Args {
    /// Target number of simultaneous open HTTP/1.1 keep-alive connections.
    #[arg(short = 'c', long, default_value_t = 10_000)]
    connections: usize,

    /// Number of full request waves executed while all connections stay open.
    #[arg(short = 'w', long, default_value_t = 3)]
    waves: usize,

    /// Request path to benchmark (e.g. /api/addons, /healthz, /api/addons/addon_0001/download).
    #[arg(short = 'p', long, default_value = "/api/addons")]
    path: String,

    /// Send If-None-Match (ETag from warmup) on every request to benchmark 304 polling.
    #[arg(long, default_value_t = false)]
    etag: bool,

    /// Send `Accept-Encoding: gzip` on every request to benchmark gzipped responses.
    #[arg(long, default_value_t = false)]
    gzip: bool,

    /// Number of synthetic addons to generate when auto-spawning addon-server.
    #[arg(long, default_value_t = 100)]
    addons: usize,

    /// Max simultaneous TCP connect handshakes during ramp-up (avoids somaxconn drops).
    #[arg(long, default_value_t = 512)]
    ramp_concurrency: usize,

    /// Per-request / connect timeout in seconds.
    #[arg(long, default_value_t = 15)]
    timeout_secs: u64,

    /// Connect to an already-running server instead of spawning a temporary child addon-server.
    #[arg(long)]
    addr: Option<SocketAddr>,

    /// Explicit path to the `addon-server` executable (defaults to sibling `../addon-server`).
    #[arg(long)]
    server_bin: Option<PathBuf>,
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
fn read_proc_mem_kib(pid: u32) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = v.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("VmHWM:") {
            hwm = v.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
        }
    }
    (rss > 0).then_some((rss, hwm))
}

#[cfg(not(target_os = "linux"))]
fn read_proc_mem_kib(_pid: u32) -> Option<(u64, u64)> {
    None
}

fn format_mem(pid: Option<u32>) -> String {
    match pid.and_then(read_proc_mem_kib) {
        Some((rss, hwm)) => format!(
            "RSS = {:.1} MiB  Peak(HWM) = {:.1} MiB",
            rss as f64 / 1024.0,
            hwm as f64 / 1024.0
        ),
        None => "RSS = n/a".to_string(),
    }
}

fn seed_catalog(dir: &Path, count: usize) -> anyhow::Result<()> {
    for i in 0..count {
        let id = format!("addon_{i:04}");
        let zip_path = dir.join(format!("{id}.zip"));
        let file = std::fs::File::create(&zip_path)?;
        let mut zw = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file(format!("{id}/main.lua"), opts)?;
        zw.write_all(
            format!(
                "return {{ name = \"Benchmark Addon {i}\", author = \"Bench\", version = \"1.0.{i}\", OnLoad = function() end }}\n"
            )
            .as_bytes(),
        )?;
        zw.finish()?;

        let kdl = format!(
            "name \"Benchmark Addon {i}\"\nversion \"1.0.{i}\"\nrelease 1\npath \"{id}\"\nauthor \"Bench\"\ndescription \"Synthetic benchmark addon #{i} for C10K catalog load testing.\"\ntags \"ui\" \"bench\"\n"
        );
        std::fs::write(dir.join(format!("{id}.kdl")), kdl)?;
    }
    Ok(())
}

fn find_server_bin(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    let exe = std::env::current_exe().context("locating current benchmark executable")?;
    let exe_name = if cfg!(windows) {
        "addon-server.exe"
    } else {
        "addon-server"
    };
    if let Some(target_dir) = exe.parent().and_then(Path::parent) {
        let candidate = target_dir.join(exe_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    bail!(
        "could not locate {exe_name} next to {}; pass --server-bin or build with `cargo build --release -p addon-server --bin addon-server --example bench_c10k`",
        exe.display()
    );
}

fn pick_free_port() -> anyhow::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?)
}

/// Sends one HTTP/1.1 keep-alive GET on `stream`, drains headers + body (Content-Length or chunked),
/// and returns `(status_code, optional_etag, body_bytes)`.
async fn http1_get(
    stream: &mut TcpStream,
    req_bytes: &[u8],
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> anyhow::Result<(u16, Option<String>, usize)> {
    tokio::time::timeout(timeout, stream.write_all(req_bytes))
        .await
        .context("request write timeout")?
        .context("request write failed")?;

    buf.clear();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
            .await
            .context("header read timeout")?
            .context("header read failed")?;
        if n == 0 {
            bail!("unexpected EOF reading response headers");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            bail!("response headers exceeded 64 KiB");
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).context("non-UTF8 HTTP headers")?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("invalid status line {status_line:?}"))?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut etag: Option<String> = None;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.trim().parse().ok();
        } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        } else if k.eq_ignore_ascii_case("etag") {
            etag = Some(v.trim().to_string());
        }
    }

    let already = buf.len() - header_end;
    let body_len = if status == 304 || status == 204 {
        0
    } else if let Some(cl) = content_length {
        let mut remaining = cl.saturating_sub(already);
        while remaining > 0 {
            let take = remaining.min(tmp.len());
            let n = tokio::time::timeout(timeout, stream.read(&mut tmp[..take]))
                .await
                .context("body read timeout")?
                .context("body read failed")?;
            if n == 0 {
                bail!("unexpected EOF reading response body");
            }
            remaining -= n;
        }
        cl
    } else if chunked {
        let mut chunk_buf = buf[header_end..].to_vec();
        let mut total_body = 0usize;
        let mut pos = 0usize;
        loop {
            while chunk_buf[pos..].windows(2).position(|w| w == b"\r\n").is_none() {
                let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
                    .await
                    .context("chunk header timeout")?
                    .context("chunk header failed")?;
                if n == 0 {
                    bail!("unexpected EOF in chunked body");
                }
                chunk_buf.extend_from_slice(&tmp[..n]);
            }
            let crlf = pos + chunk_buf[pos..].windows(2).position(|w| w == b"\r\n").unwrap();
            let size_hex = std::str::from_utf8(&chunk_buf[pos..crlf])
                .context("bad chunk size")?
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_size = usize::from_str_radix(size_hex, 16).context("invalid hex chunk size")?;
            pos = crlf + 2;
            if chunk_size == 0 {
                while chunk_buf.len() < pos + 2 {
                    let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
                        .await
                        .context("chunk trailer timeout")?
                        .context("chunk trailer failed")?;
                    if n == 0 {
                        break;
                    }
                    chunk_buf.extend_from_slice(&tmp[..n]);
                }
                break;
            }
            let need = pos + chunk_size + 2;
            while chunk_buf.len() < need {
                let n = tokio::time::timeout(timeout, stream.read(&mut tmp))
                    .await
                    .context("chunk data timeout")?
                    .context("chunk data failed")?;
                if n == 0 {
                    bail!("unexpected EOF in chunk data");
                }
                chunk_buf.extend_from_slice(&tmp[..n]);
            }
            total_body += chunk_size;
            pos = need;
        }
        total_body
    } else {
        already
    };

    Ok((status, etag, body_len))
}

fn percentile(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1000.0
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let timeout = Duration::from_secs(args.timeout_secs);
    let _temp_dir: Option<tempfile::TempDir>;
    let mut _child_guard = ChildGuard(None);
    let (addr, server_pid) = if let Some(a) = args.addr {
        _temp_dir = None;
        (a, None)
    } else {
        let bin = find_server_bin(args.server_bin.clone())?;
        let dir = tempfile::tempdir().context("creating temporary catalog dir")?;
        seed_catalog(dir.path(), args.addons)?;
        let addr = pick_free_port()?;
        let max_conns = args.connections.saturating_add(512).max(1024);
        let child = Command::new(&bin)
            .args([
                "serve",
                "--dir",
                &dir.path().display().to_string(),
                "--bind",
                &addr.to_string(),
                "--dev-http",
                "--max-connections",
                &max_conns.to_string(),
                "--max-connections-per-ip",
                "0",
            ])
            .env("MALLOC_ARENA_MAX", "2")
            .env("MALLOC_MMAP_THRESHOLD_", "131072")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning {}", bin.display()))?;
        let pid = child.id();
        _child_guard = ChildGuard(Some(child));
        _temp_dir = Some(dir);

        // Wait until /healthz responds.
        let ready_deadline = Instant::now() + Duration::from_secs(10);
        let mut ready = false;
        while Instant::now() < ready_deadline {
            if let Ok(mut s) = TcpStream::connect(addr).await {
                let mut b = Vec::new();
                if http1_get(
                    &mut s,
                    b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    &mut b,
                    Duration::from_secs(2),
                )
                .await
                .is_ok()
                {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        if !ready {
            bail!("spawned addon-server on {addr} did not become ready within 10s");
        }
        (addr, Some(pid))
    };

    // Warm up the target path and capture ETag + response size.
    let gzip_hdr = if args.gzip { "Accept-Encoding: gzip\r\n" } else { "" };
    let warmup_req = format!(
        "GET {} HTTP/1.1\r\nHost: localhost\r\n{gzip_hdr}Connection: close\r\n\r\n",
        args.path
    );
    let mut warm_stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connecting to {addr}"))?;
    let mut warm_buf = Vec::new();
    let (warm_status, warm_etag, warm_bytes) =
        http1_get(&mut warm_stream, warmup_req.as_bytes(), &mut warm_buf, timeout).await?;
    drop(warm_stream);

    let baseline_rss = server_pid.and_then(read_proc_mem_kib).map(|(r, _)| r);
    println!("=== addon-server C10K Benchmark ===");
    println!(
        "Target: http://{addr}{} (warmup HTTP {warm_status}, {warm_bytes} bytes{}, etag={:?})",
        args.path,
        if args.gzip { " gzip" } else { "" },
        warm_etag
    );
    println!(
        "Plan:   {} simultaneous keep-alive connections × {} waves{}{}",
        args.connections,
        args.waves,
        if args.etag { " (If-None-Match 304)" } else { "" },
        if args.gzip { " (Accept-Encoding: gzip)" } else { "" }
    );
    println!("[0. baseline]        {}", format_mem(server_pid));

    let req_str = if args.etag {
        if let Some(ref etag) = warm_etag {
            format!(
                "GET {} HTTP/1.1\r\nHost: localhost\r\n{gzip_hdr}If-None-Match: {etag}\r\nConnection: keep-alive\r\n\r\n",
                args.path
            )
        } else {
            format!(
                "GET {} HTTP/1.1\r\nHost: localhost\r\n{gzip_hdr}Connection: keep-alive\r\n\r\n",
                args.path
            )
        }
    } else {
        format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\n{gzip_hdr}Connection: keep-alive\r\n\r\n",
            args.path
        )
    };
    let req_bytes: Arc<[u8]> = Arc::from(req_str.into_bytes());

    // Phase 1: Ramp up all N simultaneous connections and keep them open.
    let ramp_sem = Arc::new(Semaphore::new(args.ramp_concurrency.max(1)));
    let connected = Arc::new(AtomicUsize::new(0));
    let connect_errors = Arc::new(AtomicUsize::new(0));
    let status_200 = Arc::new(AtomicU64::new(0));
    let status_304 = Arc::new(AtomicU64::new(0));
    let status_other = Arc::new(AtomicU64::new(0));
    let req_errors = Arc::new(AtomicU64::new(0));

    let ramp_start = Instant::now();
    let mut conns: Vec<TcpStream> = Vec::with_capacity(args.connections);
    let mut connect_tasks = tokio::task::JoinSet::new();
    for _ in 0..args.connections {
        let sem = Arc::clone(&ramp_sem);
        let ok_cnt = Arc::clone(&connected);
        let err_cnt = Arc::clone(&connect_errors);
        connect_tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    ok_cnt.fetch_add(1, Ordering::Relaxed);
                    Some(s)
                }
                _ => {
                    err_cnt.fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        });
    }
    while let Some(res) = connect_tasks.join_next().await {
        if let Ok(Some(s)) = res {
            conns.push(s);
        }
    }
    let ramp_elapsed = ramp_start.elapsed();
    let live_conns = conns.len();
    let failed_conns = connect_errors.load(Ordering::Relaxed);
    let open_rss = server_pid.and_then(read_proc_mem_kib).map(|(r, _)| r);
    let kib_per_conn = match (baseline_rss, open_rss) {
        (Some(b), Some(o)) if live_conns > 0 => {
            format!(" (~{:.2} KiB/conn)", o.saturating_sub(b) as f64 / live_conns as f64)
        }
        _ => String::new(),
    };
    println!(
        "[1. {live_conns} open ({failed_conns} failed) in {:.2}s] {}{kib_per_conn}",
        ramp_elapsed.as_secs_f64(),
        format_mem(server_pid)
    );
    if live_conns == 0 {
        bail!("no connections succeeded (check `ulimit -n` and `--max-connections`)");
    }

    // Phase 2: Hold all `live_conns` sockets open concurrently and run `args.waves` waves of requests.
    let start_barrier = Arc::new(Barrier::new(live_conns + 1));
    let done_barrier = Arc::new(Barrier::new(live_conns + 1));
    let mut workers = tokio::task::JoinSet::new();
    let waves = args.waves;

    for mut stream in conns {
        let sb = Arc::clone(&start_barrier);
        let db = Arc::clone(&done_barrier);
        let req = Arc::clone(&req_bytes);
        let s200 = Arc::clone(&status_200);
        let s304 = Arc::clone(&status_304);
        let soth = Arc::clone(&status_other);
        let rerr = Arc::clone(&req_errors);
        workers.spawn(async move {
            let mut lats_us = Vec::with_capacity(waves);
            let mut buf = Vec::with_capacity(1024);
            sb.wait().await;
            for _ in 0..waves {
                let t0 = Instant::now();
                match http1_get(&mut stream, &req, &mut buf, timeout).await {
                    Ok((code, _, _)) => {
                        lats_us.push(t0.elapsed().as_micros() as u64);
                        match code {
                            200 => s200.fetch_add(1, Ordering::Relaxed),
                            304 => s304.fetch_add(1, Ordering::Relaxed),
                            _ => soth.fetch_add(1, Ordering::Relaxed),
                        };
                    }
                    Err(_) => {
                        rerr.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            // Keep socket open until every worker finishes all waves so all N connections stay live under load.
            db.wait().await;
            drop(stream);
            lats_us
        });
    }

    let load_start = Instant::now();
    start_barrier.wait().await;
    done_barrier.wait().await;
    let load_elapsed = load_start.elapsed();

    println!(
        "[2. under {live_conns}-conn load ({} waves)] {}",
        args.waves,
        format_mem(server_pid)
    );

    let mut all_lats_us: Vec<u64> = Vec::with_capacity(live_conns * args.waves);
    while let Some(res) = workers.join_next().await {
        if let Ok(mut v) = res {
            all_lats_us.append(&mut v);
        }
    }
    all_lats_us.sort_unstable();

    // Let the server finish closing sockets and reclaiming tasks.
    tokio::time::sleep(Duration::from_millis(300)).await;
    println!("[3. after closing all sockets] {}", format_mem(server_pid));

    let ok_200 = status_200.load(Ordering::Relaxed);
    let ok_304 = status_304.load(Ordering::Relaxed);
    let other = status_other.load(Ordering::Relaxed);
    let errs = req_errors.load(Ordering::Relaxed);
    let completed = ok_200 + ok_304 + other;
    let rps = if load_elapsed.as_secs_f64() > 0.0 {
        completed as f64 / load_elapsed.as_secs_f64()
    } else {
        0.0
    };

    println!("\nResults:");
    println!(
        "  Completed: {completed} / {} ({:.2}s, {:.0} req/s)  [200={ok_200}, 304={ok_304}, other={other}, err={errs}]",
        live_conns * args.waves,
        load_elapsed.as_secs_f64(),
        rps
    );
    if !all_lats_us.is_empty() {
        println!(
            "  Latency:   min={:.2}ms  p50={:.2}ms  p95={:.2}ms  p99={:.2}ms  max={:.2}ms",
            percentile(&all_lats_us, 0.0),
            percentile(&all_lats_us, 0.50),
            percentile(&all_lats_us, 0.95),
            percentile(&all_lats_us, 0.99),
            percentile(&all_lats_us, 1.0),
        );
    }

    if failed_conns > 0 || errs > 0 || other > 0 {
        bail!("benchmark had {failed_conns} connect errors, {errs} request errors, {other} non-200/304 responses");
    }
    Ok(())
}
