//! Multi-protocol benchmark load generator (`loadgen`).
//!
//! CLI (backward-compatible with `scripts/bench.sh`):
//!   `loadgen <addr> <host> <path> <connections> <seconds> [warmup-seconds]`
//!
//! Environment controls:
//!   `LOADGEN_HEADERS`        Extra `Name: value` request headers, one per line.
//!   `LOADGEN_UNIQUE=1`       Appends unique `u=<worker>-<seq>` query param per request.
//!   `LOADGEN_PROTO=h1|h2`    HTTP/1.1 (default) or HTTP/2 (`h2` over TLS ALPN or h2c).
//!   `LOADGEN_TLS_CA=<pem>`   Connect via TLS 1.2/1.3 verifying server cert against `<pem>`.
//!   `LOADGEN_TLS_CLIENT=<pem>` Client certificate and key to present (one file).
//!   `LOADGEN_CLOSE=1`        Short-lived connections (`Connection: close` per request).
//!   `LOADGEN_WS=1`           RFC 6455 WebSocket upgrade + masked echo frame round-trips.
//!   `LOADGEN_EXPECT_BYTES=N` Validate exact response payload length `== N`.
//!   `LOADGEN_EXPECT_STATUS=S`Validate HTTP status code `== S` (default: any `2xx`).
//!   `LOADGEN_REQ_TIMEOUT_MS` Per-request timeout in ms (default `5000`).
//!   `LOADGEN_TARGET_RPS=R`   Aggregate rate limit across workers for equal-throughput runs.

use base64::Engine;
use bytes::Bytes;
use hdrhistogram::Histogram;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

struct Out {
    hist: Histogram<u64>,
    ok: u64,
    warmup_ok: u64,
    errors: u64,
    timeouts: u64,
    bytes_rx: u64,
    handshakes: u64,
    /// What the warm-up hides from the error count, and why connections
    /// were opened again: requests that failed during the warm-up, answers
    /// that asked to close, and connections found closed before a request.
    warmup_failed: u64,
    reopened_asked: u64,
    reopened_closed: u64,
    /// Time to open a connection (TCP connect plus TLS handshake), after
    /// the warm-up; the request latency above starts after it.
    setup: Histogram<u64>,
    /// The TLS key exchange group last negotiated, and how many handshakes
    /// were resumed.
    group: Option<&'static str>,
    resumed: u64,
}

impl Out {
    fn new() -> Self {
        Self {
            hist: Histogram::new_with_bounds(1, 60_000_000, 3).expect("histogram bounds"),
            ok: 0,
            warmup_ok: 0,
            errors: 0,
            timeouts: 0,
            bytes_rx: 0,
            handshakes: 0,
            warmup_failed: 0,
            reopened_asked: 0,
            reopened_closed: 0,
            setup: Histogram::new_with_bounds(1, 60_000_000, 3).expect("histogram bounds"),
            group: None,
            resumed: 0,
        }
    }
}

static SEQ: AtomicU64 = AtomicU64::new(0);

type Headers = Arc<Vec<(http::HeaderName, http::HeaderValue)>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    H1,
    H2,
}

#[derive(Clone)]
struct Config {
    addr: String,
    host: String,
    path: String,
    headers: Headers,
    proto: Proto,
    tls: Option<Arc<tokio_rustls::TlsConnector>>,
    close_each: bool,
    websocket: bool,
    unique: bool,
    expect_bytes: Option<usize>,
    expect_status: Option<u16>,
    req_timeout: Duration,
    worker_interval: Option<Duration>,
    warmup: Instant,
    end: Instant,
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncStream for T {}

fn extra_headers() -> Headers {
    let raw = std::env::var("LOADGEN_HEADERS").unwrap_or_default();
    let list = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (n, v) = l.split_once(':').expect("LOADGEN_HEADERS: Name: value");
            (
                http::HeaderName::try_from(n.trim()).expect("header name"),
                http::HeaderValue::try_from(v.trim()).expect("header value"),
            )
        })
        .collect();
    Arc::new(list)
}

#[allow(deprecated)]
fn build_tls_connector(
    ca_path: &str,
    proto: Proto,
    close_each: bool,
) -> Arc<tokio_rustls::TlsConnector> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mode = std::env::var("LOADGEN_TLS_PROVIDER").unwrap_or_else(|_| "aws-lc".into());
    let provider = match mode.as_str() {
        "ring" => Arc::new(rustls::crypto::ring::default_provider()),
        "aws-lc-pq" => {
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = vec![
                kx_group::X25519MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ];
            Arc::new(p)
        }
        _ => {
            // Exact same classical group order as ring (`[X25519, P-256, P-384]`)
            // via aws-lc-rs assembly so loadgen is never CPU-bottlenecked while
            // negotiating identical classical parameters across every proxy.
            let mut p = rustls::crypto::aws_lc_rs::default_provider();
            p.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
            Arc::new(p)
        }
    };
    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
        .expect("open LOADGEN_TLS_CA")
        .map(|c| c.expect("parse CA PEM"))
        .collect();
    for c in certs {
        roots.add(c).expect("add CA cert");
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots);
    let mut cfg = match std::env::var("LOADGEN_TLS_CLIENT") {
        Ok(p) if !p.is_empty() => {
            let chain = CertificateDer::pem_file_iter(&p)
                .expect("open LOADGEN_TLS_CLIENT")
                .map(|c| c.expect("parse client certificate"))
                .collect();
            let key = PrivateKeyDer::from_pem_file(&p).expect("parse client key");
            cfg.with_client_auth_cert(chain, key)
                .expect("client certificate and key")
        }
        _ => cfg.with_no_client_auth(),
    };
    // For short-lived handshake benchmarks (`LOADGEN_CLOSE=1`), disable client
    // session resumption by default (`LOADGEN_TLS_RESUME=1` re-enables it) so
    // every connection measures a full cold asymmetric TLS 1.3 handshake.
    let resume = std::env::var("LOADGEN_TLS_RESUME")
        .ok()
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(!close_each);
    if !resume {
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    cfg.alpn_protocols = match proto {
        Proto::H2 => vec![b"h2".to_vec()],
        Proto::H1 => vec![b"http/1.1".to_vec()],
    };
    Arc::new(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

async fn open_stream(cfg: &Config, out: &mut Out) -> Result<Box<dyn AsyncStream>, bool> {
    let started = Instant::now();
    let tcp = match tokio::time::timeout(cfg.req_timeout, tokio::net::TcpStream::connect(&cfg.addr))
        .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => return Err(false),
        Err(_) => return Err(true),
    };
    let _ = tcp.set_nodelay(true);
    if let Some(tls) = &cfg.tls {
        let sni_host = cfg
            .host
            .split_once(':')
            .map_or(cfg.host.as_str(), |(h, _)| h);
        let sni = ServerName::try_from(sni_host.to_owned()).expect("valid SNI host");
        match tokio::time::timeout(cfg.req_timeout, tls.connect(sni, tcp)).await {
            Ok(Ok(s)) => {
                if Instant::now() >= cfg.warmup {
                    let c = s.get_ref().1;
                    if c.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
                        out.resumed += 1;
                    }
                    out.group = c
                        .negotiated_key_exchange_group()
                        .and_then(|g| g.name().as_str());
                    let _ = out.setup.record(started.elapsed().as_micros() as u64);
                }
                Ok(Box::new(s))
            }
            Ok(Err(_)) => Err(false),
            Err(_) => Err(true),
        }
    } else {
        if Instant::now() >= cfg.warmup {
            let _ = out.setup.record(started.elapsed().as_micros() as u64);
        }
        Ok(Box::new(tcp))
    }
}

fn build_request(cfg: &Config, target: &str) -> http::Request<Empty<Bytes>> {
    let uri = match cfg.proto {
        Proto::H2 => {
            let scheme = if cfg.tls.is_some() { "https" } else { "http" };
            format!("{scheme}://{}{target}", cfg.host)
        }
        Proto::H1 => target.to_owned(),
    };
    let mut builder = http::Request::get(uri.as_str());
    if cfg.proto == Proto::H1 {
        builder = builder.header(http::header::HOST, cfg.host.as_str());
    }
    if cfg.close_each && cfg.proto == Proto::H1 {
        builder = builder.header(http::header::CONNECTION, "close");
    }
    let mut req = builder.body(Empty::<Bytes>::new()).expect("request");
    for (n, v) in cfg.headers.iter() {
        req.headers_mut().append(n.clone(), v.clone());
    }
    req
}

async fn consume_and_check(
    res: http::Response<hyper::body::Incoming>,
    cfg: &Config,
) -> (bool, bool, usize) {
    let closing = res
        .headers()
        .get(http::header::CONNECTION)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"close"));
    let status_ok = match cfg.expect_status {
        Some(code) => res.status().as_u16() == code,
        None => res.status().is_success(),
    };
    if !status_ok {
        return (false, closing, 0);
    }
    let mut body = res.into_body();
    let mut total = 0usize;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Ok(data) = f.into_data() {
                    total += data.len();
                }
            }
            Err(_) => return (false, true, total),
        }
    }
    let len_ok = cfg.expect_bytes.is_none_or(|exp| total == exp);
    (len_ok, closing, total)
}

fn record_outcome(
    out: &mut Out,
    cfg: &Config,
    t: Instant,
    ok: bool,
    timed_out: bool,
    bytes: usize,
) {
    if t < cfg.warmup {
        if ok {
            out.warmup_ok += 1;
        } else {
            out.warmup_failed += 1;
        }
        return;
    }
    if ok {
        out.ok += 1;
        out.bytes_rx += bytes as u64;
        let us = u64::try_from(t.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        let _ = out.hist.record(us);
    } else if timed_out {
        out.timeouts += 1;
        out.errors += 1;
    } else {
        out.errors += 1;
    }
}

async fn worker_h1(cfg: Config) -> Out {
    let mut out = Out::new();
    let sep = if cfg.path.contains('?') { '&' } else { '?' };
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut n: u64 = 0;
    let mut next_tick = Instant::now();

    'conn: while Instant::now() < cfg.end {
        let stream = match open_stream(&cfg, &mut out).await {
            Ok(s) => s,
            Err(to) => {
                if Instant::now() >= cfg.warmup {
                    out.errors += 1;
                    if to {
                        out.timeouts += 1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let Ok((mut send, conn)) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
        else {
            if Instant::now() >= cfg.warmup {
                out.errors += 1;
            }
            continue;
        };
        out.handshakes += 1;
        tokio::spawn(conn);

        while Instant::now() < cfg.end {
            if let Some(iv) = cfg.worker_interval {
                next_tick += iv;
                let now = Instant::now();
                if next_tick > now {
                    tokio::time::sleep(next_tick - now).await;
                } else if now - next_tick > Duration::from_millis(50) {
                    next_tick = now;
                }
                if Instant::now() >= cfg.end {
                    break 'conn;
                }
            }
            n += 1;
            let target = if cfg.unique {
                format!("{}{sep}u={id}-{n}", cfg.path)
            } else {
                cfg.path.clone()
            };
            if send.ready().await.is_err() {
                out.reopened_closed += 1;
                continue 'conn;
            }
            let req = build_request(&cfg, &target);
            let t = Instant::now();
            match tokio::time::timeout(cfg.req_timeout, send.send_request(req)).await {
                Ok(Ok(res)) => {
                    let (ok, closing, bytes) =
                        match tokio::time::timeout(cfg.req_timeout, consume_and_check(res, &cfg))
                            .await
                        {
                            Ok(v) => v,
                            Err(_) => {
                                record_outcome(&mut out, &cfg, t, false, true, 0);
                                continue 'conn;
                            }
                        };
                    record_outcome(&mut out, &cfg, t, ok, false, bytes);
                    if ok && closing && !cfg.close_each {
                        out.reopened_asked += 1;
                    }
                    if !ok || closing || cfg.close_each {
                        continue 'conn;
                    }
                }
                Ok(Err(_)) => {
                    record_outcome(&mut out, &cfg, t, false, false, 0);
                    continue 'conn;
                }
                Err(_) => {
                    record_outcome(&mut out, &cfg, t, false, true, 0);
                    continue 'conn;
                }
            }
        }
    }
    out
}

async fn worker_h2(cfg: Config) -> Out {
    let mut out = Out::new();
    let sep = if cfg.path.contains('?') { '&' } else { '?' };
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let mut n: u64 = 0;
    let mut next_tick = Instant::now();

    'conn: while Instant::now() < cfg.end {
        let stream = match open_stream(&cfg, &mut out).await {
            Ok(s) => s,
            Err(to) => {
                if Instant::now() >= cfg.warmup {
                    out.errors += 1;
                    if to {
                        out.timeouts += 1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let Ok((mut send, conn)) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(stream))
            .await
        else {
            if Instant::now() >= cfg.warmup {
                out.errors += 1;
            }
            continue;
        };
        out.handshakes += 1;
        tokio::spawn(conn);

        while Instant::now() < cfg.end {
            if let Some(iv) = cfg.worker_interval {
                next_tick += iv;
                let now = Instant::now();
                if next_tick > now {
                    tokio::time::sleep(next_tick - now).await;
                } else if now - next_tick > Duration::from_millis(50) {
                    next_tick = now;
                }
                if Instant::now() >= cfg.end {
                    break 'conn;
                }
            }
            n += 1;
            let target = if cfg.unique {
                format!("{}{sep}u={id}-{n}", cfg.path)
            } else {
                cfg.path.clone()
            };
            if send.ready().await.is_err() {
                continue 'conn;
            }
            let req = build_request(&cfg, &target);
            let t = Instant::now();
            match tokio::time::timeout(cfg.req_timeout, send.send_request(req)).await {
                Ok(Ok(res)) => {
                    let (ok, _, bytes) =
                        match tokio::time::timeout(cfg.req_timeout, consume_and_check(res, &cfg))
                            .await
                        {
                            Ok(v) => v,
                            Err(_) => {
                                record_outcome(&mut out, &cfg, t, false, true, 0);
                                continue 'conn;
                            }
                        };
                    record_outcome(&mut out, &cfg, t, ok, false, bytes);
                    if !ok || cfg.close_each {
                        continue 'conn;
                    }
                }
                Ok(Err(_)) => {
                    record_outcome(&mut out, &cfg, t, false, false, 0);
                    continue 'conn;
                }
                Err(_) => {
                    record_outcome(&mut out, &cfg, t, false, true, 0);
                    continue 'conn;
                }
            }
        }
    }
    out
}

fn ws_expected_accept(key_b64: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(key_b64.as_bytes());
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref())
}

async fn worker_ws(cfg: Config) -> Out {
    let mut out = Out::new();
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let key_raw = format!("ployrix-ws-{id:08x}");
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(&key_raw.as_bytes()[..16]);
    let expected_accept = ws_expected_accept(&key_b64);
    const PAYLOAD: &[u8; 16] = b"ployrix-ws-ping!";
    const MASK: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
    let mut frame = [0u8; 2 + 4 + 16];
    frame[0] = 0x82; // FIN + binary frame
    frame[1] = 0x80 | 16; // Masked, 16-byte payload
    frame[2..6].copy_from_slice(&MASK);
    for i in 0..16 {
        frame[6 + i] = PAYLOAD[i] ^ MASK[i & 3];
    }

    'conn: while Instant::now() < cfg.end {
        let stream = match open_stream(&cfg, &mut out).await {
            Ok(s) => s,
            Err(to) => {
                if Instant::now() >= cfg.warmup {
                    out.errors += 1;
                    if to {
                        out.timeouts += 1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let Ok((mut send, conn)) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
        else {
            if Instant::now() >= cfg.warmup {
                out.errors += 1;
            }
            continue;
        };
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let req = http::Request::get(cfg.path.as_str())
            .header(http::header::HOST, cfg.host.as_str())
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", key_b64.as_str())
            .body(Empty::<Bytes>::new())
            .expect("ws upgrade request");
        let Ok(Ok(res)) = tokio::time::timeout(cfg.req_timeout, send.send_request(req)).await
        else {
            if Instant::now() >= cfg.warmup {
                out.errors += 1;
            }
            continue;
        };
        let accept_ok = res.status() == http::StatusCode::SWITCHING_PROTOCOLS
            && res
                .headers()
                .get("sec-websocket-accept")
                .is_some_and(|v| v.as_bytes() == expected_accept.as_bytes());
        if !accept_ok {
            if Instant::now() >= cfg.warmup {
                out.errors += 1;
            }
            continue;
        }
        let Ok(upgraded) = hyper::upgrade::on(res).await else {
            if Instant::now() >= cfg.warmup {
                out.errors += 1;
            }
            continue;
        };
        if Instant::now() >= cfg.warmup {
            out.handshakes += 1;
        }
        let mut io = TokioIo::new(upgraded);
        let mut reply = [0u8; 2 + 16];
        while Instant::now() < cfg.end {
            let t = Instant::now();
            let io_res = tokio::time::timeout(cfg.req_timeout, async {
                io.write_all(&frame).await?;
                io.read_exact(&mut reply).await
            })
            .await;
            match io_res {
                Ok(Ok(_)) if reply[0] == 0x82 && reply[1] == 16 && &reply[2..] == PAYLOAD => {
                    record_outcome(&mut out, &cfg, t, true, false, 16);
                }
                Ok(_) => {
                    record_outcome(&mut out, &cfg, t, false, false, 0);
                    continue 'conn;
                }
                Err(_) => {
                    record_outcome(&mut out, &cfg, t, false, true, 0);
                    continue 'conn;
                }
            }
        }
        let _ = io.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await;
    }
    out
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 6 {
        eprintln!("loadgen <addr> <host> <path> <connections> <seconds> [warmup-seconds]");
        std::process::exit(2);
    }
    let conns: usize = a[4].parse().expect("connections");
    let secs: u64 = a[5].parse().expect("seconds");
    let warm: u64 = a.get(6).map_or(2, |w| w.parse().expect("warmup"));
    let proto = match std::env::var("LOADGEN_PROTO").as_deref() {
        Ok("h2") => Proto::H2,
        _ => Proto::H1,
    };
    let close_each = std::env::var("LOADGEN_CLOSE").is_ok_and(|v| v == "1");
    let tls = std::env::var("LOADGEN_TLS_CA")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|ca| build_tls_connector(&ca, proto, close_each));
    let websocket = std::env::var("LOADGEN_WS").is_ok_and(|v| v == "1");
    let unique = std::env::var("LOADGEN_UNIQUE").is_ok_and(|v| v == "1");
    let expect_bytes = std::env::var("LOADGEN_EXPECT_BYTES")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<usize>().expect("LOADGEN_EXPECT_BYTES"));
    let expect_status = std::env::var("LOADGEN_EXPECT_STATUS")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u16>().expect("LOADGEN_EXPECT_STATUS"));
    let req_timeout = Duration::from_millis(
        std::env::var("LOADGEN_REQ_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(5_000),
    );
    let worker_interval = std::env::var("LOADGEN_TARGET_RPS")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|&r| r > 0.0 && conns > 0)
        .map(|r| Duration::from_secs_f64((conns as f64) / r));

    let start = Instant::now();
    let warmup = start + Duration::from_secs(warm);
    let end = warmup + Duration::from_secs(secs);
    let base_cfg = Config {
        addr: a[1].clone(),
        host: a[2].clone(),
        path: a[3].clone(),
        headers: extra_headers(),
        proto,
        tls,
        close_each,
        websocket,
        unique,
        expect_bytes,
        expect_status,
        req_timeout,
        worker_interval,
        warmup,
        end,
    };

    // Two watchdogs tell a stalled load generator from a stalled proxy: a
    // runtime task and a plain OS thread each sleep 10 ms in a loop and keep
    // the longest overshoot. A long task stall alone is a starved runtime; a
    // long thread stall is the container being throttled or descheduled.
    let task_stall = Arc::new(AtomicU64::new(0));
    let thread_stall = Arc::new(AtomicU64::new(0));
    {
        let stall = task_stall.clone();
        tokio::spawn(async move {
            loop {
                let t = Instant::now();
                tokio::time::sleep(Duration::from_millis(10)).await;
                let over = t.elapsed().saturating_sub(Duration::from_millis(10));
                stall.fetch_max(over.as_micros() as u64, Ordering::Relaxed);
            }
        });
        let stall = thread_stall.clone();
        std::thread::spawn(move || {
            loop {
                let t = std::time::Instant::now();
                std::thread::sleep(Duration::from_millis(10));
                let over = t.elapsed().saturating_sub(Duration::from_millis(10));
                stall.fetch_max(over.as_micros() as u64, Ordering::Relaxed);
            }
        });
    }

    let tasks: Vec<_> = (0..conns)
        .map(|_| {
            let c = base_cfg.clone();
            tokio::spawn(async move {
                if c.websocket {
                    worker_ws(c).await
                } else if c.proto == Proto::H2 {
                    worker_h2(c).await
                } else {
                    worker_h1(c).await
                }
            })
        })
        .collect();

    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3).expect("histogram bounds");
    let (mut warmup_failed, mut reopened_asked, mut reopened_closed) = (0u64, 0u64, 0u64);
    let (mut ok, mut warmup_ok, mut errors, mut timeouts, mut bytes_rx, mut handshakes) =
        (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut setup = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3).expect("histogram bounds");
    let (mut group, mut resumed) = (None, 0u64);
    for t in tasks {
        let o = t.await.expect("worker");
        hist.add(&o.hist).expect("merge");
        ok += o.ok;
        warmup_ok += o.warmup_ok;
        errors += o.errors;
        timeouts += o.timeouts;
        bytes_rx += o.bytes_rx;
        handshakes += o.handshakes;
        warmup_failed += o.warmup_failed;
        reopened_asked += o.reopened_asked;
        reopened_closed += o.reopened_closed;
        setup.add(&o.setup).expect("merge");
        group = group.or(o.group);
        resumed += o.resumed;
    }
    let q = |p: f64| hist.value_at_quantile(p);
    let secs_f = (secs.max(1)) as f64;
    let ok_rps = (ok as f64 / secs_f).round();
    let mbps = ((bytes_rx as f64 / (1024.0 * 1024.0)) / secs_f * 100.0).round() / 100.0;
    let conn_denom = if close_each {
        (secs + warm).max(1) as f64
    } else {
        secs_f
    };
    let conn_s = ((handshakes as f64 / conn_denom) * 10.0).round() / 10.0;
    // This container's own CFS throttling (cgroup v2), when readable.
    let (mut throttled, mut throttled_us) = (None, None);
    if let Ok(stat) = std::fs::read_to_string("/sys/fs/cgroup/cpu.stat") {
        for line in stat.lines() {
            match line.split_once(' ') {
                Some(("nr_throttled", v)) => throttled = v.parse::<u64>().ok(),
                Some(("throttled_usec", v)) => throttled_us = v.parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    // Its own CPU time (user and kernel) and the retransmissions of its
    // network namespace: a round where it is busy without completing
    // requests, or where segments were lost, shows here.
    let (mut cpu_user_us, mut cpu_sys_us) = (0u64, 0u64);
    if let Ok(stat) = std::fs::read_to_string("/sys/fs/cgroup/cpu.stat") {
        for line in stat.lines() {
            let mut it = line.split_whitespace();
            match (it.next(), it.next().and_then(|v| v.parse::<u64>().ok())) {
                (Some("user_usec"), Some(v)) => cpu_user_us = v,
                (Some("system_usec"), Some(v)) => cpu_sys_us = v,
                _ => {}
            }
        }
    }
    let tcp = |file: &str, prefix: &str, field: &str| -> Option<u64> {
        let text = std::fs::read_to_string(file).ok()?;
        let mut rows = text.lines().filter(|l| l.starts_with(prefix));
        let (names, values) = (rows.next()?, rows.next()?);
        let at = names.split_whitespace().position(|n| n == field)?;
        values.split_whitespace().nth(at)?.parse().ok()
    };
    let syn_retrans = tcp("/proc/net/netstat", "TcpExt:", "TCPSynRetrans");
    let retrans = tcp("/proc/net/snmp", "Tcp:", "RetransSegs");
    let tcp_timeouts = tcp("/proc/net/netstat", "TcpExt:", "TCPTimeouts");
    println!(
        "{}",
        serde_json::json!({
            "loadgen_cpu_user_us": cpu_user_us,
            "loadgen_cpu_sys_us": cpu_sys_us,
            "loadgen_tcp_syn_retrans": syn_retrans,
            "loadgen_tcp_retrans_segs": retrans,
            "loadgen_tcp_timeouts": tcp_timeouts,
            "loadgen_task_stall_max_us": task_stall.load(Ordering::Relaxed),
            "loadgen_thread_stall_max_us": thread_stall.load(Ordering::Relaxed),
            "loadgen_cpu_throttled": throttled,
            "loadgen_cpu_throttled_us": throttled_us,
            "bytes_rx": bytes_rx,
            "conn_handshakes": handshakes,
            "warmup_failed": warmup_failed,
            "reopened_asked": reopened_asked,
            "reopened_closed": reopened_closed,
            "conn_per_sec": conn_s,
            "conn_setup_p50_us": setup.value_at_quantile(0.50),
            "conn_setup_p99_us": setup.value_at_quantile(0.99),
            "conn_setup_max_us": setup.max(),
            "tls_group": group,
            "tls_resumed": resumed,
            "connections": conns,
            "errors": errors,
            "max_us": hist.max(),
            "mean_us": hist.mean().round() as u64,
            "ok_rps": ok_rps,
            "p50_us": q(0.50),
            "p90_us": q(0.90),
            "p95_us": q(0.95),
            "p999_us": q(0.999),
            "p99_us": q(0.99),
            "requests": ok,
            "rps": ok_rps,
            "seconds": secs,
            "stdev_us": hist.stdev().round() as u64,
            "throughput_mbps": mbps,
            "timeouts": timeouts,
            "warmup_requests": warmup_ok
        })
    );
}
