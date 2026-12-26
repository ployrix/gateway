//! Multi-workload HTTP/1.1, HTTP/2, streaming, and WebSocket benchmark backend.
//!
//! Usage:
//!   bench-backend [addr]                   (default `0.0.0.0:8080`)
//!   bench-backend --gen-cert <dir> <host>  (writes `ca.pem`, `cert.pem`, `key.pem`)
//!
//! Endpoints:
//!   `/` or `/13b`  -> `200 OK`, 13-byte fixed body (`"hello, world\n"`)
//!   `/4k`          -> `200 OK`, 4,096-byte deterministic body
//!   `/256k`        -> `200 OK`, 262,144-byte deterministic body
//!   `/cached`      -> `200 OK`, 64-byte cacheable body (`Cache-Control: public, max-age=300`)
//!   `/stream`      -> `200 OK`, 8 x 1,024-byte chunked streaming frames (8,192 B total)
//!   `/json`        -> `200 OK`, about 5 KB of JSON, the same each time (`application/json`)
//!   `/page`        -> `200 OK`, about 60 KB of HTML, the same each time (`text/html`)
//!   `/ws`          -> `101 Switching Protocols` RFC 6455 WebSocket echo endpoint

use base64::Engine;
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::convert::Infallible;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static BODY_13B: &[u8] = b"hello, world\n";
static BODY_CACHED: &[u8] = b"ployrix-gateway-cacheable-benchmark-payload-v1-0123456789abcdef\n";
static BODY_4K: [u8; 4096] = [b'a'; 4096];
static BODY_256K: [u8; 262_144] = [b'b'; 262_144];
static STREAM_CHUNK: [u8; 1024] = [b's'; 1024];

/// Text as applications answer it, for the compression of answers: names,
/// numbers and dates, the same in every run.
struct Text {
    json: Bytes,
    page: Bytes,
}

static TEXT: std::sync::LazyLock<Text> = std::sync::LazyLock::new(|| {
    const SYLLABLES: [&str; 32] = [
        "an", "ber", "cor", "da", "el", "fin", "gor", "ha", "in", "jo", "ker", "lan", "mi", "nor",
        "o", "pel", "qui", "ran", "sol", "ta", "ur", "ven", "wes", "xi", "yor", "zen", "le", "mar",
        "ne", "ros", "sta", "tor",
    ];
    // xorshift64*: any spread will do, but always the same one.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = move |n: u64| {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) % n
    };
    let word = |below: &mut dyn FnMut(u64) -> u64| -> String {
        (0..2 + below(3))
            .map(|_| SYLLABLES[usize::try_from(below(32)).unwrap_or(0)])
            .collect()
    };
    let mut row = |id: usize| {
        let (first, last, town) = (word(&mut below), word(&mut below), word(&mut below));
        let (day, month) = (1 + below(28), 1 + below(12));
        let (total, items) = (below(900_000), 1 + below(40));
        (id, first, last, town, day, month, total, items)
    };
    let mut json = String::from("{\"orders\":[");
    let mut page = String::from(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Orders</title>\n<link rel=\"stylesheet\" href=\"/assets/app.css\">\n</head>\n<body>\n<table class=\"orders\">\n",
    );
    for id in 48_210.. {
        let (id, first, last, town, day, month, total, items) = row(id);
        if json.len() < 4_900 {
            if !json.ends_with('[') {
                json.push(',');
            }
            json += &format!(
                "{{\"id\":{id},\"customer\":\"{first} {last}\",\"email\":\"{first}.{last}@example.com\",\"town\":\"{town}\",\"created\":\"2026-{month:02}-{day:02}T09:30:00Z\",\"items\":{items},\"total\":{}.{:02},\"paid\":{}}}",
                total / 100,
                total % 100,
                items % 3 != 0,
            );
        }
        page += &format!(
            "  <tr class=\"order\" id=\"order-{id}\">\n    <td><a href=\"/orders/{id}\">{id}</a></td>\n    <td>{first} {last}</td>\n    <td>{town}</td>\n    <td><time datetime=\"2026-{month:02}-{day:02}\">{day}.{month}.2026</time></td>\n    <td class=\"number\">{items}</td>\n    <td class=\"number\">{}.{:02}</td>\n  </tr>\n",
            total / 100,
            total % 100,
        );
        if page.len() > 60_000 {
            break;
        }
    }
    json += "]}\n";
    page += "</table>\n<script src=\"/assets/app.js\"></script>\n</body>\n</html>\n";
    Text {
        json: json.into(),
        page: page.into(),
    }
});

fn text(body: &Bytes, media_type: &'static str) -> hyper::Response<BenchBody> {
    let mut r = hyper::Response::new(BenchBody::Fixed(Full::new(body.clone())));
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(media_type),
    );
    r
}

enum BenchBody {
    Fixed(Full<Bytes>),
    Stream { remaining: u8 },
}

impl HttpBody for BenchBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match &mut *self {
            Self::Fixed(f) => Pin::new(f).poll_frame(cx),
            Self::Stream { remaining } => {
                if *remaining == 0 {
                    Poll::Ready(None)
                } else {
                    *remaining -= 1;
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&STREAM_CHUNK)))))
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Fixed(f) => f.is_end_stream(),
            Self::Stream { remaining } => *remaining == 0,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Fixed(f) => f.size_hint(),
            Self::Stream { .. } => SizeHint::default(),
        }
    }
}

fn ws_accept_key(sec_key: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(sec_key);
    ctx.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref())
}

async fn run_ws_echo(upgraded: hyper::upgrade::Upgraded) {
    let mut io = TokioIo::new(upgraded);
    let mut hdr = [0u8; 2];
    let mut payload = vec![0u8; 65_536];
    loop {
        if io.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let opcode = hdr[0] & 0x0f;
        let masked = (hdr[1] & 0x80) != 0;
        let len7 = usize::from(hdr[1] & 0x7f);
        let len = if len7 == 126 {
            let mut ext = [0u8; 2];
            if io.read_exact(&mut ext).await.is_err() {
                break;
            }
            usize::from(u16::from_be_bytes(ext))
        } else if len7 == 127 {
            break;
        } else {
            len7
        };
        if len > payload.len() {
            break;
        }
        let mut mask = [0u8; 4];
        if masked && io.read_exact(&mut mask).await.is_err() {
            break;
        }
        if io.read_exact(&mut payload[..len]).await.is_err() {
            break;
        }
        if masked {
            for (i, b) in payload[..len].iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        if opcode == 0x8 {
            let _ = io.write_all(&[0x88, 0x00]).await;
            break;
        }
        let mut out = Vec::with_capacity(4 + len);
        out.push(0x80 | if opcode == 0x9 { 0xA } else { opcode });
        if len < 126 {
            out.push(u8::try_from(len).unwrap_or(0));
        } else {
            out.push(126);
            out.extend_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
        }
        out.extend_from_slice(&payload[..len]);
        if io.write_all(&out).await.is_err() {
            break;
        }
    }
}

fn handle(req: hyper::Request<hyper::body::Incoming>) -> hyper::Response<BenchBody> {
    let path = req.uri().path();
    if path == "/ws"
        && let Some(key) = req.headers().get("sec-websocket-key").cloned()
    {
        let accept = ws_accept_key(key.as_bytes());
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                run_ws_echo(upgraded).await;
            }
        });
        let mut res = hyper::Response::new(BenchBody::Fixed(Full::new(Bytes::new())));
        *res.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
        res.headers_mut().insert(
            http::header::UPGRADE,
            http::HeaderValue::from_static("websocket"),
        );
        res.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("Upgrade"),
        );
        if let Ok(v) = http::HeaderValue::from_str(&accept) {
            res.headers_mut().insert("sec-websocket-accept", v);
        }
        return res;
    }

    match path {
        "/4k" => hyper::Response::new(BenchBody::Fixed(Full::new(Bytes::from_static(&BODY_4K)))),
        "/256k" => {
            hyper::Response::new(BenchBody::Fixed(Full::new(Bytes::from_static(&BODY_256K))))
        }
        "/cached" => {
            let mut r =
                hyper::Response::new(BenchBody::Fixed(Full::new(Bytes::from_static(BODY_CACHED))));
            r.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("public, max-age=300"),
            );
            r
        }
        "/json" => text(&TEXT.json, "application/json"),
        "/page" => text(&TEXT.page, "text/html; charset=utf-8"),
        "/stream" => hyper::Response::new(BenchBody::Stream { remaining: 8 }),
        _ => hyper::Response::new(BenchBody::Fixed(Full::new(Bytes::from_static(BODY_13B)))),
    }
}

fn generate_certs(dir: &Path, host: &str) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("ca params: {e}"))?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Ployrix Bench Root CA");
    let ca_key = rcgen::KeyPair::generate().map_err(|e| format!("ca key: {e}"))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| format!("ca sign: {e}"))?;

    let mut leaf_params = rcgen::CertificateParams::new(vec![host.to_owned()])
        .map_err(|e| format!("leaf params: {e}"))?;
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, host);
    let leaf_key = rcgen::KeyPair::generate().map_err(|e| format!("leaf key: {e}"))?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .map_err(|e| format!("leaf sign: {e}"))?;

    std::fs::write(dir.join("ca.pem"), ca_cert.pem()).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("cert.pem"), leaf_cert.pem()).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).map_err(|e| e.to_string())?;
    Ok(())
}

fn slow_delay() -> std::time::Duration {
    static D: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    *D.get_or_init(|| {
        let ms = std::env::var("BENCH_SLOW_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(50);
        std::time::Duration::from_millis(ms)
    })
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--gen-cert") {
        let Some(dir) = args.get(2) else {
            eprintln!("usage: bench-backend --gen-cert <dir> <host>");
            std::process::exit(2);
        };
        let host = args.get(3).map_or("bench.test", String::as_str);
        if let Err(e) = generate_certs(Path::new(dir), host) {
            eprintln!("gen-cert failed: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let addr: std::net::SocketAddr = args
        .get(1)
        .map_or("0.0.0.0:8080", String::as_str)
        .parse()
        .expect("listen addr");
    let sock = match addr {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    sock.set_reuseaddr(true)?;
    sock.bind(addr)?;
    let listener = sock.listen(4096)?;
    eprintln!("bench-backend listening on {addr}");
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    loop {
        let (s, _) = listener.accept().await?;
        let _ = s.set_nodelay(true);
        let b = builder.clone();
        tokio::spawn(async move {
            let svc = service_fn(|req| async move {
                // `/slow`: the 13-byte answer after a fixed delay
                // (`BENCH_SLOW_MS`, default 50 ms), a slow application.
                if req.uri().path() == "/slow" {
                    tokio::time::sleep(slow_delay()).await;
                    return Ok::<_, Infallible>(hyper::Response::new(BenchBody::Fixed(Full::new(
                        Bytes::from_static(b"Hello, world!"),
                    ))));
                }
                Ok::<_, Infallible>(handle(req))
            });
            let _ = b.serve_connection_with_upgrades(TokioIo::new(s), svc).await;
        });
    }
}
