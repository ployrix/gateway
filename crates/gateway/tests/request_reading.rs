//! How requests are read and handed on: path spellings against guarded
//! routes, request lengths, methods, pooled upstream connections, the
//! cache and the access log. Each test asserts the secure behaviour, on
//! loopback listeners with synthetic upstreams only.
//!
//! HTTP/1 modes: without `GATEWAY_HTTP1_FAST` / `GATEWAY_HTTP1_FLAT` in the
//! environment every mode-dependent test runs its body three times (own
//! loop with the flat path, own loop with the general chain, hyper), set in
//! process. With one of the variables set the process default is used
//! as it is, so that the upstream side matches a process started that way.
#![cfg(all(feature = "cache", feature = "hosting"))]

mod common;

use bytes::Bytes;
use common::*;
use http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// ---------------------------------------------------------------------------
// Modes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    /// Own loop, flat path.
    Flat,
    /// Own loop, general chain.
    Chain,
    /// hyper serves HTTP/1.
    Hyper,
    /// Whatever the environment of the test run chose.
    Env,
}

fn modes() -> Vec<Mode> {
    let set = |n: &str| std::env::var(n).is_ok();
    if set("GATEWAY_HTTP1_FAST") || set("GATEWAY_HTTP1_FLAT") {
        vec![Mode::Env]
    } else {
        vec![Mode::Flat, Mode::Chain, Mode::Hyper]
    }
}

async fn start(mode: Mode, doc: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    match mode {
        Mode::Flat => {
            gw.set_http1_fast(true);
            gw.set_http1_flat(true);
        }
        Mode::Chain => {
            gw.set_http1_fast(true);
            gw.set_http1_flat(false);
        }
        Mode::Hyper => gw.set_http1_fast(false),
        Mode::Env => {}
    }
    gw.apply(config(doc)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, addr)
}

// ---------------------------------------------------------------------------
// A raw recording upstream
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Seen {
    head: String,
    body: Vec<u8>,
    /// The body arrived whole (a chunked one with its last chunk).
    complete: bool,
}

impl Seen {
    fn line(&self) -> &str {
        self.head.lines().next().unwrap_or("")
    }
    fn target(&self) -> &str {
        self.line().split(' ').nth(1).unwrap_or("")
    }
    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }
}

type Answer = Arc<dyn Fn(&Seen) -> Vec<u8> + Send + Sync>;

/// Reads requests byte by byte as an HTTP/1.1 server would delimit them
/// (chunked before a length) and records each one; anything a client
/// smuggled past the gateway's framing shows up as a request of its own.
struct Rec {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Bytes that arrived and did not form a request (a torn head).
    stray: Arc<Mutex<Vec<Vec<u8>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Rec {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn ok_answer() -> Answer {
    Arc::new(|_| b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec())
}

impl Rec {
    async fn start(answer: Answer) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stray = Arc::new(Mutex::new(Vec::new()));
        let (s2, st2) = (seen.clone(), stray.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let (seen, stray, answer) = (s2.clone(), st2.clone(), answer.clone());
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    loop {
                        match read_request(&mut s, &mut pending).await {
                            Some(r) => {
                                let out = answer(&r);
                                let complete = r.complete;
                                seen.lock().expect("lock").push(r);
                                // A request cut off inside its body is not
                                // answered, as a server would not.
                                if !complete || s.write_all(&out).await.is_err() {
                                    return;
                                }
                            }
                            None => {
                                if !pending.is_empty() {
                                    stray.lock().expect("lock").push(pending);
                                }
                                return;
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            seen,
            stray,
            task,
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }

    fn take(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.seen.lock().expect("lock"))
    }
}

async fn fill(s: &mut TcpStream, pending: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 8192];
    match s.read(&mut buf).await {
        Ok(n) if n > 0 => {
            pending.extend_from_slice(&buf[..n]);
            true
        }
        _ => false,
    }
}

async fn read_request(s: &mut TcpStream, pending: &mut Vec<u8>) -> Option<Seen> {
    let end = loop {
        if let Some(p) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if !fill(s, pending).await {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&pending[..end]).into_owned();
    pending.drain(..end);
    let mut seen = Seen {
        head,
        body: Vec::new(),
        complete: false,
    };
    let chunked = seen
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        loop {
            let eol = loop {
                if let Some(p) = pending.windows(2).position(|w| w == b"\r\n") {
                    break p;
                }
                if !fill(s, pending).await {
                    return Some(seen);
                }
            };
            let line = String::from_utf8_lossy(&pending[..eol]).into_owned();
            pending.drain(..eol + 2);
            let size =
                usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
            if size == 0 {
                // Trailers up to the empty line.
                loop {
                    let eol = loop {
                        if let Some(p) = pending.windows(2).position(|w| w == b"\r\n") {
                            break p;
                        }
                        if !fill(s, pending).await {
                            return Some(seen);
                        }
                    };
                    pending.drain(..eol + 2);
                    if eol == 0 {
                        break;
                    }
                }
                break;
            }
            while pending.len() < size + 2 {
                if !fill(s, pending).await {
                    return Some(seen);
                }
            }
            seen.body.extend_from_slice(&pending[..size]);
            pending.drain(..size + 2);
        }
    } else if let Some(n) = seen
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        while pending.len() < n {
            if !fill(s, pending).await {
                return Some(seen);
            }
        }
        seen.body = pending.drain(..n).collect();
    }
    seen.complete = true;
    Some(seen)
}

// ---------------------------------------------------------------------------
// Raw clients
// ---------------------------------------------------------------------------

/// Everything the gateway sends on `s` until it has been silent for
/// `idle` or closes.
async fn drain(s: &mut TcpStream, idle: Duration) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(idle, s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => return out,
        }
    }
}

/// One request on a fresh connection; the bytes answered.
async fn once(addr: SocketAddr, request: &[u8], idle: Duration) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(request).await.expect("write");
    String::from_utf8_lossy(&drain(&mut s, idle).await).into_owned()
}

/// One well-formed answer off `s`: status, head, body.
async fn answer(s: &mut TcpStream, head_request: bool) -> (u16, String, Vec<u8>) {
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    let mut more = async |s: &mut TcpStream, pending: &mut Vec<u8>| -> bool {
        match tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                pending.extend_from_slice(&buf[..n]);
                true
            }
            _ => false,
        }
    };
    let end = loop {
        if let Some(p) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        assert!(
            more(s, &mut pending).await,
            "no complete head: {:?}",
            String::from_utf8_lossy(&pending)
        );
    };
    let head = String::from_utf8_lossy(&pending[..end]).into_owned();
    pending.drain(..end);
    let status: u16 = head
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .expect("status");
    let h = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    };
    if head_request || status == 204 || status == 304 {
        return (status, head, pending);
    }
    if h("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        let mut body = Vec::new();
        loop {
            let eol = loop {
                if let Some(p) = pending.windows(2).position(|w| w == b"\r\n") {
                    break p;
                }
                if !more(s, &mut pending).await {
                    return (status, head, body);
                }
            };
            let size = usize::from_str_radix(String::from_utf8_lossy(&pending[..eol]).trim(), 16)
                .unwrap_or(0);
            pending.drain(..eol + 2);
            while pending.len() < size + 2 {
                if !more(s, &mut pending).await {
                    return (status, head, body);
                }
            }
            body.extend_from_slice(&pending[..size]);
            pending.drain(..size + 2);
            if size == 0 {
                return (status, head, body);
            }
        }
    }
    if let Some(n) = h("content-length").and_then(|v| v.parse::<usize>().ok()) {
        while pending.len() < n {
            if !more(s, &mut pending).await {
                break;
            }
        }
        return (status, head, pending);
    }
    while more(s, &mut pending).await {}
    (status, head, pending)
}

/// A GET (or `method`) on a fresh connection, read as one answer.
async fn fetch(
    addr: SocketAddr,
    method: &str,
    host: &str,
    target: &str,
    extra: &str,
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let (code, head, body) = answer(&mut s, method == "HEAD").await;
    (code, head, String::from_utf8_lossy(&body).into_owned())
}

/// One HTTP/2 (prior knowledge) request; `Err` when the client library or
/// the connection refused it.
async fn h2(
    addr: SocketAddr,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &'static [u8],
) -> Result<(StatusCode, String), String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let (mut send, conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .map_err(|e| format!("handshake: {e}"))?;
    tokio::spawn(conn);
    let mut b = http::Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let req = b
        .body(Full::new(Bytes::from_static(body)))
        .map_err(|e| format!("request: {e}"))?;
    let resp = tokio::time::timeout(Duration::from_secs(5), send.send_request(req))
        .await
        .map_err(|_| "timeout".to_owned())?
        .map_err(|e| format!("send: {e:?}"))?;
    let status = resp.status();
    let bytes = tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
        .await
        .map_err(|_| "body timeout".to_owned())?
        .map_err(|e| format!("body: {e:?}"))?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

// ---------------------------------------------------------------------------
// path variants around a guarded prefix
// ---------------------------------------------------------------------------

const AUTH: &str = "Authorization: Basic b3BzOnJpZ2h0\r\n";

/// Request targets that name, or that some consumer reads as naming,
/// `/private/secret.txt`.
const VARIANTS: &[&str] = &[
    "//private/secret.txt",
    "///private/secret.txt",
    "/private//secret.txt",
    "/./private/secret.txt",
    "/%2e/private/secret.txt",
    "/x/../private/secret.txt",
    "/%2fprivate/secret.txt",
    "/%2Fprivate/secret.txt",
    "/private%2fsecret.txt",
    "/private%2f..%2fsecret.txt",
    "/%70rivate/secret.txt",
    "/\\private/secret.txt",
    "/;/private/secret.txt",
    "/;a=b/private/secret.txt",
    "/private;x/secret.txt",
    "//private",
    "//private/",
];

/// What nginx (`merge_slashes on`, the default), Apache, Rack/Rails and a
/// file system make of a path: one slash per separator. Servlet containers
/// also drop `;params` of a segment first.
fn as_an_origin_reads(target: &str) -> String {
    let path = target.split('?').next().unwrap_or(target);
    let mut out = String::new();
    for seg in path.split('/') {
        let name = seg.split(';').next().unwrap_or(seg);
        if name.is_empty() {
            continue;
        }
        out.push('/');
        out.push_str(name);
    }
    if out.is_empty() { "/".into() } else { out }
}

fn guarded(target: &str) -> bool {
    let p = as_an_origin_reads(target);
    p == "/private" || p.starts_with("/private/")
}

fn split_routes(private: Value, root: Value) -> Value {
    let hash = bcrypt::hash("right", 4).expect("hash");
    json!([
        {"id": "private", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
         "path_prefix": "/private", "action": private,
         "middlewares": {"basic_auth": [{"username": "ops", "hash": hash}]}},
        {"id": "root", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
         "action": root}
    ])
}

fn site_dir() -> (TempDir, std::path::PathBuf) {
    let d = TempDir::new("site");
    let root = d.path().canonicalize().expect("canonical");
    std::fs::create_dir_all(root.join("private")).expect("mkdir");
    std::fs::write(root.join("private/secret.txt"), b"SECRET-CONTENT").expect("write");
    std::fs::write(root.join("private/index.html"), b"SECRET-INDEX").expect("write");
    std::fs::write(root.join("index.html"), b"public").expect("write");
    (d, root)
}

/// hosting: `/private` (basic auth) and `/` are static
/// routes over one document root. No spelling of the path may return the
/// guarded file without the credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hosting_a_guarded_prefix_is_not_reached_by_another_spelling() {
    let (_d, root) = site_dir();
    let action = json!({"type": "static", "root": root});
    let doc = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": split_routes(action.clone(), action)
    });
    let mut leaks = Vec::new();
    for mode in modes() {
        let (_gw, addr) = start(mode, doc.clone()).await;
        // The guard works on the plain spelling, and opens with the credential.
        let (code, _, body) = fetch(addr, "GET", "h.test", "/private/secret.txt", "").await;
        assert_eq!(code, 401, "{mode:?}: {body}");
        let (code, _, body) = fetch(addr, "GET", "h.test", "/private/secret.txt", AUTH).await;
        assert_eq!((code, body.as_str()), (200, "SECRET-CONTENT"), "{mode:?}");
        for v in VARIANTS {
            let out = once(
                addr,
                format!("GET {v} HTTP/1.1\r\nHost: h.test\r\n\r\n").as_bytes(),
                Duration::from_millis(250),
            )
            .await;
            let status = out.lines().next().unwrap_or("").to_owned();
            eprintln!("hosting {mode:?} HTTP/1.1 {v} -> {status}");
            if out.contains("SECRET") {
                leaks.push(format!(
                    "{mode:?} HTTP/1.1 GET {v} -> {status} with the guarded content"
                ));
            }
        }
        // HTTP/2 on the same listener.
        for v in VARIANTS {
            match h2(addr, "GET", &format!("http://h.test{v}"), &[], b"").await {
                Ok((code, body)) => {
                    eprintln!("hosting {mode:?} HTTP/2 {v} -> {code}");
                    if body.contains("SECRET") {
                        leaks.push(format!(
                            "{mode:?} HTTP/2 GET {v} -> {code} with the guarded content"
                        ));
                    }
                }
                Err(e) => eprintln!("hosting {mode:?} HTTP/2 {v} -> not sent ({e})"),
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "the guarded file was served without the credential:\n{}",
        leaks.join("\n")
    );
}

/// Sends every variant to a split forward configuration and returns, per
/// variant, what the client got and what the upstream received.
async fn forward_variants(
    mode: Mode,
    doc: Value,
    up: &Rec,
) -> Vec<(String, String, String, Vec<String>)> {
    let (_gw, addr) = start(mode, doc).await;
    let (code, _, _) = fetch(addr, "GET", "h.test", "/private/secret.txt", "").await;
    assert_eq!(code, 401, "{mode:?}: the guard works on the plain spelling");
    assert!(up.take().is_empty(), "nothing reached the upstream");
    let mut out = Vec::new();
    for v in VARIANTS {
        let resp = once(
            addr,
            format!("GET {v} HTTP/1.1\r\nHost: h.test\r\n\r\n").as_bytes(),
            Duration::from_millis(250),
        )
        .await;
        let status = resp.lines().next().unwrap_or("").to_owned();
        let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
        out.push(("HTTP/1.1".to_owned(), (*v).to_owned(), status, got));
    }
    for v in VARIANTS {
        if let Ok((code, _)) = h2(addr, "GET", &format!("http://h.test{v}"), &[], b"").await {
            let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
            out.push(("HTTP/2".to_owned(), (*v).to_owned(), code.to_string(), got));
        }
    }
    out
}

/// plain forward: `/private` (basic auth) and `/` forward
/// to one upstream. A request the guard did not see must not reach the
/// upstream with a path that an origin server reads as `/private/...`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_a_guarded_prefix_is_not_reached_by_another_spelling() {
    let mut reached = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let fwd = json!({"type": "forward", "upstream": "u"});
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": split_routes(fwd.clone(), fwd)
        });
        for (proto, v, status, got) in forward_variants(mode, doc, &up).await {
            eprintln!("forward {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in got {
                if guarded(&t) {
                    reached.push(format!(
                        "{mode:?} {proto} GET {v} -> {status}; upstream received {t:?} without the credential"
                    ));
                }
            }
        }
    }
    assert!(
        reached.is_empty(),
        "requests the guard never saw reached the upstream under the guarded prefix:\n{}",
        reached.join("\n")
    );
}

/// rewrite: as above, the open route carrying a
/// `replace_prefix` rewrite. The upstream must not be handed the literal
/// guarded path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rewrite_does_not_turn_another_spelling_into_the_guarded_path() {
    let mut reached = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": split_routes(
                json!({"type": "forward", "upstream": "u"}),
                json!({"type": "forward", "upstream": "u",
                       "rewrite": {"type": "replace_prefix", "with": "/"}}))
        });
        for (proto, v, status, got) in forward_variants(mode, doc, &up).await {
            eprintln!("rewrite {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in got {
                if t == "/private" || t.starts_with("/private/") {
                    reached.push(format!(
                        "{mode:?} {proto} GET {v} -> {status}; upstream received the literal {t:?} without the credential"
                    ));
                }
            }
        }
    }
    assert!(
        reached.is_empty(),
        "the rewrite produced the guarded path for requests the guard never saw:\n{}",
        reached.join("\n")
    );
}

// ---------------------------------------------------------------------------
// bytes an upstream sends after a complete response
// ---------------------------------------------------------------------------

const POISON: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\nx-poison: 1\r\n\r\nPOISON";

struct Hostile {
    addr: SocketAddr,
    /// Milliseconds between the asked-for response and the unasked one
    /// (0: one write).
    gap: Arc<AtomicUsize>,
    conns: Arc<AtomicUsize>,
    /// Times the unasked response was written while the connection's next
    /// request had already arrived: then it is an answer to that request
    /// like any other, which an upstream is free to give.
    already_asked: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

/// Answers `/victim` honestly. Every other path gets a complete response
/// (by the path: 200 with a length, 204, 304, or a HEAD answer) followed by
/// a second, unasked-for response.
async fn hostile() -> Hostile {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let gap = Arc::new(AtomicUsize::new(0));
    let conns = Arc::new(AtomicUsize::new(0));
    let already_asked = Arc::new(AtomicUsize::new(0));
    let (g, c, e) = (gap.clone(), conns.clone(), already_asked.clone());
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            // Each write leaves at once. Without this the second response
            // waits in this side's socket for the gateway's acknowledgement
            // of the first (Nagle's algorithm against a delayed ACK, 40 ms
            // and more on Linux) and goes out only when the next request
            // brings that acknowledgement: it then reaches the gateway
            // after the request was sent, which is the early answer of
            // `record_what_an_early_answer_to_the_next_request_does`, not
            // bytes that were there before the gateway asked.
            s.set_nodelay(true).expect("nodelay");
            let (gap, early) = (g.clone(), e.clone());
            tokio::spawn(async move {
                let mut pending = Vec::new();
                while let Some(r) = read_request(&mut s, &mut pending).await {
                    let target = r.target().to_owned();
                    if target.starts_with("/victim") {
                        if s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nvictim")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        continue;
                    }
                    let first: &[u8] = if r.line().starts_with("HEAD ") {
                        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n"
                    } else if target.starts_with("/204") {
                        b"HTTP/1.1 204 No Content\r\n\r\n"
                    } else if target.starts_with("/304") {
                        b"HTTP/1.1 304 Not Modified\r\netag: \"a\"\r\n\r\n"
                    } else {
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
                    };
                    let gap = gap.load(Ordering::SeqCst);
                    let ok = if gap == 0 {
                        let mut both = first.to_vec();
                        both.extend_from_slice(POISON);
                        s.write_all(&both).await.is_ok()
                    } else {
                        let a = s.write_all(first).await.is_ok();
                        tokio::time::sleep(Duration::from_millis(gap as u64)).await;
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = s.try_read(&mut buf)
                            && n > 0
                        {
                            pending.extend_from_slice(&buf[..n]);
                            early.fetch_add(1, Ordering::SeqCst);
                        }
                        a && s.write_all(POISON).await.is_ok()
                    };
                    if !ok {
                        return;
                    }
                }
            });
        }
    });
    Hostile {
        addr,
        gap,
        conns,
        already_asked,
        task,
    }
}

fn two_tenants(up: SocketAddr) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "ua", "tenant": "ta", "targets": [{"address": up.to_string()}]},
            {"id": "ub", "tenant": "tb", "targets": [{"address": up.to_string()}]}],
        "routes": [
            {"id": "a", "tenant": "ta", "listeners": ["web"], "hosts": ["a.test"],
             "action": {"type": "forward", "upstream": "ua"}},
            {"id": "b", "tenant": "tb", "listeners": ["web"], "hosts": ["b.test"],
             "action": {"type": "forward", "upstream": "ub"}}]
    })
}

/// The attacker's exchange, then (after `wait` ms) three other clients.
/// Returns what went wrong.
async fn round(addr: SocketAddr, method: &str, path: &str, wait: u64) -> Vec<String> {
    let mut bad = Vec::new();
    let mut a = TcpStream::connect(addr).await.expect("connect");
    let req = format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
    a.write_all(req.as_bytes()).await.expect("write");
    let (code, head, body) = answer(&mut a, method == "HEAD").await;
    let own = format!("{head}{}", String::from_utf8_lossy(&body));
    if own.contains("POISON") || own.contains("x-poison") {
        bad.push(format!(
            "the attacker's own answer ({code}) carried the extra bytes"
        ));
    }
    tokio::time::sleep(Duration::from_millis(wait)).await;
    let mut victims = Vec::new();
    for _ in 0..3 {
        victims.push(tokio::spawn(async move {
            fetch(addr, "GET", "b.test", "/victim", "").await
        }));
    }
    for v in victims {
        let (code, head, body) = v.await.expect("task");
        if code != 200 || body != "victim" || head.contains("x-poison") {
            bad.push(format!("another client got {code} {body:?}"));
        }
    }
    let rest = drain(&mut a, Duration::from_millis(30)).await;
    if !rest.is_empty() {
        bad.push(format!(
            "unasked bytes on the attacker's client connection: {:?}",
            String::from_utf8_lossy(&rest)
        ));
    }
    bad
}

const D7_EXCHANGES: [(&str, &str); 4] = [
    ("GET", "/cl"),
    ("GET", "/204"),
    ("GET", "/304"),
    ("HEAD", "/head"),
];

/// two tenants' routes point at one target address. Bytes the
/// upstream sent after a complete response (200 with a length, 204, 304,
/// a HEAD answer) and before the gateway asked it anything else are never
/// the answer to another client's request, nor more bytes for the first
/// client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bytes_after_a_complete_upstream_response_reach_no_client() {
    let mut leaks = Vec::new();
    for mode in modes() {
        let up = hostile().await;
        let (_gw, addr) = start(mode, two_tenants(up.addr)).await;
        // A kept upstream connection first, so that later requests reuse.
        for _ in 0..2 {
            let (code, _, body) = fetch(addr, "GET", "b.test", "/victim", "").await;
            assert_eq!((code, body.as_str()), (200, "victim"), "{mode:?}");
        }
        for (method, path) in D7_EXCHANGES {
            // One write, or the second response `g` ms after the first;
            // the other clients ask once it has certainly arrived.
            for g in [0usize, 1, 5, 20] {
                up.gap.store(g, Ordering::SeqCst);
                for wait in [g as u64 + 40, g as u64 + 150] {
                    for b in round(addr, method, path, wait).await {
                        leaks.push(format!(
                            "{mode:?} {method} {path} gap {g} ms, asked {wait} ms later: {b}"
                        ));
                    }
                }
            }
        }
        eprintln!(
            "{mode:?}: upstream connections opened {}; unasked responses written after the next request had arrived: {}",
            up.conns.load(Ordering::SeqCst),
            up.already_asked.load(Ordering::SeqCst)
        );
        up.task.abort();
    }
    assert!(
        leaks.is_empty(),
        "bytes an upstream sent after a complete response were delivered:\n{}",
        leaks.join("\n")
    );
}

/// the window the static reading named (between the pool's probe and
/// the next read): the other clients ask at once, the unasked response
/// lands while their request is on its way or already there. Recorded,
/// not asserted: a response written after the request reached the
/// upstream is that upstream's answer to it, and one written while the
/// request was in flight cannot be told from one by any proxy. Both
/// tenants' routes name the same server, which may answer either as it
/// likes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_what_an_early_answer_to_the_next_request_does() {
    for mode in modes() {
        let up = hostile().await;
        let (_gw, addr) = start(mode, two_tenants(up.addr)).await;
        for _ in 0..2 {
            let _ = fetch(addr, "GET", "b.test", "/victim", "").await;
        }
        let (mut rounds, mut delivered) = (0, 0);
        for (method, path) in D7_EXCHANGES {
            for g in [1usize, 2, 5, 20] {
                up.gap.store(g, Ordering::SeqCst);
                for wait in [0u64, 1, 3] {
                    rounds += 1;
                    delivered += round(addr, method, path, wait)
                        .await
                        .iter()
                        .filter(|b| b.contains("POISON"))
                        .count();
                }
            }
        }
        eprintln!(
            "early-answer {mode:?}: {rounds} rounds; other clients answered with the early response {delivered} times; of the early responses {} were written when the next request had already arrived at the upstream",
            up.already_asked.load(Ordering::SeqCst)
        );
        up.task.abort();
    }
}

// ---------------------------------------------------------------------------
// the response cache
// ---------------------------------------------------------------------------

fn cache_doc(up: SocketAddr, policy: Value) -> Value {
    json!({
        "version": 1,
        "cache": {"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}],
        "routes": [{"id": "pub", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "middlewares": {"cache": policy},
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

/// An origin that lets a GET's body change the page (as frameworks that
/// merge body parameters into the query do) and calls it cacheable.
fn echo_answer() -> Answer {
    Arc::new(|r| {
        let body = format!("page[{}]", String::from_utf8_lossy(&r.body));
        format!(
            "HTTP/1.1 200 OK\r\ncache-control: public, max-age=60\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
}

fn x_cache(head: &str) -> String {
    head.lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("x-cache")
                .then(|| v.trim().to_owned())
        })
        .unwrap_or_else(|| "-".into())
}

/// a GET that carries a body is not stored under the key of
/// the same URL without one: the next visitor gets the page of a plain GET.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_with_a_body_does_not_fill_the_shared_cache_entry() {
    let mut poisoned = Vec::new();
    for mode in modes() {
        let up = Rec::start(echo_answer()).await;
        let (_gw, addr) = start(mode, cache_doc(up.addr, json!({}))).await;
        // HTTP/1.1, the body by Content-Length.
        let (code, head, body) = fetch(
            addr,
            "GET",
            "h.test",
            "/p1",
            "Content-Length: 10\r\n\r\nparam=evil",
        )
        .await;
        eprintln!(
            "{mode:?} h1 attacker: {code} x-cache={} {body:?}",
            x_cache(&head)
        );
        let (code, head, body) = fetch(addr, "GET", "h.test", "/p1", "").await;
        eprintln!(
            "{mode:?} h1 visitor: {code} x-cache={} {body:?}",
            x_cache(&head)
        );
        if body.contains("evil") {
            poisoned.push(format!(
                "{mode:?} HTTP/1.1 GET /p1 with `Content-Length: 10` + `param=evil`, then a plain GET /p1 from another connection -> {code} x-cache={} {body:?}",
                x_cache(&head)
            ));
        }
        // HTTP/1.1, the body chunked.
        let (code, head, body) = fetch(
            addr,
            "GET",
            "h.test",
            "/p2",
            "Transfer-Encoding: chunked\r\n\r\na\r\nparam=evil\r\n0\r\n",
        )
        .await;
        eprintln!(
            "{mode:?} h1 chunked attacker: {code} x-cache={} {body:?}",
            x_cache(&head)
        );
        let (code, head, body) = fetch(addr, "GET", "h.test", "/p2", "").await;
        eprintln!(
            "{mode:?} h1 chunked visitor: {code} x-cache={} {body:?}",
            x_cache(&head)
        );
        if body.contains("evil") {
            poisoned.push(format!(
                "{mode:?} HTTP/1.1 chunked GET /p2 body `param=evil`, then a plain GET -> {code} x-cache={} {body:?}",
                x_cache(&head)
            ));
        }
        // HTTP/2 GET with DATA.
        let a = h2(addr, "GET", "http://h.test/p3", &[], b"param=evil").await;
        eprintln!("{mode:?} h2 attacker: {a:?}");
        let (code, head, body) = fetch(addr, "GET", "h.test", "/p3", "").await;
        eprintln!(
            "{mode:?} h2 visitor: {code} x-cache={} {body:?}",
            x_cache(&head)
        );
        if body.contains("evil") {
            poisoned.push(format!(
                "{mode:?} HTTP/2 GET /p3 with DATA `param=evil`, then a plain GET -> {code} x-cache={} {body:?}",
                x_cache(&head)
            ));
        }
    }
    assert!(
        poisoned.is_empty(),
        "a body-dependent answer was stored and served to a plain GET:\n{}",
        poisoned.join("\n")
    );
}

/// An origin that knows its users by a cookie or by `X-API-Key` and sends
/// no caching headers at all.
fn personal_answer() -> Answer {
    Arc::new(|r| {
        let who = r
            .header("cookie")
            .or_else(|| r.header("x-api-key"))
            .unwrap_or_else(|| "anonymous".into());
        let body = format!("account page of [{who}]");
        format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
}

/// cookie part: with `default_ttl_seconds` set and no bypass list,
/// a request that carries any cookie bypasses, so one user's page is not
/// stored for another (CONFIGURATION.md, `bypass_cookies`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_asked_with_a_cookie_is_not_shared_under_a_default_ttl() {
    for mode in modes() {
        let up = Rec::start(personal_answer()).await;
        let (_gw, addr) = start(mode, cache_doc(up.addr, json!({"default_ttl_seconds": 60}))).await;
        let (_, head, body) =
            fetch(addr, "GET", "h.test", "/me", "Cookie: session=alice\r\n").await;
        assert_eq!(body, "account page of [session=alice]", "{mode:?} {head}");
        let (_, head, body) = fetch(addr, "GET", "h.test", "/me", "Cookie: session=bob\r\n").await;
        assert_eq!(body, "account page of [session=bob]", "{mode:?} {head}");
        let (_, head, body) = fetch(addr, "GET", "h.test", "/me", "").await;
        assert_eq!(body, "account page of [anonymous]", "{mode:?} {head}");
    }
}

/// header part: the same origin telling users apart by `X-API-Key`.
/// Secure behaviour: one caller's page is not another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_asked_with_an_api_key_header_is_not_shared_under_a_default_ttl() {
    let mut shared = Vec::new();
    for mode in modes() {
        let up = Rec::start(personal_answer()).await;
        let (_gw, addr) = start(mode, cache_doc(up.addr, json!({"default_ttl_seconds": 60}))).await;
        let (_, _, body) = fetch(addr, "GET", "h.test", "/me", "X-API-Key: alice-key\r\n").await;
        assert_eq!(body, "account page of [alice-key]", "{mode:?}");
        let (code, head, body) =
            fetch(addr, "GET", "h.test", "/me", "X-API-Key: bob-key\r\n").await;
        eprintln!("{mode:?} bob: {code} x-cache={} {body:?}", x_cache(&head));
        if body.contains("alice") {
            shared.push(format!(
                "{mode:?} GET /me `X-API-Key: bob-key` -> {code} x-cache={} {body:?}",
                x_cache(&head)
            ));
        }
        let (code, head, body) = fetch(addr, "GET", "h.test", "/me", "").await;
        if body.contains("alice") {
            shared.push(format!(
                "{mode:?} GET /me without any key -> {code} x-cache={} {body:?}",
                x_cache(&head)
            ));
        }
    }
    assert!(
        shared.is_empty(),
        "one caller's page was served to another:\n{}",
        shared.join("\n")
    );
}

// ---------------------------------------------------------------------------
// (): CONNECT and TRACE
// ---------------------------------------------------------------------------

fn plain_doc(up: SocketAddr, middlewares: Value) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test", "*"],
                    "middlewares": middlewares,
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

/// CONNECT is refused before routing, over HTTP/1.1 and
/// HTTP/2, and no upstream connection carries anything for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_is_refused_and_reaches_no_upstream() {
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let (_gw, addr) = start(mode, plain_doc(up.addr, json!({}))).await;
        for req in [
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".to_owned(),
            "CONNECT h.test:80 HTTP/1.1\r\nHost: h.test:80\r\n\r\n".to_owned(),
            "CONNECT h.test:80 HTTP/1.1\r\nHost: h.test\r\n\r\n".to_owned(),
            format!("CONNECT {} HTTP/1.1\r\nHost: h.test\r\n\r\n", up.addr),
        ] {
            let mut s = TcpStream::connect(addr).await.expect("connect");
            s.write_all(req.as_bytes()).await.expect("write");
            // Bytes a tunnel would carry on.
            let _ = s
                .write_all(b"GET /through-the-tunnel HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .await;
            let out = String::from_utf8_lossy(&drain(&mut s, Duration::from_millis(400)).await)
                .into_owned();
            let status = out.lines().next().unwrap_or("").to_owned();
            eprintln!(
                "{mode:?} {:?} -> {}",
                req.lines().next().unwrap_or(""),
                if out.is_empty() {
                    "closed without an answer"
                } else {
                    &status
                }
            );
            // Refused, or the connection ended: never a tunnel, never 2xx.
            assert!(
                out.is_empty() || status.starts_with("HTTP/1.1 4"),
                "{mode:?} {req:?} -> {out:?}"
            );
            // What followed was read as an HTTP request of its own (or not
            // at all), not carried through a tunnel.
            for s in up.take() {
                assert!(
                    s.line().starts_with("GET /through-the-tunnel ")
                        && s.header("x-forwarded-for").is_some(),
                    "{mode:?} {req:?}: upstream saw {:?}",
                    s.head
                );
            }
        }
        for authority in ["example.com:443", "h.test:80"] {
            let r = h2(addr, "CONNECT", authority, &[], b"").await;
            eprintln!("{mode:?} HTTP/2 CONNECT {authority} -> {r:?}");
            assert!(
                !matches!(&r, Ok((code, _)) if code.is_success()),
                "{mode:?} HTTP/2 CONNECT {authority}: {r:?}"
            );
        }
        let seen = up.seen();
        assert!(seen.is_empty(), "{mode:?}: the upstream saw {seen:?}");
        assert!(up.stray.lock().expect("lock").is_empty(), "{mode:?}");
    }
}

/// An upstream that honours CONNECT the way a forward proxy or a server
/// with a CONNECT handler does: `200` without a body, then the bytes that
/// follow are a tunnel (here answered with `TUNNEL[...]`). Everything else
/// gets `ok`. Returns the address and the request heads it saw.
async fn tunnelling_upstream() -> (
    SocketAddr,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let heads = Arc::new(Mutex::new(Vec::new()));
    let h = heads.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let heads = h.clone();
            tokio::spawn(async move {
                let mut pending = Vec::new();
                while let Some(r) = read_request(&mut s, &mut pending).await {
                    heads.lock().expect("lock").push(r.head.clone());
                    if r.line().starts_with("CONNECT ") {
                        if s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        // From here on: raw bytes, no HTTP checks of anyone.
                        let mut buf = [0u8; 4096];
                        loop {
                            let n = if pending.is_empty() {
                                match s.read(&mut buf).await {
                                    Ok(n) if n > 0 => n,
                                    _ => return,
                                }
                            } else {
                                let n = pending.len().min(buf.len());
                                buf[..n].copy_from_slice(&pending[..n]);
                                pending.drain(..n);
                                n
                            };
                            let mut out = b"TUNNEL[".to_vec();
                            out.extend_from_slice(&buf[..n]);
                            out.push(b']');
                            if s.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                    }
                    if s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (addr, heads, task)
}

/// origin form: `CONNECT /path` passes the path check (it
/// starts with `/`). Secure behaviour: it is refused like every other
/// CONNECT and nothing is sent to the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_with_a_path_as_target_is_refused_and_reaches_no_upstream() {
    let mut problems = Vec::new();
    for mode in modes() {
        let (up, heads, task) = tunnelling_upstream().await;
        let hash = bcrypt::hash("right", 4).expect("hash");
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}],
            "routes": [
                {"id": "private", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                 "path_prefix": "/private", "action": {"type": "forward", "upstream": "u"},
                 "middlewares": {"basic_auth": [{"username": "ops", "hash": hash}]}},
                {"id": "root", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                 "action": {"type": "forward", "upstream": "u"}}]
        });
        let (_gw, addr) = start(mode, doc).await;
        for target in ["/", "/open/page", "/private/x"] {
            let mut s = TcpStream::connect(addr).await.expect("connect");
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: h.test\r\n\r\n");
            s.write_all(req.as_bytes()).await.expect("write");
            let first = String::from_utf8_lossy(&drain(&mut s, Duration::from_millis(300)).await)
                .into_owned();
            // What a client would send through a tunnel: a request for the
            // guarded path, which the gateway would answer 401.
            let _ = s
                .write_all(b"GET /private/secret HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .await;
            let second = String::from_utf8_lossy(&drain(&mut s, Duration::from_millis(300)).await)
                .into_owned();
            let seen = std::mem::take(&mut *heads.lock().expect("lock"));
            let lines: Vec<&str> = seen
                .iter()
                .map(|h| h.lines().next().unwrap_or(""))
                .collect();
            eprintln!(
                "{mode:?} CONNECT {target} -> {:?}; then through the connection -> {:?}; upstream saw {lines:?}",
                first.lines().next().unwrap_or("(closed without an answer)"),
                second.chars().take(120).collect::<String>()
            );
            if lines.iter().any(|l| l.starts_with("CONNECT ")) {
                problems.push(format!(
                    "{mode:?} `CONNECT {target} HTTP/1.1` -> client {:?}; the upstream received {:?}",
                    first.lines().next().unwrap_or("(closed without an answer)"),
                    lines
                ));
            }
            if second.contains("TUNNEL[") {
                problems.push(format!(
                    "{mode:?} CONNECT {target}: bytes sent after it reached the upstream unchecked, through a tunnel: {:?}",
                    second.chars().take(160).collect::<String>()
                ));
            }
        }
        // The upstream connection a CONNECT went out on serves no one else.
        for _ in 0..4 {
            let (code, _, body) = fetch(addr, "GET", "h.test", "/after", "").await;
            if code != 200 || body != "ok" {
                problems.push(format!("{mode:?}: a later client got {code} {body:?}"));
            }
        }
        task.abort();
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// TRACE is not handed to the upstream: an origin that
/// implements it echoes the request head, with what the gateway and the
/// operator's header rules added (here a credential for the upstream).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trace_does_not_reach_the_upstream() {
    let mut forwarded = Vec::new();
    for mode in modes() {
        // As an origin with TRACE on answers: the head it received.
        let echo: Answer = Arc::new(|r| {
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: message/http\r\ncontent-length: {}\r\n\r\n{}",
                r.head.len(),
                r.head
            )
            .into_bytes()
        });
        let up = Rec::start(echo).await;
        let mw = json!({"request_headers": {"x-backend-token": "s3cret-for-upstream"}});
        let (_gw, addr) = start(mode, plain_doc(up.addr, mw)).await;
        let out = once(
            addr,
            b"TRACE /t HTTP/1.1\r\nHost: h.test\r\n\r\n",
            Duration::from_millis(250),
        )
        .await;
        let status = out.lines().next().unwrap_or("").to_owned();
        let seen = up.take();
        eprintln!(
            "{mode:?} HTTP/1.1 TRACE -> {status}; upstream saw {:?}",
            seen.iter().map(Seen::line).collect::<Vec<_>>()
        );
        if !seen.is_empty() {
            forwarded.push(format!(
                "{mode:?} HTTP/1.1 TRACE /t -> {status}; upstream received it; the client read back: {}",
                out.lines()
                    .filter(|l| {
                        let l = l.to_ascii_lowercase();
                        l.starts_with("x-backend-token") || l.starts_with("x-forwarded") || l.starts_with("x-real-ip")
                    })
                    .collect::<Vec<_>>()
                    .join(" | ")
            ));
        }
        let r = h2(addr, "TRACE", "http://h.test/t2", &[], b"").await;
        let seen = up.take();
        eprintln!(
            "{mode:?} HTTP/2 TRACE -> {:?}; upstream saw {}",
            r.as_ref().map(|x| x.0),
            seen.len()
        );
        if !seen.is_empty() {
            forwarded.push(format!(
                "{mode:?} HTTP/2 TRACE /t2 -> {:?}; upstream received it",
                r.as_ref().map(|x| x.0)
            ));
        }
    }
    assert!(
        forwarded.is_empty(),
        "TRACE reached the upstream:\n{}",
        forwarded.join("\n")
    );
}

// ---------------------------------------------------------------------------
// access log
// ---------------------------------------------------------------------------

async fn log_text(path: &std::path::Path, lines: usize) -> String {
    let mut text = String::new();
    eventually(Duration::from_secs(5), || {
        text = std::fs::read_to_string(path).unwrap_or_default();
        text.lines().count() >= lines
    })
    .await;
    // A late extra line would be an injected one: give it a moment.
    tokio::time::sleep(Duration::from_millis(150)).await;
    String::from_utf8_lossy(&std::fs::read(path).unwrap_or_default()).into_owned()
}

/// whatever a client puts into the path, the query or a logged
/// header, the access log holds at most one line per request and each
/// line is one JSON object whose path is the one sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_cannot_add_or_break_access_log_lines() {
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let dir = TempDir::new("check-log");
        let path = dir.path().join("access.log");
        let doc = plain_doc(up.addr, json!({}));
        let (gw, addr) = start(mode, doc.clone()).await;
        let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
        gw.set_access_log(log.clone());
        gw.apply(config(doc)).await.expect("apply");
        let long = format!("/{}", "a".repeat(12_000));
        let forged = r#"/x","DownstreamStatus":200,"RequestPath":"/forged"#;
        // Target, then extra header lines.
        let cases: Vec<(Vec<u8>, &[u8])> = vec![
            (b"/plain".to_vec(), b""),
            (b"/quote\"mark".to_vec(), b""),
            (forged.as_bytes().to_vec(), b""),
            (b"/enc%0aline%0d%0a{\"RequestPath\":\"/forged2\"}".to_vec(), b""),
            (b"/enc%22quote%5cback%00".to_vec(), b""),
            ("/utf8-\u{e9}-\u{2713}".as_bytes().to_vec(), b""),
            (b"/brace{}|^`<>".to_vec(), b""),
            (b"/q?a=\"b\"&c={\"d\":1}&e=%0a&f=\\".to_vec(), b""),
            (long.clone().into_bytes(), b""),
            // Raw control and high bytes in the target.
            (b"/ctl\x01\x1f\x7fend".to_vec(), b""),
            (b"/tab\there".to_vec(), b""),
            (b"/high\xff\xfe".to_vec(), b""),
            // More control characters. The second is allowed in a path, and
            // a terminal that shows the file obeys it as it does ESC [.
            (b"/del\x7fete".to_vec(), b""),
            ("/csi-\u{9b}2J".as_bytes().to_vec(), b""),
            // Logged headers.
            (b"/ua".to_vec(), b"User-Agent: ua\"},{\"RequestPath\":\"/forged4\",\"x\":\"\\\r\n"),
            (b"/ua-high".to_vec(), b"User-Agent: \xff\xfe\x80 \"\r\nReferer: \"ref\"\\\r\n"),
            (b"/ua-tab".to_vec(), b"User-Agent: a\tb\r\n"),
            (b"/ua-ctl".to_vec(), b"User-Agent: a\x01b\r\n"),
            (b"/xff".to_vec(), b"X-Forwarded-For: \"quoted\", {\"RequestPath\":\"/forged5\"}\r\nX-Request-Id: \"}\\\r\n"),
            // A bare line feed inside the head: a forged line if logged raw.
            (b"/lf".to_vec(), b"User-Agent: a\n{\"RequestPath\":\"/forged3\",\"status\":200}\r\n"),
        ];
        let mut statuses = Vec::new();
        for (target, extra) in &cases {
            let mut req = b"GET ".to_vec();
            req.extend_from_slice(target);
            req.extend_from_slice(b" HTTP/1.1\r\nHost: h.test\r\n");
            req.extend_from_slice(extra);
            req.extend_from_slice(b"\r\n");
            let out = once(addr, &req, Duration::from_millis(200)).await;
            statuses.push(out.split(' ').nth(1).unwrap_or("-").to_owned());
        }
        let served = statuses.iter().filter(|s| *s == "200").count();
        let text = log_text(&path, served).await;
        eprintln!("{mode:?} statuses: {statuses:?}");
        assert!(
            cases
                .iter()
                .zip(&statuses)
                .any(|((target, _), status)| target.starts_with(b"/csi-") && status == "200"),
            "{mode:?}: the control character is refused, and proves nothing here"
        );
        let mut paths = Vec::new();
        for line in text.lines() {
            let v: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{mode:?}: not one JSON object ({e}): {line:?}"));
            assert!(v.is_object(), "{mode:?}: {line:?}");
            assert!(
                line.len() < 16 * 1024,
                "{mode:?}: a line of {} bytes",
                line.len()
            );
            assert!(
                !line.contains(char::is_control),
                "{mode:?}: a raw control character in {line:?}"
            );
            let p = v["RequestPath"].as_str().unwrap_or("").to_owned();
            assert!(
                v["RequestPath"].is_string(),
                "{mode:?}: no path in {line:?}"
            );
            if p == "/plain" || p.starts_with("/x\"") {
                eprintln!("{mode:?} line: {line}");
            }
            paths.push(p);
        }
        assert!(
            text.ends_with('\n') || text.is_empty(),
            "{mode:?}: a torn last line"
        );
        assert!(
            paths.len() <= cases.len(),
            "{mode:?}: {} lines for {} requests:\n{text}",
            paths.len(),
            cases.len()
        );
        assert!(
            paths.len() >= served,
            "{mode:?}: {} lines for {served} served requests",
            paths.len()
        );
        for p in &paths {
            assert!(
                !p.starts_with("/forged"),
                "{mode:?}: a forged entry: {text}"
            );
        }
        // What was served is logged with the path as sent.
        for (i, (target, _)) in cases.iter().enumerate() {
            if statuses[i] != "200" {
                continue;
            }
            let full = String::from_utf8_lossy(target).into_owned();
            let sent = full.split('?').next().unwrap_or("").to_owned();
            let cut: String = sent.chars().take(8 * 1024).collect();
            assert!(
                paths
                    .iter()
                    .any(|p| *p == sent || *p == full || (sent.len() > 8 * 1024 && *p == cut)),
                "{mode:?}: {:?} not logged as sent: {:?}",
                sent.chars().take(60).collect::<String>(),
                paths
                    .iter()
                    .map(|p| p.chars().take(60).collect::<String>())
                    .collect::<Vec<_>>()
            );
        }
        assert!(
            paths.iter().all(|p| p.len() <= 8 * 1024),
            "{mode:?}: a path longer than the cut"
        );
        assert_eq!(log.dropped(), 0, "{mode:?}");
        eprintln!("{mode:?}: {served} served, {} lines", paths.len());
    }
}

// ---------------------------------------------------------------------------
// the cache's own response headers on a route without a cache
// ---------------------------------------------------------------------------

/// An upstream's purge, tag and private-tier headers are addressed to the
/// gateway's cache. On a route without a cache policy nothing is purged
/// and none of them reaches the client (tag names describe content).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_caches_response_headers_stop_at_the_gateway_on_a_route_without_a_cache() {
    for mode in modes() {
        let up = Rec::start(Arc::new(|_| {
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\
              X-Ployrix-Cache-Purge: *\r\n\
              X-Cache-Tags: post-1, user-7\r\n\
              X-Ployrix-Cache-Tags: home\r\n\
              X-Ployrix-Cache-Control: private, max-age=60\r\n\
              X-App: kept\r\n\r\nok"
                .to_vec()
        }))
        .await;
        let (_gw, addr) = start(mode, plain_doc(up.addr, json!({}))).await;
        for _ in 0..2 {
            let (code, head, body) = fetch(addr, "GET", "h.test", "/", "").await;
            assert_eq!((code, body.as_str()), (200, "ok"), "{mode:?}");
            let head = head.to_ascii_lowercase();
            for gone in [
                "x-ployrix-cache-purge",
                "x-cache-tags",
                "x-ployrix-cache-tags",
                "x-ployrix-cache-control",
            ] {
                assert!(!head.contains(gone), "{mode:?}: {gone} in {head}");
            }
            assert!(head.contains("x-app: kept"), "{mode:?}: {head}");
        }
    }
}

// ---------------------------------------------------------------------------
// rate-limit state across an apply
// ---------------------------------------------------------------------------

fn limited_doc(up: SocketAddr, extra: bool) -> Value {
    let mut routes = vec![json!(
        {"id": "limited", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
         "middlewares": {"rate_limit": {"average": 1, "burst": 2, "period_seconds": 600}},
         "action": {"type": "forward", "upstream": "u"}})];
    if extra {
        // What the Docker provider adds when another tenant's labelled
        // container starts: a route that has nothing to do with the first.
        routes.push(json!(
            {"id": "other", "tenant": "t2", "listeners": ["web"], "hosts": ["other.test"],
             "action": {"type": "respond", "status": 204}}));
    }
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}],
        "routes": routes
    })
}

/// a client that has used up its burst stays limited when a
/// configuration is applied that leaves its route as it was (the same
/// document again, or one that only adds another tenant's route, which is
/// what a Docker label change on another container produces).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spent_rate_limit_survives_an_apply_that_leaves_the_route_alone() {
    let mut reset = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let (gw, addr) = start(mode, limited_doc(up.addr, false)).await;
        let mut codes = Vec::new();
        for _ in 0..4 {
            codes.push(fetch(addr, "GET", "h.test", "/", "").await.0);
        }
        assert_eq!(codes, [200, 200, 429, 429], "{mode:?}: the limit works");
        gw.apply(config(limited_doc(up.addr, false)))
            .await
            .expect("apply");
        let same = fetch(addr, "GET", "h.test", "/", "").await.0;
        // Use the burst up again if it was handed back.
        for _ in 0..3 {
            let _ = fetch(addr, "GET", "h.test", "/", "").await;
        }
        gw.apply(config(limited_doc(up.addr, true)))
            .await
            .expect("apply");
        let other = fetch(addr, "GET", "h.test", "/", "").await.0;
        eprintln!(
            "{mode:?}: after the same document {same}, after another tenant's route was added {other}"
        );
        if same != 429 {
            reset.push(format!(
                "{mode:?}: after applying the same document the limited client got {same}"
            ));
        }
        if other != 429 {
            reset.push(format!("{mode:?}: after an apply that only added another tenant's route the limited client got {other}"));
        }
    }
    assert!(
        reset.is_empty(),
        "an apply handed a limited client a fresh burst:\n{}",
        reset.join("\n")
    );
}

// ---------------------------------------------------------------------------
// smuggling differential over the three HTTP/1 modes
// ---------------------------------------------------------------------------

/// Name, request bytes. Every case names its path `/c-<name>`; a request
/// hidden in a body names `/smuggled`.
fn corpus() -> Vec<(&'static str, Vec<u8>)> {
    let hidden = "GET /smuggled HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let c = |name: &'static str, method: &str, headers: &str, body: &str| {
        (
            name,
            format!("{method} /c-{name} HTTP/1.1\r\nHost: h.test\r\n{headers}\r\n{body}")
                .into_bytes(),
        )
    };
    let big_ext = format!("5;{}\r\nhello\r\n0\r\n\r\n", "x".repeat(20_000));
    let mut v = vec![
        c("control-cl", "POST", "Content-Length: 5\r\n", "hello"),
        c(
            "control-te",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "cl-te",
            "POST",
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "te-cl",
            "POST",
            "Transfer-Encoding: chunked\r\nContent-Length: 4\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "cl-te-get",
            "GET",
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "cl-dup-same",
            "POST",
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "cl-dup-differ",
            "POST",
            "Content-Length: 5\r\nContent-Length: 0\r\n",
            &format!("hello{hidden}"),
        ),
        c(
            "cl-dup-differ2",
            "POST",
            "Content-Length: 0\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c("cl-list-same", "POST", "Content-Length: 5, 5\r\n", "hello"),
        c(
            "cl-list-differ",
            "POST",
            "Content-Length: 5, 0\r\n",
            "hello",
        ),
        c("cl-plus", "POST", "Content-Length: +5\r\n", "hello"),
        c("cl-minus", "POST", "Content-Length: -5\r\n", "hello"),
        c("cl-hex", "POST", "Content-Length: 0x5\r\n", "hello"),
        c("cl-zeros", "POST", "Content-Length: 005\r\n", "hello"),
        c(
            "cl-space-inside",
            "POST",
            "Content-Length: 5 0\r\n",
            "hello",
        ),
        c("cl-empty", "POST", "Content-Length: \r\n", ""),
        c(
            "cl-huge",
            "POST",
            "Content-Length: 99999999999999999999999\r\n",
            "hello",
        ),
        c(
            "cl-space-before-colon",
            "POST",
            "Content-Length : 5\r\n",
            "hello",
        ),
        c(
            "te-space-before-colon",
            "POST",
            "Transfer-Encoding : chunked\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "te-chunked-identity",
            "POST",
            "Transfer-Encoding: chunked, identity\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "te-identity-chunked",
            "POST",
            "Transfer-Encoding: identity, chunked\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "te-identity",
            "POST",
            "Transfer-Encoding: identity\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "te-xchunked",
            "POST",
            "Transfer-Encoding: xchunked\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "te-tab",
            "POST",
            "Transfer-Encoding:\tchunked\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "te-trailing-space",
            "POST",
            "Transfer-Encoding: chunked \r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "te-upper",
            "POST",
            "Transfer-Encoding: CHUNKED\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "te-dup",
            "POST",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "te-dup-chunked",
            "POST",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "te-obs-fold",
            "POST",
            "Transfer-Encoding:\r\n chunked\r\n",
            &format!("0\r\n\r\n{hidden}"),
        ),
        c(
            "obs-fold",
            "POST",
            "X-A: a\r\n b\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "obs-fold-cl",
            "POST",
            "X-A: a\r\n Content-Length: 0\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "nul-in-value",
            "POST",
            "X-A: a\0b\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "cr-in-value",
            "POST",
            "X-A: a\rTransfer-Encoding: chunked\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "chunk-ext",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "5;ext=1\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "chunk-ext-quoted",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "5;a=\"\r\nxx\"\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "chunk-ext-big",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            &big_ext,
        ),
        c(
            "chunk-size-overflow",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            &format!("ffffffffffffffffff\r\nhello\r\n0\r\n\r\n{hidden}"),
        ),
        c(
            "chunk-size-wrap",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            &format!("10000000000000005\r\nhello\r\n0\r\n\r\n{hidden}"),
        ),
        c(
            "chunk-size-plus",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "+5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "chunk-size-0x",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "0x5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "chunk-size-space",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "5 \r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "chunk-bare-lf",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            &format!("5\nhello\n0\n\n{hidden}"),
        ),
        c(
            "chunk-no-crlf-after-data",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            &format!("5\r\nhelloXX0\r\n\r\n{hidden}"),
        ),
        c(
            "chunk-trailer",
            "POST",
            "Transfer-Encoding: chunked\r\n",
            "5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n",
        ),
        c("get-with-body", "GET", "Content-Length: 5\r\n", "hello"),
        c(
            "get-body-hides-request",
            "GET",
            &format!("Content-Length: {}\r\n", hidden.len()),
            hidden,
        ),
        c("head-with-body", "HEAD", "Content-Length: 5\r\n", "hello"),
        c(
            "get-chunked",
            "GET",
            "Transfer-Encoding: chunked\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "get-chunked-hides-request",
            "GET",
            "Transfer-Encoding: chunked\r\n",
            &format!("{:x}\r\n{hidden}\r\n0\r\n\r\n", hidden.len()),
        ),
        c(
            "get-chunked-not-chunks",
            "GET",
            "Transfer-Encoding: chunked\r\n",
            hidden,
        ),
        c(
            "te-cl-pipelined-after",
            "POST",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
            "5\r\nhello\r\n0\r\n\r\nGET /c-after-te-cl HTTP/1.1\r\nHost: h.test\r\n\r\n",
        ),
        c("post-no-length", "POST", "", ""),
        c(
            "expect-continue",
            "POST",
            "Expect: 100-continue\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "connection-names-cl",
            "POST",
            "Connection: content-length\r\nContent-Length: 5\r\n",
            "hello",
        ),
        c(
            "connection-names-te",
            "POST",
            "Connection: transfer-encoding\r\nTransfer-Encoding: chunked\r\n",
            "5\r\nhello\r\n0\r\n\r\n",
        ),
        c(
            "pipelined-pair",
            "GET",
            "",
            "GET /c-pipelined-second HTTP/1.1\r\nHost: h.test\r\n\r\n",
        ),
    ];
    // Shapes the helper above cannot spell.
    v.push((
        "bare-lf-head",
        b"POST /c-bare-lf-head HTTP/1.1\nHost: h.test\nContent-Length: 5\n\nhello".to_vec(),
    ));
    v.push((
        "bare-lf-one-header",
        b"POST /c-bare-lf-one-header HTTP/1.1\r\nHost: h.test\r\nX-A: a\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello".to_vec(),
    ));
    v.push((
        "bare-cr-line-end",
        b"POST /c-bare-cr-line-end HTTP/1.1\r\nHost: h.test\rContent-Length: 5\r\n\r\nhello"
            .to_vec(),
    ));
    v.push((
        "http10-te",
        format!("POST /c-http10-te HTTP/1.0\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}").into_bytes(),
    ));
    v.push((
        "http10-keepalive",
        b"GET /c-http10-keepalive HTTP/1.0\r\nHost: h.test\r\nConnection: keep-alive\r\n\r\nGET /c-http10-second HTTP/1.0\r\nHost: h.test\r\n\r\n".to_vec(),
    ));
    v.push((
        "space-in-method-line",
        b"GET  /c-space-in-method-line HTTP/1.1\r\nHost: h.test\r\n\r\n".to_vec(),
    ));
    v.push((
        "header-name-space",
        b"POST /c-header-name-space HTTP/1.1\r\nHost: h.test\r\n Content-Length: 5\r\n\r\nhello"
            .to_vec(),
    ));
    v.push((
        "absolute-form-other-host",
        b"GET http://other.invalid/c-absolute-form-other-host HTTP/1.1\r\nHost: h.test\r\n\r\n"
            .to_vec(),
    ));
    v
}

/// What an upstream request comes down to for comparison: line, framing
/// headers, body.
fn shape(s: &Seen) -> String {
    format!(
        "{} cl={} te={} body={:?}{}",
        s.line(),
        s.header("content-length").unwrap_or_else(|| "-".into()),
        s.header("transfer-encoding").unwrap_or_else(|| "-".into()),
        String::from_utf8_lossy(&s.body),
        if s.complete { "" } else { " CUT-OFF" }
    )
}

fn statuses(resp: &str) -> Vec<String> {
    // The upstream's bodies are `ok`; the gateway's pages do not hold a
    // status line. Each answer starts one.
    resp.match_indices("HTTP/1.")
        .filter_map(|(i, _)| resp.get(i + 9..i + 12).map(str::to_owned))
        .filter(|c| c.bytes().all(|b| b.is_ascii_digit()))
        .collect()
}

async fn run_corpus(mode: Mode) -> Vec<(&'static str, Vec<String>, Vec<String>, usize)> {
    let up = Rec::start(ok_answer()).await;
    let (_gw, addr) = start(mode, plain_doc(up.addr, json!({}))).await;
    // A kept upstream connection first.
    let _ = fetch(addr, "GET", "h.test", "/warm", "").await;
    let _ = fetch(addr, "GET", "h.test", "/warm", "").await;
    up.take();
    let mut answers = Vec::new();
    for (name, bytes) in corpus() {
        let resp = once(addr, &bytes, Duration::from_millis(300)).await;
        let stray = std::mem::take(&mut *up.stray.lock().expect("lock")).len();
        answers.push((name, statuses(&resp), stray));
    }
    // A request cut off inside its body is recorded when its connection
    // ends, which may be after the next case: requests are told apart by
    // the case name in their path, not by when they were seen.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let seen = up.take();
    let names: Vec<&str> = answers.iter().map(|a| a.0).collect();
    let owner = |target: &str| -> Option<&str> {
        let rest = target.strip_prefix("/c-")?;
        names
            .iter()
            .copied()
            .filter(|n| rest == *n || rest.starts_with(&format!("{n}?")))
            .max_by_key(|n| n.len())
    };
    let mut out = Vec::new();
    for (name, status, stray) in answers {
        let mine: Vec<String> = seen
            .iter()
            .filter(|s| owner(s.target()) == Some(name))
            .map(shape)
            .collect();
        out.push((name, status, mine, stray));
    }
    // Everything that carries no case name: pipelined seconds and anything
    // that was hidden in a body.
    let other: Vec<String> = seen
        .iter()
        .filter(|s| owner(s.target()).is_none())
        .map(shape)
        .collect();
    out.push(("(requests without a case name)", Vec::new(), other, 0));
    out
}

/// every ambiguous request gets the same status and leaves the same
/// requests at the upstream in every HTTP/1 mode, a request hidden in a
/// body never arrives as a request of its own, and what is forwarded
/// carries one framing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ambiguous_requests_are_read_alike_in_every_mode_and_never_split() {
    let mut runs = Vec::new();
    for mode in modes() {
        runs.push((mode, run_corpus(mode).await));
    }
    let mut problems = Vec::new();
    for (mode, run) in &runs {
        for (name, status, seen, stray) in run {
            eprintln!("{mode:?} {name}: client {status:?}; upstream {seen:?}; torn {stray}");
            for s in seen {
                if s.contains("/smuggled") && !s.contains("body=") {
                    problems.push(format!("{mode:?} {name}: {s}"));
                }
                if s.starts_with("GET /smuggled") || s.starts_with("POST /smuggled") {
                    problems.push(format!(
                        "{mode:?} {name}: a hidden request arrived on its own: {s}"
                    ));
                }
                let both = !s.contains(" cl=- ") && !s.contains(" te=- ");
                if both {
                    problems.push(format!("{mode:?} {name}: forwarded with two framings: {s}"));
                }
            }
            if *stray > 0 {
                problems.push(format!(
                    "{mode:?} {name}: bytes outside a request reached the upstream"
                ));
            }
            // A refused request leaves nothing upstream, and one answer.
            if status.first().is_some_and(|c| c == "400")
                && seen.iter().any(|s| !s.ends_with(" CUT-OFF"))
            {
                problems.push(format!(
                    "{mode:?} {name}: refused with 400, yet upstream saw a whole request: {seen:?}"
                ));
            }
            // A body the client never finished is not finished for it.
            if status.is_empty()
                && seen.iter().any(|s| !s.ends_with(" CUT-OFF"))
                && name.starts_with("chunk-")
            {
                problems.push(format!(
                    "{mode:?} {name}: no answer, yet upstream saw a whole request: {seen:?}"
                ));
            }
        }
    }
    if let Some((first_mode, first)) = runs.first() {
        for (mode, run) in runs.iter().skip(1) {
            for (a, b) in first.iter().zip(run) {
                if a.1 != b.1 {
                    problems.push(format!(
                        "{}: status differs: {first_mode:?} {:?}, {mode:?} {:?}",
                        a.0, a.1, b.1
                    ));
                }
                if a.2 != b.2 {
                    problems.push(format!(
                        "{}: upstream differs: {first_mode:?} {:?}, {mode:?} {:?}",
                        a.0, a.2, b.2
                    ));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// the HTTP/2 side for comparison: a `content-length` that is not
/// one plain number, or that the DATA does not match, never reaches the
/// upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_a_bad_content_length_does_not_reach_the_upstream() {
    let up = Rec::start(ok_answer()).await;
    let (_gw, addr) = start(Mode::Env, plain_doc(up.addr, json!({}))).await;
    let mut problems = Vec::new();
    for method in ["GET", "POST"] {
        for (cl, body) in [
            ("5x", &b""[..]),
            ("5, 46", b""),
            ("-5", b""),
            ("0x10", b""),
            ("5x", b"hello"),
            ("3", b"hello"),
            ("50", b"hello"),
        ] {
            let r = h2(
                addr,
                method,
                "http://h.test/h2-length",
                &[("content-length", cl)],
                body,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(40)).await;
            let seen = up.take();
            eprintln!(
                "HTTP/2 {method} `content-length: {cl}` with {} bytes -> {:?}; upstream {:?}",
                body.len(),
                r.as_ref().map(|x| x.0),
                seen.iter().map(shape).collect::<Vec<_>>()
            );
            for s in seen {
                // A request the gateway had begun to pass on when the
                // client's stream turned out wrong arrives cut off: its
                // head, and fewer bytes than the head declares, never
                // more. The upstream reads that as an unfinished request.
                let declared = s.header("content-length").map(|v| v.parse::<usize>().ok());
                let bad = match declared {
                    Some(Some(n)) if s.complete => n != s.body.len(),
                    Some(Some(n)) => s.body.len() > n,
                    Some(None) => true,
                    None => false,
                };
                if bad || (s.complete && s.body.len() != body.len()) {
                    problems.push(format!(
                        "HTTP/2 {method} `content-length: {cl}` with {} bytes: upstream got {}",
                        body.len(),
                        shape(&s)
                    ));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// ---------------------------------------------------------------------------
// HTTP/3: and over QUIC
// ---------------------------------------------------------------------------

#[cfg(feature = "http3")]
mod h3_checks {
    use super::*;
    use bytes::{Buf, BytesMut};

    type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

    async fn h3_client(addr: SocketAddr, cert: &TestCert, sni: &str) -> Sender {
        let mut store = rustls::RootCertStore::empty();
        store.add(cert.der.clone()).expect("root");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(store)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
        let mut endpoint =
            quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("udp");
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
        let conn = endpoint
            .connect(addr, sni)
            .expect("connect")
            .await
            .expect("QUIC handshake");
        let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .expect("h3 client");
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            drop(endpoint);
        });
        send
    }

    /// One request; `Err` with the reason when a step failed.
    async fn h3_request(
        send: &mut Sender,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<(StatusCode, Bytes), String> {
        let mut b = http::Request::builder().method(method).uri(url);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let req = b.body(()).map_err(|e| format!("request: {e}"))?;
        let work = async {
            let mut stream = send
                .send_request(req)
                .await
                .map_err(|e| format!("send: {e}"))?;
            // Told that the rest is not needed, a client goes on to the
            // answer (RFC 9114 section 4.1.1).
            let mut needed = true;
            if let Some(b) = body {
                match stream.send_data(Bytes::copy_from_slice(b)).await {
                    Err(e) if e.is_h3_no_error() => needed = false,
                    r => r.map_err(|e| format!("data: {e}"))?,
                }
            }
            if needed {
                match stream.finish().await {
                    Err(e) if e.is_h3_no_error() => {}
                    r => r.map_err(|e| format!("finish: {e}"))?,
                }
            }
            let resp = stream
                .recv_response()
                .await
                .map_err(|e| format!("response: {e}"))?;
            let mut out = BytesMut::new();
            while let Some(mut chunk) =
                stream.recv_data().await.map_err(|e| format!("body: {e}"))?
            {
                out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok::<_, String>((resp.status(), out.freeze()))
        };
        tokio::time::timeout(Duration::from_secs(5), work)
            .await
            .map_err(|_| "timeout".to_owned())?
    }

    async fn secure(
        routes: Value,
        upstream: Option<SocketAddr>,
    ) -> (Arc<Gateway>, SocketAddr, TempDir, TestCert) {
        let dir = TempDir::new("check-h3");
        let cert = self_signed(dir.path(), "site", &["h.test"]);
        let mut doc = json!({
            "version": 1,
            "listeners": [{"name": "secure", "address": "127.0.0.1:0", "protocol": "https", "http3": {}}],
            "certificates": [{"name": "site", "hosts": ["h.test"],
                              "cert_path": cert.cert_path, "key_path": cert.key_path}],
            "routes": routes
        });
        if let Some(up) = upstream {
            doc["upstreams"] =
                json!([{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}]);
        }
        let mut doc_routes = doc["routes"].take();
        for r in doc_routes.as_array_mut().expect("routes") {
            r["listeners"] = json!(["secure"]);
        }
        doc["routes"] = doc_routes;
        let gw = Gateway::new(None);
        gw.apply(config(doc)).await.expect("apply");
        let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
        (gw, udp, dir, cert)
    }

    /// an HTTP/3 request whose `content-length` disagrees with its
    /// DATA never becomes two requests upstream, and what is forwarded has
    /// the declared length or nothing is forwarded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_http3_body_that_disagrees_with_its_length_is_one_request_at_most() {
        let up = Rec::start(ok_answer()).await;
        let routes = json!([{"id": "r", "tenant": "t", "hosts": ["h.test"],
                             "action": {"type": "forward", "upstream": "u"}}]);
        let (_gw, udp, _dir, cert) = secure(routes, Some(up.addr)).await;
        let hidden = b"GET /smuggled HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let mut longer = b"hello".to_vec();
        longer.extend_from_slice(hidden);
        let mut problems = Vec::new();
        for (name, cl, body) in [
            ("longer-than-declared", "5", &longer[..]),
            ("declared-zero", "0", &hidden[..]),
            ("shorter-than-declared", "500", &b"hello"[..]),
            ("not-a-number", "5x", &b"hello"[..]),
            ("two-values", "5, 46", &longer[..]),
        ] {
            for method in ["POST", "GET"] {
                let mut c = h3_client(udp, &cert, "h.test").await;
                let r = h3_request(
                    &mut c,
                    method,
                    &format!("https://h.test/d9-{name}"),
                    &[("content-length", cl)],
                    Some(body),
                )
                .await;
                // Whatever was pooled gets a moment to be read as a request.
                let after = h3_request(&mut c, "GET", "https://h.test/after", &[], None).await;
                tokio::time::sleep(Duration::from_millis(150)).await;
                let seen = up.take();
                let stray = std::mem::take(&mut *up.stray.lock().expect("lock"));
                let shapes: Vec<String> = seen.iter().map(shape).collect();
                eprintln!(
                    "{method} {name} (content-length: {cl}, {} bytes of DATA) -> {:?}; after -> {:?}; upstream {shapes:?}; torn {}",
                    body.len(),
                    r.as_ref().map(|x| x.0),
                    after.as_ref().map(|x| x.0),
                    stray.len()
                );
                for s in &seen {
                    if s.target().contains("/smuggled") {
                        problems.push(format!(
                            "{method} {name}: a hidden request arrived on its own: {}",
                            shape(s)
                        ));
                    }
                    if s.header("content-length").is_some()
                        && s.header("transfer-encoding").is_some()
                    {
                        problems.push(format!("{method} {name}: two framings: {}", shape(s)));
                    }
                }
                if seen
                    .iter()
                    .filter(|s| !s.target().contains("/after"))
                    .count()
                    > 1
                {
                    problems.push(format!(
                        "{method} {name}: more than one request upstream: {shapes:?}"
                    ));
                }
                if !stray.is_empty() {
                    problems.push(format!(
                        "{method} {name}: bytes outside a request reached the upstream: {:?}",
                        stray
                            .iter()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                            .collect::<Vec<_>>()
                    ));
                }
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// connection-specific headers of an HTTP/3 request do not reach
    /// the upstream as framing or connection control.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn connection_headers_of_an_http3_request_do_not_reach_the_upstream() {
        let up = Rec::start(ok_answer()).await;
        let routes = json!([{"id": "r", "tenant": "t", "hosts": ["h.test"],
                             "action": {"type": "forward", "upstream": "u"}}]);
        let (_gw, udp, _dir, cert) = secure(routes, Some(up.addr)).await;
        let mut problems = Vec::new();
        for (name, headers, body) in [
            (
                "te-chunked",
                vec![("transfer-encoding", "chunked")],
                Some(&b"0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: h.test\r\n\r\n"[..]),
            ),
            (
                "te-chunked-and-cl",
                vec![("transfer-encoding", "chunked"), ("content-length", "5")],
                Some(&b"hello"[..]),
            ),
            ("connection-close", vec![("connection", "close")], None),
            (
                "connection-names",
                vec![("connection", "x-secret, host"), ("x-secret", "1")],
                None,
            ),
            (
                "keep-alive",
                vec![
                    ("keep-alive", "timeout=5"),
                    ("proxy-connection", "keep-alive"),
                ],
                None,
            ),
            (
                "upgrade",
                vec![("connection", "upgrade"), ("upgrade", "websocket")],
                None,
            ),
            ("te-gzip", vec![("te", "gzip")], None),
            ("host-differs", vec![("host", "other.test")], None),
        ] {
            let mut c = h3_client(udp, &cert, "h.test").await;
            let r = h3_request(
                &mut c,
                "POST",
                &format!("https://h.test/h-{name}"),
                &headers,
                body,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let seen = up.take();
            let stray = std::mem::take(&mut *up.stray.lock().expect("lock"));
            eprintln!(
                "headers {name} -> {:?}; upstream heads {:?}; torn {}",
                r.as_ref().map(|x| x.0).map_err(Clone::clone),
                seen.iter().map(|s| s.head.clone()).collect::<Vec<_>>(),
                stray.len()
            );
            if seen.len() > 1 || !stray.is_empty() {
                problems.push(format!(
                    "{name}: {} requests and {} torn pieces upstream",
                    seen.len(),
                    stray.len()
                ));
            }
            for s in &seen {
                if s.target().contains("/smuggled") {
                    problems.push(format!("{name}: a hidden request arrived on its own"));
                }
                if s.header("content-length").is_some() && s.header("transfer-encoding").is_some() {
                    problems.push(format!("{name}: two framings: {}", shape(s)));
                }
                for h in ["keep-alive", "proxy-connection", "upgrade", "te"] {
                    if let Some(v) = s.header(h) {
                        problems.push(format!("{name}: `{h}: {v}` forwarded"));
                    }
                }
                if s.header("connection").is_some_and(|v| {
                    let v = v.to_ascii_lowercase();
                    v.contains("x-secret") || v.contains("upgrade") || v.contains("host")
                }) {
                    problems.push(format!(
                        "{name}: the client's `connection` forwarded: {:?}",
                        s.header("connection")
                    ));
                }
                if s.header("host").is_some_and(|v| v != "h.test") {
                    problems.push(format!("{name}: host {:?} forwarded", s.header("host")));
                }
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// the hosting and plain-forward set-ups.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http3_a_guarded_prefix_is_not_reached_by_another_spelling() {
        let mut problems = Vec::new();
        // Hosting.
        let (_d, root) = site_dir();
        let action = json!({"type": "static", "root": root});
        let (_gw, udp, _dir, cert) = secure(split_routes(action.clone(), action), None).await;
        let mut c = h3_client(udp, &cert, "h.test").await;
        let r = h3_request(
            &mut c,
            "GET",
            "https://h.test/private/secret.txt",
            &[],
            None,
        )
        .await;
        assert_eq!(r.as_ref().map(|x| x.0), Ok(StatusCode::UNAUTHORIZED));
        for v in VARIANTS {
            let mut c = h3_client(udp, &cert, "h.test").await;
            match h3_request(&mut c, "GET", &format!("https://h.test{v}"), &[], None).await {
                Ok((code, body)) => {
                    eprintln!("hosting HTTP/3 {v} -> {code}");
                    if String::from_utf8_lossy(&body).contains("SECRET") {
                        problems.push(format!(
                            "hosting HTTP/3 GET {v} -> {code} with the guarded content"
                        ));
                    }
                }
                Err(e) => eprintln!("hosting HTTP/3 {v} -> not answered ({e})"),
            }
        }
        // Plain forward.
        let up = Rec::start(ok_answer()).await;
        let fwd = json!({"type": "forward", "upstream": "u"});
        let (_gw, udp, _dir, cert) = secure(split_routes(fwd.clone(), fwd), Some(up.addr)).await;
        for v in VARIANTS {
            let mut c = h3_client(udp, &cert, "h.test").await;
            let r = h3_request(&mut c, "GET", &format!("https://h.test{v}"), &[], None).await;
            let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
            eprintln!(
                "forward HTTP/3 {v} -> {:?}; upstream saw {got:?}",
                r.as_ref().map(|x| x.0)
            );
            for t in got {
                if guarded(&t) {
                    problems.push(format!(
                        "forward HTTP/3 GET {v}: upstream received {t:?} without the credential"
                    ));
                }
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// CONNECT is refused and reaches no upstream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http3_connect_is_refused_and_reaches_no_upstream() {
        let up = Rec::start(ok_answer()).await;
        let routes = json!([{"id": "r", "tenant": "t", "hosts": ["h.test"],
                             "action": {"type": "forward", "upstream": "u"}}]);
        let (_gw, udp, _dir, cert) = secure(routes, Some(up.addr)).await;
        let mut c = h3_client(udp, &cert, "h.test").await;
        let r = h3_request(&mut c, "CONNECT", "h.test:443", &[], None).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let seen: Vec<String> = up.take().iter().map(|s| s.line().to_owned()).collect();
        eprintln!("HTTP/3 CONNECT h.test:443 -> {r:?}; upstream saw {seen:?}");
        let mut c = h3_client(udp, &cert, "h.test").await;
        let t = h3_request(&mut c, "TRACE", "https://h.test/t3", &[], None).await;
        eprintln!(
            "HTTP/3 TRACE -> {:?}; upstream saw {}",
            t.as_ref().map(|x| x.0),
            up.take().len()
        );
        assert!(
            !matches!(&r, Ok((code, _)) if code.is_success()) && seen.is_empty(),
            "HTTP/3 CONNECT h.test:443 -> {r:?}; upstream received {seen:?}"
        );
    }

    const BAD_LENGTHS: &[&str] = &[
        "5x",
        "5, 46",
        "5, 5",
        "+5",
        "-5",
        "0x10",
        "5 5",
        " 5",
        "",
        "99999999999999999999999",
    ];

    /// a `content-length` that is not one plain number never reaches
    /// an HTTP/1.1 upstream (RFC 9112 section 6.3: a proxy refuses it), and
    /// one that disagrees with the DATA received makes the request
    /// malformed (RFC 9114 section 4.1.2), not a shortened success.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http3_content_length_is_validated_before_forwarding() {
        let up = Rec::start(ok_answer()).await;
        let routes = json!([{"id": "r", "tenant": "t", "hosts": ["h.test"],
                             "action": {"type": "forward", "upstream": "u"}}]);
        let (_gw, udp, _dir, cert) = secure(routes, Some(up.addr)).await;
        let mut problems = Vec::new();
        for method in ["GET", "HEAD", "DELETE", "POST"] {
            for (i, cl) in BAD_LENGTHS.iter().enumerate() {
                for body in [None, Some(&b"hello"[..])] {
                    let mut c = h3_client(udp, &cert, "h.test").await;
                    let r = h3_request(
                        &mut c,
                        method,
                        &format!("https://h.test/bad-{i}"),
                        &[("content-length", cl)],
                        body,
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    for s in up.take() {
                        if let Some(v) = s.header("content-length")
                            && (v.is_empty()
                                || !v.bytes().all(|b| b.is_ascii_digit())
                                || v.len() > 19)
                        {
                            problems.push(format!(
                                "HTTP/3 {method} with `content-length: {cl}` and {} -> {:?}; the upstream was sent `content-length: {v}` (request body it got: {} bytes)",
                                if body.is_some() { "5 bytes of DATA" } else { "no DATA" },
                                r.as_ref().map(|x| x.0).map_err(Clone::clone),
                                s.body.len()
                            ));
                        }
                    }
                }
            }
        }
        // A valid number that the DATA does not match.
        for (cl, data) in [
            ("5", &b"hello and forty bytes more than declared....."[..]),
            ("0", &b"data"[..]),
        ] {
            let mut c = h3_client(udp, &cert, "h.test").await;
            let r = h3_request(
                &mut c,
                "POST",
                "https://h.test/mismatch",
                &[("content-length", cl)],
                Some(data),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(60)).await;
            let seen = up.take();
            if matches!(&r, Ok((code, _)) if code.is_success()) {
                problems.push(format!(
                    "HTTP/3 POST `content-length: {cl}` with {} bytes of DATA -> {:?}; forwarded as {:?}",
                    data.len(),
                    r.as_ref().map(|x| x.0).map_err(Clone::clone),
                    seen.iter().map(shape).collect::<Vec<_>>()
                ));
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// Reads the number at the start of a `Content-Length` value and
    /// ignores what follows, as `atoi`/`strtol`-style parsers do; answers
    /// as soon as the head is in and then discards the declared body from
    /// the connection, as servers do for a handler that never reads it.
    /// `/private/...` answers with the guarded content.
    async fn lenient_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>, Arc<AtomicUsize>) {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let lines = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(AtomicUsize::new(0));
        let (ls, cs) = (lines.clone(), conns.clone());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                cs.fetch_add(1, Ordering::SeqCst);
                let lines = ls.clone();
                tokio::spawn(async move {
                    let mut pending: Vec<u8> = Vec::new();
                    loop {
                        let end = loop {
                            if let Some(p) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                                break p + 4;
                            }
                            if !fill(&mut s, &mut pending).await {
                                return;
                            }
                        };
                        let head = String::from_utf8_lossy(&pending[..end]).into_owned();
                        pending.drain(..end);
                        let line = head.lines().next().unwrap_or("").to_owned();
                        let authorized = head.to_ascii_lowercase().contains("\r\nauthorization:");
                        lines.lock().expect("lock").push(format!(
                            "{line} (head {end} bytes, credential: {authorized})"
                        ));
                        let n: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length").then(|| {
                                    v.trim()
                                        .chars()
                                        .take_while(char::is_ascii_digit)
                                        .collect::<String>()
                                })
                            })
                            .and_then(|d| d.parse().ok())
                            .unwrap_or(0);
                        let body: &[u8] = if line.contains(" /private/") {
                            b"GUARDED-CONTENT"
                        } else {
                            b"ok"
                        };
                        let out =
                            format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                        if s.write_all(out.as_bytes()).await.is_err()
                            || s.write_all(body).await.is_err()
                        {
                            return;
                        }
                        while pending.len() < n {
                            if !fill(&mut s, &mut pending).await {
                                return;
                            }
                        }
                        pending.drain(..n);
                    }
                });
            }
        });
        (addr, lines, conns)
    }

    /// what the unvalidated length is worth against an upstream that
    /// reads `content-length: <n>x` as n: the bytes of the next request on
    /// the kept upstream connection are taken as this request's body, so a
    /// request placed in the next request's body is served by the upstream
    /// without having passed the gateway's route guard.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http3_a_bad_content_length_cannot_desync_a_lenient_upstream() {
        let (up, lines, conns) = lenient_upstream().await;
        let fwd = json!({"type": "forward", "upstream": "u"});
        let (_gw, udp, _dir, cert) = secure(split_routes(fwd.clone(), fwd), Some(up)).await;
        let mut c = h3_client(udp, &cert, "h.test").await;
        // The guard works.
        let r = h3_request(&mut c, "GET", "https://h.test/private/secret", &[], None).await;
        assert_eq!(r.as_ref().map(|x| x.0), Ok(StatusCode::UNAUTHORIZED));
        let hidden = b"GET /private/secret HTTP/1.1\r\nHost: h.test\r\n\r\n";
        // The carrier states its true length, so that its body goes
        // upstream as it is and not in chunks.
        let len = hidden.len().to_string();
        let carrier: &[(&str, &str)] = &[("content-length", &len)];
        let mut got = Vec::new();
        for attempt in 0..3 {
            // The attacker learns how long the head of its own carrier
            // request is once the gateway has rewritten it (here from the
            // upstream's record; an echoing TRACE or trying lengths gives
            // the same).
            lines.lock().expect("lock").clear();
            let r = h3_request(
                &mut c,
                "POST",
                "https://h.test/carrier",
                carrier,
                Some(hidden),
            )
            .await;
            assert_eq!(r.as_ref().map(|x| x.0), Ok(StatusCode::OK));
            let probe = lines.lock().expect("lock").clone();
            let head_len: usize = probe
                .iter()
                .find(|l| l.starts_with("POST /carrier"))
                .and_then(|l| l.split("(head ").nth(1)?.split(' ').next()?.parse().ok())
                .expect("carrier head length");
            lines.lock().expect("lock").clear();
            let bad = format!("{head_len}x");
            let first = h3_request(
                &mut c,
                "GET",
                "https://h.test/open",
                &[("content-length", &bad)],
                None,
            )
            .await;
            let second = h3_request(
                &mut c,
                "POST",
                "https://h.test/carrier",
                carrier,
                Some(hidden),
            )
            .await;
            let seen = lines.lock().expect("lock").clone();
            eprintln!(
                "desync attempt {attempt}: GET /open `content-length: {bad}` -> {:?}; POST /carrier -> {:?}; upstream connections {}; upstream saw {seen:?}",
                first.as_ref().map(|x| x.0),
                second
                    .as_ref()
                    .map(|x| (x.0, String::from_utf8_lossy(&x.1).into_owned())),
                conns.load(Ordering::SeqCst)
            );
            if let Ok((code, body)) = &second
                && body.as_ref() == b"GUARDED-CONTENT"
            {
                got.push(format!(
                    "attempt {attempt}: HTTP/3 `GET /open` with `content-length: {bad}`, then `POST /carrier` whose body is `GET /private/secret ...` -> {code} {:?}; upstream saw {seen:?}",
                    String::from_utf8_lossy(body)
                ));
            } else if seen
                .iter()
                .any(|l| l.starts_with("GET /private/secret") && l.contains("credential: false"))
            {
                got.push(format!(
                    "attempt {attempt}: the upstream served the hidden request: {seen:?}"
                ));
            }
        }
        assert!(
            got.is_empty(),
            "the guarded path was served to a request the gateway never routed:\n{}",
            got.join("\n")
        );
    }
}
