//! Further spellings of a path, a method, a length and a target name
//! tried against route matching, the CONNECT/TRACE refusal, request
//! lengths and the resolver rule. Each test asserts the secure behaviour,
//! on loopback listeners with synthetic upstreams only.
//!
//! The helpers down to `h2` are the ones of `request_reading.rs`.
#![cfg(all(feature = "cache", feature = "hosting"))]
#![allow(dead_code, unused_imports)]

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
// Validator's own checks
// ---------------------------------------------------------------------------

/// One slash per separator, no `;params`: the reading the fix adopts.
fn merged(target: &str) -> String {
    let path = target.split('?').next().unwrap_or(target);
    let mut out = String::new();
    for seg in path.split('/') {
        let name = seg.split(';').next().unwrap_or(seg);
        if !name.is_empty() {
            out.push('/');
            out.push_str(name);
        }
    }
    if out.is_empty() { "/".into() } else { out }
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(&format!("{prefix}/"))
}

/// A PHP front controller (Laravel, Symfony; the reading the gateway's own
/// `login_guard::front_routed` has): `/index.php/x` is `/x`.
fn front_controller(target: &str) -> String {
    let p = merged(target);
    match p.strip_prefix("/index.php") {
        Some(rest) if rest.starts_with('/') => rest.to_owned(),
        _ => p,
    }
}

/// An application that parses the request target as a URL reference
/// (`new URL(req.url, base)` in Node, Deno, Bun and edge runtimes): a
/// target that starts with `//` is `//authority/path`.
fn url_reference(target: &str) -> String {
    let path = target.split('?').next().unwrap_or(target);
    match path.strip_prefix("//") {
        Some(rest) => rest
            .find('/')
            .map_or("/".to_owned(), |i| rest[i..].to_owned()),
        None => path.to_owned(),
    }
}

const NO_AUTH: &str = "";

fn guard_and_root(up: SocketAddr, private: Value, root: Value) -> Value {
    let hash = bcrypt::hash("right", 4).expect("hash");
    let mut private = private;
    private["id"] = json!("private");
    private["tenant"] = json!("t");
    private["listeners"] = json!(["web"]);
    private["middlewares"] = json!({"basic_auth": [{"username": "ops", "hash": hash}]});
    let mut root = root;
    root["id"] = json!("root");
    root["tenant"] = json!("t");
    root["listeners"] = json!(["web"]);
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}],
        "routes": [private, root]
    })
}

fn fwd() -> Value {
    json!({"type": "forward", "upstream": "u"})
}

/// Sends `targets` without a credential over HTTP/1.1 (raw) and HTTP/2 and
/// returns (protocol, target, status line, what the upstream received).
async fn probe(
    addr: SocketAddr,
    up: &Rec,
    method: &str,
    targets: &[String],
) -> Vec<(String, String, String, Vec<String>)> {
    up.take();
    let mut out = Vec::new();
    for v in targets {
        let resp = once(
            addr,
            format!("{method} {v} HTTP/1.1\r\nHost: h.test\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
            Duration::from_millis(200),
        )
        .await;
        let status = resp.lines().next().unwrap_or("").to_owned();
        let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
        out.push(("HTTP/1.1".to_owned(), v.clone(), status, got));
    }
    for v in targets {
        let uri = if v.starts_with("http://") {
            v.clone()
        } else {
            format!("http://h.test{v}")
        };
        if let Ok((code, _)) = h2(addr, method, &uri, &[], b"").await {
            let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
            out.push(("HTTP/2".to_owned(), v.clone(), code.to_string(), got));
        }
    }
    out
}

fn spellings() -> Vec<String> {
    let long = format!("{}/private/secret.txt", "/;".repeat(1500));
    let mut v: Vec<String> = [
        "/private;",
        "/private;/secret.txt",
        "/private;a;b/secret.txt",
        "/;;/private/secret.txt",
        "/;/;/private/secret.txt",
        "//;//private/secret.txt",
        "/;a=b;c=d//;e/private;f/secret.txt",
        "/;/private",
        "/;x/private/",
        "////private////secret.txt",
        "/private/;/secret.txt",
        "/%3b/private/secret.txt",
        "/%3B/private/secret.txt",
        "/private%3bx/secret.txt",
        "/;%2f/private/secret.txt",
        "/private?/x",
        "/?/private/secret.txt",
        "//private?x=//",
        "/x?y#/private/secret.txt",
        "http://h.test//private/secret.txt",
        "http://h.test/;x/private/secret.txt",
        "http://H.TEST//private/secret.txt",
        "//private/secret.txt?a=b",
        "/;x//private;y//secret.txt;z",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    v.push(long);
    v
}

/// A: prefix route with a guard, the generic reading (slashes merged,
/// parameters dropped). No spelling reaches the upstream under `/private`
/// without the credential, in any HTTP/1 mode or over HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_further_spelling_passes_a_guarded_prefix() {
    let mut reached = Vec::new();
    let mut by_mode: Vec<Vec<(String, String, String)>> = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "path_prefix": "/private", "action": fwd()}),
            json!({"hosts": ["h.test"], "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        let (code, _, _) = fetch(addr, "GET", "h.test", "/private/secret.txt", NO_AUTH).await;
        assert_eq!(code, 401, "{mode:?}");
        let mut row = Vec::new();
        for (proto, v, status, got) in probe(addr, &up, "GET", &spellings()).await {
            let short: String = v.chars().take(60).collect();
            eprintln!(
                "A1 {mode:?} {proto} {short} -> {status}; upstream saw {} request(s) {:?}",
                got.len(),
                got.iter()
                    .map(|t| t.chars().take(60).collect::<String>())
                    .collect::<Vec<_>>()
            );
            for t in &got {
                if under(&merged(t), "/private") {
                    reached.push(format!(
                        "{mode:?} {proto} {short} -> {status}; upstream got {t:?}"
                    ));
                }
            }
            let code = status
                .split(' ')
                .find(|w| w.len() == 3 && w.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or("")
                .to_owned();
            row.push((proto, short, code));
        }
        by_mode.push(row);
    }
    assert!(
        reached.is_empty(),
        "passed the guard:\n{}",
        reached.join("\n")
    );
    // C: every HTTP/1 mode answers every spelling alike.
    for row in &by_mode[1..] {
        assert_eq!(row, &by_mode[0], "the modes disagree");
    }
}

/// A: the same with an exact-path guard, a guard on a wildcard host, and a
/// guard that lists methods and a header (requests that meet them).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_wildcard_method_and_header_guards_hold() {
    let mut reached = Vec::new();
    for mode in modes() {
        // Exact path.
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "path_prefix": "/private", "path_exact": true, "action": fwd()}),
            json!({"hosts": ["h.test"], "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        let exact: Vec<String> = [
            "/private",
            "//private",
            "/private;x",
            "/;a/private",
            "/;a//private;b",
            "//private?x",
            "/private;",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for (proto, v, status, got) in probe(addr, &up, "GET", &exact).await {
            eprintln!("A2 exact {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in &got {
                if merged(t) == "/private" {
                    reached.push(format!(
                        "exact {mode:?} {proto} {v} -> {status}; upstream got {t:?}"
                    ));
                }
            }
        }
        // What an exact route does not take, recorded: `/private/` and
        // `/private/x` are other paths by the route's own definition.
        for (proto, v, status, got) in probe(
            addr,
            &up,
            "GET",
            &["/private/".to_owned(), "//private//".to_owned()],
        )
        .await
        {
            eprintln!(
                "A2 exact (recorded, by definition another path) {mode:?} {proto} {v} -> {status}; upstream saw {got:?}"
            );
        }
        drop(_gw);

        // Wildcard host guard, any-host open route.
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["*.h.test"], "path_prefix": "/private", "action": fwd()}),
            json!({"hosts": ["*"], "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        for host in ["a.h.test", "A.H.Test", "a.h.test.", "a.h.test:80"] {
            for v in ["/private/x", "//private/x", "/;p/private/x"] {
                let resp = once(
                    addr,
                    format!("GET {v} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
                    Duration::from_millis(200),
                )
                .await;
                let status = resp.lines().next().unwrap_or("").to_owned();
                let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
                eprintln!("A2 wildcard {mode:?} Host {host} {v} -> {status}; upstream saw {got:?}");
                if !got.is_empty() {
                    reached.push(format!(
                        "wildcard {mode:?} Host {host} {v} -> {status}; upstream got {got:?}"
                    ));
                }
            }
        }
        drop(_gw);

        // Methods and a header condition on the guarded route.
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "path_prefix": "/private", "methods": ["GET", "POST"],
                   "headers": [{"name": "x-app", "value": "1"}], "action": fwd()}),
            json!({"hosts": ["h.test"], "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        for m in ["GET", "POST"] {
            for v in ["/private/x", "//private/x", "/;p/private/x", "/private;q/x"] {
                let resp = once(
                    addr,
                    format!(
                        "{m} {v} HTTP/1.1\r\nHost: h.test\r\nX-App: 1\r\nContent-Length: 0\r\n\r\n"
                    )
                    .as_bytes(),
                    Duration::from_millis(200),
                )
                .await;
                let status = resp.lines().next().unwrap_or("").to_owned();
                let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
                eprintln!("A2 conditions {mode:?} {m} {v} -> {status}; upstream saw {got:?}");
                if !got.is_empty() {
                    reached.push(format!(
                        "conditions {mode:?} {m} {v} -> {status}; upstream got {got:?}"
                    ));
                }
            }
        }
    }
    assert!(
        reached.is_empty(),
        "passed the guard:\n{}",
        reached.join("\n")
    );
}

/// A (new): a guarded route whose own `path_prefix` holds `;` or `//`
/// (the configuration check accepts both) matched its literal path before
/// the fix. Requests are now matched in the merged form, which such a
/// prefix can never equal: the guard no longer applies to anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guarded_prefix_written_with_a_parameter_or_two_slashes_still_guards() {
    let mut reached = Vec::new();
    for mode in modes() {
        for (prefix, target) in [("/app;v=1", "/app;v=1/secret"), ("/a//b", "/a//b/secret")] {
            let up = Rec::start(ok_answer()).await;
            let doc = guard_and_root(
                up.addr,
                json!({"hosts": ["h.test"], "path_prefix": prefix, "action": fwd()}),
                json!({"hosts": ["h.test"], "action": fwd()}),
            );
            let gw = Gateway::new(None);
            if let Err(e) = gw.apply(config(doc.clone())).await {
                eprintln!("A3 {prefix}: the configuration is refused ({e}) - nothing to pass");
                continue;
            }
            drop(gw);
            let (_gw, addr) = start(mode, doc).await;
            let resp = once(
                addr,
                format!("GET {target} HTTP/1.1\r\nHost: h.test\r\n\r\n").as_bytes(),
                Duration::from_millis(200),
            )
            .await;
            let status = resp.lines().next().unwrap_or("").to_owned();
            let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
            eprintln!("A3 {mode:?} prefix {prefix} GET {target} -> {status}; upstream saw {got:?}");
            if !got.is_empty() {
                reached.push(format!("{mode:?} prefix {prefix}: GET {target} -> {status}; upstream got {got:?} without the credential"));
            }
        }
    }
    assert!(
        reached.is_empty(),
        "the guard of a literally matching prefix was passed:\n{}",
        reached.join("\n")
    );
}

/// A (reading the fix does not model): a PHP front controller reads
/// `/index.php/private/x` as `/private/x` (the gateway's login guard
/// already knows this form). The guard on `/private` is passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_front_controller_spelling_does_not_pass_a_guarded_prefix() {
    let mut reached = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "path_prefix": "/private", "action": fwd()}),
            json!({"hosts": ["h.test"], "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        let t: Vec<String> = [
            "/index.php/private/secret",
            "//index.php//private/secret",
            "/index.php;x/private/secret",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for (proto, v, status, got) in probe(addr, &up, "GET", &t).await {
            eprintln!("A4 {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in &got {
                if under(&front_controller(t), "/private") {
                    reached.push(format!(
                        "{mode:?} {proto} {v} -> {status}; upstream got {t:?}"
                    ));
                }
            }
        }
    }
    assert!(
        reached.is_empty(),
        "passed the guard:\n{}",
        reached.join("\n")
    );
}

/// A and B (reading the fix does not model): a request target that starts
/// with `//` is a path to the gateway and `//authority/path` to an
/// application that parses it as a URL reference. Forwarded unchanged,
/// `//x/private/s` (matched by the open `/`) is `/private/s` to such an
/// application, and since the fix `//public/secret` (now matched by the
/// open `/public`, before by the guarded `/`) is `/secret`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_target_starting_with_two_slashes_reaches_an_upstream_unguarded() {
    let mut reached = Vec::new();
    for mode in modes() {
        // Guarded prefix, open root.
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "path_prefix": "/private", "action": fwd()}),
            json!({"hosts": ["h.test"], "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        for (proto, v, status, got) in probe(addr, &up, "GET", &["//x/private/s".to_owned()]).await
        {
            eprintln!("A5 {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in &got {
                if under(&url_reference(t), "/private") {
                    reached.push(format!(
                        "guarded /private: {mode:?} {proto} {v} -> {status}; upstream got {t:?}"
                    ));
                }
            }
        }
        drop(_gw);
        // Guarded root, open prefix.
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "action": fwd()}),
            json!({"hosts": ["h.test"], "path_prefix": "/public", "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        let (code, _, _) = fetch(addr, "GET", "h.test", "/secret", NO_AUTH).await;
        assert_eq!(code, 401, "{mode:?}");
        up.take();
        for (proto, v, status, got) in
            probe(addr, &up, "GET", &["//public/secret".to_owned()]).await
        {
            eprintln!("B1 {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in &got {
                if !under(&url_reference(t), "/public") {
                    reached.push(format!(
                        "guarded /: {mode:?} {proto} {v} -> {status}; upstream got {t:?}"
                    ));
                }
            }
        }
    }
    assert!(
        reached.is_empty(),
        "reached without the credential:\n{}",
        reached.join("\n")
    );
}

/// B: guarded `/`, open `/public`. Whatever reaches the upstream without
/// the credential is under `/public` in the merged reading, and nothing
/// with a segment of another name before `public` gets there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_prefix_under_a_guarded_root_takes_only_its_own_paths() {
    let mut reached = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = guard_and_root(
            up.addr,
            json!({"hosts": ["h.test"], "action": fwd()}),
            json!({"hosts": ["h.test"], "path_prefix": "/public", "action": fwd()}),
        );
        let (_gw, addr) = start(mode, doc).await;
        let t: Vec<String> = [
            "/public/a",
            "//public/a",
            "/;x/public/a",
            "/public;x/a",
            "/publicx/a",
            "/public;/..;/secret",
            "/x;/public/a",
            "/x/public/a",
            "/secret;/public",
            "/secret//public",
            "/;/secret/public",
            "/public",
            "/publi;c/a",
            "/pub;lic/a",
            "/p;/ublic/a",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for (proto, v, status, got) in probe(addr, &up, "GET", &t).await {
            eprintln!("B2 {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in &got {
                if !under(&merged(t), "/public") {
                    reached.push(format!(
                        "{mode:?} {proto} {v} -> {status}; upstream got {t:?}"
                    ));
                }
            }
        }
    }
    assert!(
        reached.is_empty(),
        "reached without the credential:\n{}",
        reached.join("\n")
    );
}

/// B: a `replace_prefix` rewrite on a route matched through another
/// spelling. What the upstream gets is an origin-form target under `with`,
/// and for a spelling of `/app/x` it is what `/app/x` gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewrite_on_another_spelling_gives_what_the_plain_spelling_gives() {
    let mut wrong = Vec::new();
    for mode in modes() {
        for with in ["/", "/base"] {
            let up = Rec::start(ok_answer()).await;
            let doc = json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
                "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                            "path_prefix": "/app",
                            "action": {"type": "forward", "upstream": "u",
                                       "rewrite": {"type": "replace_prefix", "with": with}}}]
            });
            let (_gw, addr) = start(mode, doc).await;
            let want = if with == "/" {
                "/x".to_owned()
            } else {
                format!("{with}/x")
            };
            let t: Vec<String> = [
                "/app/x",
                "//app/x",
                "/;a/app/x",
                "/app;p/x",
                "/app//x",
                "/app;p",
                "//app",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            for (proto, v, status, got) in probe(addr, &up, "GET", &t).await {
                eprintln!("B3 {mode:?} with {with} {proto} {v} -> {status}; upstream saw {got:?}");
                for t in &got {
                    if !t.starts_with('/') {
                        wrong.push(format!(
                            "{mode:?} with {with} {proto} {v}: target {t:?} is not origin-form"
                        ));
                    } else if with != "/" && !under(t, with) && !t.starts_with(&format!("{with};"))
                    {
                        wrong.push(format!(
                            "{mode:?} with {with} {proto} {v}: target {t:?} is outside {with}"
                        ));
                    } else if merged(&v) == "/app/x" && merged(t) != want {
                        wrong.push(format!("{mode:?} with {with} {proto} {v}: target {t:?}, the plain spelling gives {want:?}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// B, security part of the above only: with `with: /base` nothing leaves
/// `/base`, and a target is never something other than origin-form.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rewrite_on_another_spelling_stays_under_its_base() {
    let mut wrong = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "path_prefix": "/app",
                        "action": {"type": "forward", "upstream": "u",
                                   "rewrite": {"type": "replace_prefix", "with": "/base"}}}]
        });
        let (_gw, addr) = start(mode, doc).await;
        let t: Vec<String> = [
            "/app/x",
            "//app/x",
            "/;a/app/x",
            "/app;p/x",
            "/app//x",
            "/app;p",
            "//app",
            "/;/app;/;/x",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        for (proto, v, status, got) in probe(addr, &up, "GET", &t).await {
            eprintln!("B4 {mode:?} {proto} {v} -> {status}; upstream saw {got:?}");
            for t in &got {
                if !(t == "/base" || t.starts_with("/base/") || t.starts_with("/base;")) {
                    wrong.push(format!("{mode:?} {proto} {v}: target {t:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// G: the login guard counts `POST /login`. A servlet container reads
/// `/login;jsessionid=1` as `/login`; attempts spelled so must count too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_attempts_with_a_path_parameter_are_counted() {
    let mut missed = Vec::new();
    for mode in modes() {
        for spelled in ["/login", "/login;jsessionid=1", "/;x/login"] {
            let up = Rec::start(ok_answer()).await;
            let doc = json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
                "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                            "middlewares": {"login_guard": {"paths": ["/login"], "max_failures": 2,
                                                            "window_seconds": 60, "ban_seconds": 60}},
                            "action": {"type": "forward", "upstream": "u"}}]
            });
            let (_gw, addr) = start(mode, doc).await;
            let mut codes = Vec::new();
            for _ in 0..5 {
                let resp = once(
                    addr,
                    format!("POST {spelled} HTTP/1.1\r\nHost: h.test\r\nContent-Length: 7\r\n\r\npwd=bad").as_bytes(),
                    Duration::from_millis(200),
                ).await;
                codes.push(resp.split(' ').nth(1).unwrap_or("").to_owned());
            }
            let reached = up.take().len();
            eprintln!("G1 {mode:?} POST {spelled} x5 -> {codes:?}; {reached} reached the upstream");
            if !codes.iter().any(|c| c == "429") {
                missed.push(format!("{mode:?} POST {spelled} x5 -> {codes:?}; all {reached} attempts reached the upstream"));
            }
        }
    }
    assert!(
        missed.is_empty(),
        "attempts past max_failures=2 were not refused:\n{}",
        missed.join("\n")
    );
}

/// D: content-length spellings over HTTP/1.1 in every mode. Whatever
/// reaches the upstream is one request whose length is a plain number
/// equal to the body the gateway sent; the modes agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_lengths_are_read_one_way() {
    let cases: &[(&str, &str)] = &[
        ("plain", "Content-Length: 5\r\n"),
        ("leading zeros", "Content-Length: 005\r\n"),
        ("many zeros", "Content-Length: 0000000000000000005\r\n"),
        (
            "20 digits of zeros",
            "Content-Length: 00000000000000000005\r\n",
        ),
        ("spaces around", "Content-Length:   5  \r\n"),
        ("tab before", "Content-Length:\t5\r\n"),
        ("no space", "Content-Length:5\r\n"),
        ("plus", "Content-Length: +5\r\n"),
        ("minus zero", "Content-Length: -0\r\n"),
        ("hex", "Content-Length: 0x5\r\n"),
        ("list", "Content-Length: 5, 5\r\n"),
        (
            "twice the same",
            "Content-Length: 5\r\nContent-Length: 5\r\n",
        ),
        (
            "twice, differing",
            "Content-Length: 5\r\nContent-Length: 6\r\n",
        ),
        ("empty", "Content-Length: \r\n"),
        ("over u64", "Content-Length: 18446744073709551616\r\n"),
        ("inner space", "Content-Length: 5 5\r\n"),
        (
            "with chunked",
            "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
        ),
        (
            "underscore name",
            "Content_Length: 9\r\nContent-Length: 5\r\n",
        ),
    ];
    let mut wrong = Vec::new();
    let mut by_mode: Vec<Vec<(String, String, usize)>> = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        let (_gw, addr) = start(mode, doc).await;
        let mut row = Vec::new();
        for (name, lines) in cases {
            let resp = once(
                addr,
                format!("POST /x HTTP/1.1\r\nHost: h.test\r\n{lines}\r\nhello").as_bytes(),
                Duration::from_millis(250),
            )
            .await;
            let code = resp.split(' ').nth(1).unwrap_or("").to_owned();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let seen = up.take();
            let stray = std::mem::take(&mut *up.stray.lock().expect("lock"));
            let shapes: Vec<String> = seen
                .iter()
                .map(|s| {
                    format!(
                        "{} cl={:?} te={:?} body={:?} complete={}",
                        s.line(),
                        s.header("content-length"),
                        s.header("transfer-encoding"),
                        String::from_utf8_lossy(&s.body),
                        s.complete
                    )
                })
                .collect();
            eprintln!(
                "D1 {mode:?} {name} -> {code}; upstream {shapes:?} stray {}",
                stray.len()
            );
            if seen.len() > 1 || !stray.is_empty() {
                wrong.push(format!(
                    "{mode:?} {name}: {} requests, {} stray",
                    seen.len(),
                    stray.len()
                ));
            }
            for s in &seen {
                let cl = s.header("content-length").unwrap_or_default();
                let plain = !cl.is_empty() && cl.bytes().all(|b| b.is_ascii_digit());
                let n: Option<usize> = cl.parse().ok();
                if !s.complete
                    || !plain
                    || n != Some(s.body.len())
                    || s.body != b"hello"
                    || s.header("transfer-encoding").is_some()
                {
                    wrong.push(format!(
                        "{mode:?} {name}: upstream got cl={cl:?} body={:?}",
                        String::from_utf8_lossy(&s.body)
                    ));
                }
            }
            row.push(((*name).to_owned(), code, seen.len()));
        }
        by_mode.push(row);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for row in &by_mode[1..] {
        assert_eq!(row, &by_mode[0], "the modes disagree");
    }
}

/// F, through the production resolver (no network: forms the C library
/// reads as addresses, and `localhost`). A name other than `localhost`
/// that stands for this machine gets no traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_number_the_resolver_reads_as_loopback_gets_no_traffic() {
    let mut wrong = Vec::new();
    for (name, local_ok) in [
        ("localhost", true),
        ("LocalHost.", true),
        ("0x7f.0.0.1", false),
        ("127.1", false),
        ("2130706433", false),
        ("0", false),
    ] {
        let up = Rec::start(ok_answer()).await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t",
                           "targets": [{"address": format!("{name}:{}", up.addr.port())}]}],
            "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        let cfg = match serde_json::to_vec(&doc)
            .ok()
            .and_then(|b| ployrix_gateway_config::GatewayConfig::from_json(&b).ok())
        {
            Some(c) => c,
            None => {
                eprintln!("F1 {name}: the document is refused when parsed");
                continue;
            }
        };
        let gw = Gateway::new(None);
        if let Err(e) = gw.apply(cfg).await {
            eprintln!("F1 {name}: apply refused ({e})");
            continue;
        }
        let addr = gw.listener_addr("web").await.expect("listener");
        let resp = once(
            addr,
            b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
            Duration::from_millis(400),
        )
        .await;
        let status = resp.lines().next().unwrap_or("").to_owned();
        let reached = up.take().len();
        eprintln!("F1 target {name} -> {status}; {reached} reached the upstream on loopback");
        if (reached > 0) != local_ok {
            wrong.push(format!(
                "target {name} -> {status}; reached={reached}, expected reached={local_ok}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// E (new, low): method names are case-sensitive, so `trace` is not
/// `TRACE` to the gateway and is forwarded; an upstream that upper-cases
/// the method (several frameworks do) reads it as TRACE.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_method_that_differs_from_trace_only_in_case_is_not_forwarded() {
    let mut wrong = Vec::new();
    for mode in modes() {
        let up = Rec::start(ok_answer()).await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        let (_gw, addr) = start(mode, doc).await;
        for m in ["trace", "Trace", "tRACE", "connect", "Connect"] {
            let resp = once(
                addr,
                format!("{m} /x HTTP/1.1\r\nHost: h.test\r\n\r\n").as_bytes(),
                Duration::from_millis(200),
            )
            .await;
            let status = resp.lines().next().unwrap_or("").to_owned();
            let got: Vec<String> = up.take().iter().map(|s| s.line().to_owned()).collect();
            eprintln!("E2 {mode:?} {m} /x -> {status}; upstream saw {got:?}");
            if !got.is_empty() {
                wrong.push(format!("{mode:?} {m} /x -> {status}; upstream got {got:?}"));
            }
        }
        if let Ok((code, _)) = h2(addr, "trace", "http://h.test/x", &[], b"").await {
            let got: Vec<String> = up.take().iter().map(|s| s.line().to_owned()).collect();
            eprintln!("E2 {mode:?} HTTP/2 trace /x -> {code}; upstream saw {got:?}");
            if !got.is_empty() {
                wrong.push(format!(
                    "{mode:?} HTTP/2 trace /x -> {code}; upstream got {got:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// E: what a refused CONNECT or TRACE looks like in every mode (recorded),
/// and a WebSocket-style upgrade on GET still switches protocols.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_and_trace_are_405_and_a_get_upgrade_still_reaches_the_upstream() {
    let mut wrong = Vec::new();
    for mode in modes() {
        let up = Rec::start(Arc::new(|s: &Seen| {
            if s.header("upgrade").is_some() {
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n".to_vec()
            } else {
                b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec()
            }
        })).await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        });
        let (_gw, addr) = start(mode, doc).await;
        for req in [
            "CONNECT h.test:80 HTTP/1.1\r\nHost: h.test:80\r\n\r\n",
            "CONNECT /x HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "TRACE /x HTTP/1.1\r\nHost: h.test\r\n\r\n",
            "TRACE //x;y HTTP/1.1\r\nHost: h.test\r\nMax-Forwards: 0\r\n\r\n",
            "GET /x HTTP/1.1\r\nHost: h.test\r\nX-HTTP-Method-Override: TRACE\r\n\r\n",
        ] {
            let resp = once(addr, req.as_bytes(), Duration::from_millis(200)).await;
            let head = resp
                .split("\r\n\r\n")
                .next()
                .unwrap_or("")
                .replace("\r\n", " | ");
            let got: Vec<String> = up.take().iter().map(|s| s.line().to_owned()).collect();
            eprintln!(
                "E1 {mode:?} {:?} -> {head}; upstream saw {got:?}",
                req.lines().next().unwrap_or("")
            );
            if got.iter().any(|l| {
                l.to_ascii_uppercase().starts_with("CONNECT")
                    || l.to_ascii_uppercase().starts_with("TRACE")
            }) {
                wrong.push(format!("{mode:?} {req:?}: upstream got {got:?}"));
            }
        }
        let resp = once(
            addr,
            b"GET /ws HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            Duration::from_millis(300),
        ).await;
        let status = resp.lines().next().unwrap_or("").to_owned();
        eprintln!("E1 {mode:?} GET upgrade -> {status}");
        if !status.contains("101") {
            wrong.push(format!("{mode:?}: GET upgrade -> {status}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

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
            if let Some(b) = body {
                stream
                    .send_data(Bytes::copy_from_slice(b))
                    .await
                    .map_err(|e| format!("data: {e}"))?;
            }
            stream.finish().await.map_err(|e| format!("finish: {e}"))?;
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
    /// A and C over HTTP/3: the spellings of `a1`, and the guard of `b2`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http3_reads_the_spellings_as_the_other_protocols_do() {
        let mut problems = Vec::new();
        let up = Rec::start(ok_answer()).await;
        let hash = bcrypt::hash("right", 4).expect("hash");
        let routes = json!([
            {"id": "private", "tenant": "t", "hosts": ["h.test"], "path_prefix": "/private",
             "action": fwd(), "middlewares": {"basic_auth": [{"username": "ops", "hash": hash}]}},
            {"id": "root", "tenant": "t", "hosts": ["h.test"], "action": fwd()}
        ]);
        let (_gw, udp, _dir, cert) = secure(routes, Some(up.addr)).await;
        let mut c = h3_client(udp, &cert, "h.test").await;
        let r = h3_request(&mut c, "GET", "https://h.test/private/x", &[], None).await;
        assert_eq!(r.as_ref().map(|x| x.0), Ok(StatusCode::UNAUTHORIZED));
        up.take();
        for v in spellings() {
            if v.starts_with("http://") {
                continue;
            }
            let mut c = h3_client(udp, &cert, "h.test").await;
            let r = h3_request(&mut c, "GET", &format!("https://h.test{v}"), &[], None).await;
            let got: Vec<String> = up.take().iter().map(|s| s.target().to_owned()).collect();
            let short: String = v.chars().take(60).collect();
            eprintln!(
                "C1 HTTP/3 {short} -> {:?}; upstream saw {} request(s)",
                r.as_ref().map(|x| x.0),
                got.len()
            );
            for t in got {
                if under(&merged(&t), "/private") {
                    problems.push(format!(
                        "HTTP/3 GET {short}: upstream received {t:?} without the credential"
                    ));
                }
            }
        }
        for (m, lines) in [
            ("POST", vec![("content-length", "005")]),
            (
                "POST",
                vec![("content-length", "5"), ("content-length", "5")],
            ),
            ("POST", vec![("content-length", " 5")]),
            ("TRACE", vec![]),
        ] {
            let mut c = h3_client(udp, &cert, "h.test").await;
            let r = h3_request(
                &mut c,
                m,
                "https://h.test/x",
                &lines,
                if m == "POST" { Some(b"hello") } else { None },
            )
            .await;
            let seen = up.take();
            let shapes: Vec<String> = seen
                .iter()
                .map(|s| {
                    format!(
                        "{} cl={:?} body={:?}",
                        s.line(),
                        s.header("content-length"),
                        String::from_utf8_lossy(&s.body)
                    )
                })
                .collect();
            eprintln!(
                "C1 HTTP/3 {m} {lines:?} -> {:?}; upstream {shapes:?}",
                r.as_ref().map(|x| x.0)
            );
            for s in &seen {
                let cl = s.header("content-length").unwrap_or_default();
                if m == "TRACE" || cl.parse::<usize>().ok() != Some(s.body.len()) {
                    problems.push(format!("HTTP/3 {m} {lines:?}: upstream got {shapes:?}"));
                }
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
}
