//! The flat path (`http1_flat.rs`, experimental): a plain forward served
//! by one function. Nobody can tell it from the nested path: the upstream
//! gets the same request, the client the same answer, and the counters,
//! the access log, the limits and the timeouts say the same.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// An upstream that keeps every request head it was sent and answers by
/// the path:
/// - `/chunked`: a chunked body in two chunks;
/// - `/empty`: 204;
/// - `/missing`: 404 with a body;
/// - `/interim`: 103, then 200;
/// - `/hop`: a response with hop-by-hop headers;
/// - `/old`: an HTTP/1.0 response that ends with the connection;
/// - `/close`: 200, then the connection is closed without a word;
/// - `/garbage`: 200 with bytes after its body;
/// - `/k4`, `/k256`: 4 KiB and 256 KiB with a length;
/// - `/stream`: five chunks of 1000 bytes, a moment apart;
/// - `/huge`: 32 MiB with a length;
/// - `/die`, `/die-chunked`: the start of a body, then the connection ends;
/// - `/101`: a switch of protocols nobody asked for;
/// - `/malformed`: bytes that are no response head;
/// - `/stall`: the start of a body, then nothing while the gateway stays;
/// - `/hold`: nothing until `release` has a permit;
/// - anything else: 200 `hello`.
struct Recorder {
    addr: SocketAddr,
    heads: Arc<std::sync::Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
    /// Connections the gateway ended while a `/hold` was not answered.
    abandoned: Arc<AtomicUsize>,
    /// `/huge` bodies written to their end.
    huge_sent: Arc<AtomicUsize>,
    /// Bodies the gateway stopped taking before their end.
    cut_short: Arc<AtomicUsize>,
    release: Arc<tokio::sync::Semaphore>,
}

impl Recorder {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let abandoned = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let huge_sent = Arc::new(AtomicUsize::new(0));
        let cut_short = Arc::new(AtomicUsize::new(0));
        let (h, c, a, r) = (
            heads.clone(),
            connections.clone(),
            abandoned.clone(),
            release.clone(),
        );
        let (hs, cs) = (huge_sent.clone(), cut_short.clone());
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(Self::serve(
                    s,
                    h.clone(),
                    a.clone(),
                    r.clone(),
                    hs.clone(),
                    cs.clone(),
                ));
            }
        });
        Self {
            addr,
            heads,
            connections,
            abandoned,
            huge_sent,
            cut_short,
            release,
        }
    }

    /// A head and `len` bytes of [`pattern`], in pieces of `piece`.
    /// `false` when the gateway stopped taking them.
    async fn sized(s: &mut TcpStream, len: usize, piece: usize) -> bool {
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n");
        if s.write_all(head.as_bytes()).await.is_err() {
            return false;
        }
        let all = pattern(0, piece);
        let mut sent = 0;
        while sent < len {
            // Every piece starts where the pattern repeats.
            let n = piece.min(len - sent);
            if s.write_all(&all[..n]).await.is_err() {
                return false;
            }
            sent += n;
        }
        true
    }

    async fn serve(
        mut s: TcpStream,
        heads: Arc<std::sync::Mutex<Vec<String>>>,
        abandoned: Arc<AtomicUsize>,
        release: Arc<tokio::sync::Semaphore>,
        huge_sent: Arc<AtomicUsize>,
        cut_short: Arc<AtomicUsize>,
    ) {
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let text = String::from_utf8_lossy(&pending).into_owned();
            let Some(end) = text.find("\r\n\r\n") else {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                }
                continue;
            };
            let head = text[..end + 4].to_owned();
            let len: usize = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|v| v.trim().parse().expect("length"))
                })
                .unwrap_or(0);
            if pending.len() < end + 4 + len {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                }
                continue;
            }
            pending.drain(..end + 4 + len);
            let line = head.lines().next().unwrap_or_default().to_owned();
            let is_head = line.starts_with("HEAD ");
            let path = line.split(' ').nth(1).unwrap_or("/").to_owned();
            heads.lock().expect("lock").push(head);
            let path = path.split('?').next().unwrap_or("/");
            match path {
                "/k4" | "/k256" | "/huge" => {
                    let (len, piece) = match path {
                        "/k4" => (4096, PIECE),
                        "/k256" => (256 * 1024, PIECE),
                        _ => (HUGE, PIECE),
                    };
                    if is_head {
                        // The length a GET would have, and no body.
                        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\r\n");
                        if s.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                    } else if !Self::sized(&mut s, len, piece).await {
                        cut_short.fetch_add(1, Ordering::SeqCst);
                        return;
                    } else if path == "/huge" {
                        huge_sent.fetch_add(1, Ordering::SeqCst);
                    }
                    continue;
                }
                "/stream" => {
                    let mut ok = s
                        .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
                        .await
                        .is_ok();
                    for _ in 0..5 {
                        let mut chunk = b"3e8\r\n".to_vec();
                        chunk.extend_from_slice(&pattern(0, 1000));
                        chunk.extend_from_slice(b"\r\n");
                        ok = ok && s.write_all(&chunk).await.is_ok();
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    if !ok || s.write_all(b"0\r\n\r\n").await.is_err() {
                        cut_short.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    continue;
                }
                "/stall" => {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n0123456789")
                        .await;
                    let _ = s.read(&mut buf).await;
                    cut_short.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                "/die" | "/die-chunked" => {
                    let start: &[u8] = if path == "/die" {
                        b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n0123456789"
                    } else {
                        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\na\r\n0123456789\r\n"
                    };
                    let _ = s.write_all(start).await;
                    // Long enough for the start to be on its way to the
                    // client before the end is seen.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return;
                }
                _ => {}
            }
            let answer: &[u8] = match path {
                "/chunked" => {
                    b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nx-kind: chunked\r\n\r\n3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n"
                }
                "/empty" => b"HTTP/1.1 204 No Content\r\nx-kind: empty\r\n\r\n",
                "/missing" => b"HTTP/1.1 404 Not Found\r\ncontent-length: 4\r\n\r\nnone",
                "/interim" => {
                    b"HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
                }
                "/hop" => {
                    b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: x-drop, keep-alive\r\nx-drop: 1\r\nkeep-alive: timeout=5\r\nproxy-authenticate: Basic\r\nx-kept: 1\r\n\r\nhop"
                }
                "/old" => b"HTTP/1.0 200 OK\r\nx-kind: old\r\n\r\nuntil the end",
                "/close" => b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nlast",
                "/garbage" => b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nokHTTP/1.1 200 OK\r\n",
                "/101" => {
                    b"HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: chat\r\n\r\nhello"
                }
                "/malformed" => b"HTP/1.1 two hundred\r\ncontent-length 5\r\n\r\nhello",
                "/hold" => {
                    tokio::select! {
                        permit = release.acquire() => permit.expect("open").forget(),
                        read = s.read(&mut buf) => {
                            if matches!(read, Ok(0) | Err(_)) {
                                abandoned.fetch_add(1, Ordering::SeqCst);
                            }
                            return;
                        }
                    }
                    b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nheld"
                }
                _ if is_head => b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nx-up: 1\r\n\r\n",
                _ => b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nx-up: 1\r\n\r\nhello",
            };
            if s.write_all(answer).await.is_err()
                || matches!(path, "/old" | "/close" | "/101" | "/malformed")
            {
                return;
            }
        }
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().expect("lock").clone()
    }
}

fn document(target: SocketAddr, limits: Value, timeouts: Value, extra_routes: Value) -> Value {
    let mut routes = vec![
        json!({"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
               "action": {"type": "forward", "upstream": "u"}}),
        json!({"id": "ruled", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
               "path_prefix": "/api",
               "action": {"type": "forward", "upstream": "u",
                          "rewrite": {"type": "replace_prefix", "with": "/"}},
               "middlewares": {
                   "request_headers": {"x-added": "yes", "x-secret": ""},
                   "response_headers": {"x-route": "ruled", "x-up": ""},
                   "security_headers": {"profile": "strict"}}}),
    ];
    if let Value::Array(more) = extra_routes {
        routes.extend(more);
    }
    json!({
        "version": 1,
        "limits": limits,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t",
                       "targets": [{"address": target.to_string()}],
                       "timeouts": timeouts}],
        "routes": routes
    })
}

/// The pieces the recorder writes large bodies in, and the size of
/// `/huge`: more than the sockets between a client that does not read
/// and the upstream can hold.
const PIECE: usize = 16 * 1024;
const HUGE: usize = 32 * 1024 * 1024;

/// `len` bytes that tell where they are: byte `i` of a body is
/// `(i % PIECE) % 251`.
fn pattern(from: usize, len: usize) -> Vec<u8> {
    (from..from + len)
        .map(|i| ((i % PIECE) % 251) as u8)
        .collect()
}

/// A gateway on its own loop, with the flat path on or off.
async fn start(flat: bool, doc: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.set_http1_fast(true);
    gw.set_http1_flat(flat);
    gw.apply(config(doc)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, addr)
}

/// One answer read off `s`: its head and its body. A body without a
/// length or chunks is read until the connection ends.
async fn answer<S: AsyncRead + Unpin>(s: &mut S, head_request: bool) -> (String, Vec<u8>) {
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let more = |n: std::io::Result<usize>| n.expect("read");
    let end = loop {
        if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        let n = more(
            tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .expect("a head in time"),
        );
        assert!(n > 0, "closed before a head: {pending:?}");
        pending.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&pending[..end]).into_owned();
    let mut rest = pending[end..].to_vec();
    let lower = head.to_ascii_lowercase();
    let status: u16 = head[9..12].parse().expect("status");
    if head_request || status == 204 || status == 304 {
        assert!(rest.is_empty(), "bytes after a bodiless answer");
        return (head, Vec::new());
    }
    let length = lower
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .map(|v| v.trim().parse::<usize>().expect("length"));
    let chunked = lower.contains("transfer-encoding: chunked");
    loop {
        let done = match length {
            Some(n) => rest.len() >= n,
            None if chunked => rest.ends_with(b"0\r\n\r\n"),
            None => false,
        };
        if done {
            return (head, rest);
        }
        let n = more(
            tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .expect("a body in time"),
        );
        if n == 0 {
            assert!(length.is_none() && !chunked, "closed inside a body");
            return (head, rest);
        }
        rest.extend_from_slice(&buf[..n]);
    }
}

/// A head without what differs from one answer to the next (the date).
fn comparable(head: &str) -> Vec<String> {
    head.lines()
        .filter(|l| !l.to_ascii_lowercase().starts_with("date: "))
        .map(str::to_owned)
        .collect()
}

/// The counters and gauges that do not depend on timing, in a fixed
/// order and without the target's port (each run has its own upstream).
fn counters(gw: &Gateway, target: SocketAddr) -> Vec<String> {
    let mut lines: Vec<String> = gw
        .metrics()
        .encode()
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter(|l| !l.contains("_seconds") && !l.contains("duration"))
        // The process's memory in use is the host's to say (a real number
        // on Linux, different at every look).
        .filter(|l| !l.starts_with("gateway_memory_used_bytes"))
        .map(|l| l.replace(&target.to_string(), "target"))
        .collect();
    lines.sort();
    lines
}

fn upstream_errors(gw: &Gateway, kind: &str) -> String {
    gw.metrics()
        .encode()
        .lines()
        .find(|l| l.starts_with("gateway_upstream_errors_total") && l.contains(kind))
        .unwrap_or("none")
        .to_owned()
}

/// The access log's lines without what differs from run to run.
async fn log_lines(path: &std::path::Path, count: usize) -> Vec<Value> {
    let mut lines: Vec<Value> = Vec::new();
    for _ in 0..100 {
        lines = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("JSON line"))
            .collect();
        if lines.len() >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for l in &mut lines {
        let o = l.as_object_mut().expect("object");
        for timed in ["Duration", "StartUTC", "ClientPort", "ClientAddr"] {
            o.remove(timed);
        }
        // Another one for each error page; that there is one is compared.
        if let Some(id) = o.get_mut("request_id") {
            *id = id.as_str().expect("an id").len().into();
        }
    }
    lines
}

fn assert_flat_served(gw: &Gateway, at_least: u64) {
    assert!(
        gw.flat_served() >= at_least,
        "the flat path asked the upstream {} times, expected at least {at_least}",
        gw.flat_served()
    );
}

/// The same requests through a gateway with the flat path and one
/// without: the upstream is sent the same bytes, the client gets the same
/// answers, and the counters and the access log say the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_flat_path_and_the_nested_path_cannot_be_told_apart() {
    const REQUESTS: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /a/b?q=1&r=2 HTTP/1.1\r\nHost: h.test\r\nUser-Agent: t\r\nAccept: */*\r\n\r\n",
        b"HEAD /h HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /chunked HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /empty HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /missing HTTP/1.1\r\nHost: h.test\r\nAccept: text/html\r\n\r\n",
        b"GET /interim HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /hop HTTP/1.1\r\nHost: h.test\r\n\r\n",
        // Forwarding headers a client must not get through, in the
        // spellings an upstream may fold.
        b"GET /spoof HTTP/1.1\r\nHost: h.test\r\nX-Forwarded-For: 10.9.9.9\r\nX_Real_IP: 10.9.9.9\r\nForwarded: for=10.9.9.9\r\nX-Forwarded-Proto: https\r\nKeep-Alive: 5\r\nProxy-Authorization: Basic eDp5\r\n\r\n",
        // The route with a rewrite, header rules and security headers.
        b"GET /api/v1?x=1 HTTP/1.1\r\nHost: h.test\r\nX-Secret: s\r\nCookie: a=b\r\n\r\n",
        b"HEAD /api HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /api/chunked HTTP/1.1\r\nHost: h.test\r\n\r\n",
        // Not the flat path's: a body, a host nobody serves, an unsafe
        // path, two hosts.
        b"POST /post HTTP/1.1\r\nHost: h.test\r\nContent-Length: 4\r\n\r\nbody",
        b"GET / HTTP/1.1\r\nHost: nowhere.test\r\n\r\n",
        b"GET /a/../b HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h.test\r\nHost: other.test\r\n\r\n",
        b"GET /after HTTP/1.1\r\nHost: H.Test:80\r\n\r\n",
        // Last: its upstream connection ends with the body.
        b"GET /old HTTP/1.1\r\nHost: h.test\r\n\r\n",
        b"GET /end HTTP/1.1\r\nHost: h.test\r\n\r\n",
    ];
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let dir = TempDir::new("flat-parity");
        let path = dir.path().join("access.log");
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), json!([]))).await;
        let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
        gw.set_access_log(log.clone());
        // The configuration is applied again so that it holds the log.
        gw.apply(config(document(up.addr, json!({}), json!({}), json!([]))))
            .await
            .expect("valid configuration");
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let mut answers = Vec::new();
        for req in REQUESTS {
            s.write_all(req).await.expect("request");
            let (head, body) = answer(&mut s, req.starts_with(b"HEAD ")).await;
            answers.push((
                comparable(&head),
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        let lines = log_lines(&path, REQUESTS.len()).await;
        assert_eq!(lines.len(), REQUESTS.len(), "{lines:?}");
        assert_eq!(log.dropped(), 0);
        if flat {
            // The forwards between the first one (no kept connection yet)
            // and the request with a body, whose upstream connection is
            // not one the flat path uses; less the request after each of
            // the two HEADs, whose upstream connection is not kept (the
            // answer named a body).
            assert_flat_served(&gw, 9);
        } else {
            assert_eq!(gw.flat_served(), 0);
        }
        seen.push((
            answers,
            up.heads(),
            counters(&gw, up.addr),
            lines,
            up.connections.load(Ordering::SeqCst),
        ));
    }
    let (flat, nested) = (&seen[0], &seen[1]);
    assert_eq!(flat.0.len(), nested.0.len());
    for (i, (f, n)) in flat.0.iter().zip(&nested.0).enumerate() {
        assert_eq!(f, n, "answer {i}");
    }
    assert_eq!(flat.1.len(), nested.1.len());
    for (i, (f, n)) in flat.1.iter().zip(&nested.1).enumerate() {
        assert_eq!(f, n, "upstream request {i}");
    }
    assert_eq!(flat.2, nested.2, "counters");
    assert_eq!(flat.3, nested.3, "access log");
    assert_eq!(flat.4, nested.4, "upstream connections");
    // What both must have done, so that agreeing is not agreeing on
    // nothing.
    let spoof = flat
        .1
        .iter()
        .find(|h| h.starts_with("GET /spoof "))
        .expect("sent")
        .to_ascii_lowercase();
    assert!(spoof.contains("x-forwarded-for: 127.0.0.1\r\n"), "{spoof}");
    assert!(spoof.contains("x-forwarded-proto: http\r\n"), "{spoof}");
    assert!(!spoof.contains("10.9.9.9"), "{spoof}");
    assert!(!spoof.contains("proxy-authorization"), "{spoof}");
    assert!(!spoof.contains("keep-alive"), "{spoof}");
    let ruled = flat
        .1
        .iter()
        .find(|h| h.starts_with("GET /v1?x=1 "))
        .expect("rewritten")
        .to_ascii_lowercase();
    assert!(ruled.contains("x-added: yes\r\n"), "{ruled}");
    assert!(ruled.contains("x-forwarded-prefix: /api\r\n"), "{ruled}");
    assert!(!ruled.contains("x-secret"), "{ruled}");
    let hop = flat.0[7].0.join("\n").to_ascii_lowercase();
    assert!(hop.contains("x-kept: 1"), "{hop}");
    assert!(!hop.contains("x-drop") && !hop.contains("proxy-authenticate"));
    let answered = flat.0[9].0.join("\n").to_ascii_lowercase();
    assert!(answered.contains("x-route: ruled"), "{answered}");
    assert!(!answered.contains("x-up:"), "{answered}");
    assert!(answered.contains("x-content-type-options: nosniff"));
    assert_eq!(flat.0[3].1, "3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n");
    assert_eq!(flat.0[6].1, "ok");
}

/// A rate-limited route takes one token for a request, whichever way the
/// request goes: handed on before anything was done for it (a body),
/// handed on after the route was entered (no kept connection yet), or
/// served here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_takes_one_rate_limit_token_however_it_is_served() {
    for flat in [true, false] {
        let up = Recorder::start().await;
        let limited = json!([{"id": "limited", "tenant": "t", "listeners": ["web"],
            "hosts": ["l.test"],
            "action": {"type": "forward", "upstream": "u"},
            "middlewares": {"rate_limit": {"average": 4, "burst": 4, "period_seconds": 600}}}]);
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), limited)).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let get: &[u8] = b"GET / HTTP/1.1\r\nHost: l.test\r\n\r\n";
        let post: &[u8] = b"POST / HTTP/1.1\r\nHost: l.test\r\nContent-Length: 1\r\n\r\nx";
        // No kept connection, two the flat path serves, a body.
        for (i, req) in [get, get, get, post].into_iter().enumerate() {
            s.write_all(req).await.expect("request");
            let (head, _) = answer(&mut s, false).await;
            assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}, {i}: {head}");
        }
        for req in [get, post] {
            s.write_all(req).await.expect("request");
            let (head, _) = answer(&mut s, false).await;
            assert!(head.starts_with("HTTP/1.1 429"), "flat {flat}: {head}");
        }
        assert_eq!(up.heads().len(), 4, "flat {flat}");
        if flat {
            assert_flat_served(&gw, 2);
        }
    }
}

/// Routes the flat path does not cover are served as before, on the same
/// connection as one it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_that_is_not_flat_is_served_by_the_nested_path() {
    let up = Recorder::start().await;
    let hash = bcrypt::hash("right", 4).expect("hash");
    let others = json!([
        {"id": "retried", "tenant": "t", "listeners": ["web"], "hosts": ["retry.test"],
         "action": {"type": "forward", "upstream": "u"}, "retry": {"attempts": 2}},
        {"id": "compressed", "tenant": "t", "listeners": ["web"], "hosts": ["gzip.test"],
         "action": {"type": "forward", "upstream": "u"},
         "middlewares": {"compress": true}},
        {"id": "guarded", "tenant": "t", "listeners": ["web"], "hosts": ["auth.test"],
         "action": {"type": "forward", "upstream": "u"},
         "middlewares": {"basic_auth": [{"username": "ops", "hash": hash}]}},
        {"id": "answered", "tenant": "t", "listeners": ["web"], "hosts": ["respond.test"],
         "action": {"type": "respond", "status": 204}},
    ]);
    let (gw, addr) = start(true, document(up.addr, json!({}), json!({}), others)).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    // A kept upstream connection first, so that only the route decides.
    for _ in 0..2 {
        s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
            .await
            .expect("request");
        let (head, _) = answer(&mut s, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    }
    let before = gw.flat_served();
    assert_flat_served(&gw, 1);
    for (host, status) in [
        ("retry.test", "200"),
        ("gzip.test", "200"),
        ("auth.test", "401"),
        ("respond.test", "204"),
    ] {
        for _ in 0..2 {
            let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            s.write_all(req.as_bytes()).await.expect("request");
            let (head, _) = answer(&mut s, false).await;
            assert!(
                head.starts_with(&format!("HTTP/1.1 {status}")),
                "{host}: {head}"
            );
        }
    }
    assert_eq!(gw.flat_served(), before, "none of them went the flat way");
    // And the flat path still serves what is its own: on a new connection
    // at once, on this one when it asks again (after so many requests
    // that were not the path's it passes some by: at most 64).
    let mut fresh = TcpStream::connect(addr).await.expect("connect");
    assert_eq!(get(&mut fresh, "h.test", "/").await.0, 200);
    assert_eq!(gw.flat_served(), before + 1);
    let mut sent = 0;
    while gw.flat_served() == before + 1 {
        assert!(sent < 65, "the connection never asked again");
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
        sent += 1;
    }
}

/// A connection whose requests go to flat routes and to others, in turn
/// and in streaks: every one is answered as its route answers, the flat
/// ones by the flat path whenever the connection asks (always, while the
/// others do not come in a row), and again after a streak of others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_of_mixed_routes_is_served_right_throughout() {
    let up = Recorder::start().await;
    let others = json!([
        {"id": "answered", "tenant": "t", "listeners": ["web"], "hosts": ["respond.test"],
         "action": {"type": "respond", "status": 204}},
        {"id": "retried", "tenant": "t", "listeners": ["web"], "hosts": ["retry.test"],
         "action": {"type": "forward", "upstream": "u"}, "retry": {"attempts": 2}},
    ]);
    let (gw, addr) = start(true, document(up.addr, json!({}), json!({}), others)).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for _ in 0..2 {
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
    }
    // In turn: the others never come twice in a row, so every flat
    // request is the flat path's.
    let before = gw.flat_served();
    for i in 0..20 {
        assert_eq!(
            get(&mut s, "h.test", &format!("/turn{i}")).await,
            (200, "hello".into())
        );
        let other = if i % 2 == 0 {
            "respond.test"
        } else {
            "retry.test"
        };
        let status = get(&mut s, other, "/").await.0;
        assert_eq!(status, if i % 2 == 0 { 204 } else { 200 }, "turn {i}");
    }
    assert_eq!(gw.flat_served(), before + 20);
    // Requests of another shape (not a GET or HEAD) say nothing about
    // the routes: a streak of them does not stop the connection asking.
    for _ in 0..10 {
        s.write_all(b"DELETE /gone HTTP/1.1\r\nHost: respond.test\r\n\r\n")
            .await
            .expect("request");
        let (head, _) = answer(&mut s, false).await;
        assert!(head.starts_with("HTTP/1.1 204"), "{head}");
    }
    let mut served = gw.flat_served();
    for _ in 0..3 {
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
    }
    assert_eq!(
        gw.flat_served(),
        served + 3,
        "asked after requests of another shape"
    );
    // A streak of others: the connection passes requests by for a while.
    // Whoever serves them, the answers are the routes'.
    for i in 0..30 {
        let status = get(&mut s, "respond.test", &format!("/streak{i}")).await.0;
        assert_eq!(status, 204, "streak {i}");
    }
    served = gw.flat_served();
    let mut sent = 0;
    while gw.flat_served() == served {
        assert!(sent < 65, "the connection never asked again");
        assert_eq!(
            get(&mut s, "h.test", &format!("/after{sent}")).await,
            (200, "hello".into())
        );
        sent += 1;
    }
    // Asking again, and served by the flat path from here on.
    served = gw.flat_served();
    for _ in 0..5 {
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
    }
    assert_eq!(gw.flat_served(), served + 5);
    // Every request reached the upstream once, in order, whoever sent it.
    let lines: Vec<String> = up
        .heads()
        .iter()
        .filter_map(|h| h.lines().next().map(str::to_owned))
        .filter(|l| l.contains("/turn") || l.contains("/after"))
        .collect();
    let expected: Vec<String> = (0..20)
        .map(|i| format!("GET /turn{i} HTTP/1.1"))
        .chain((0..sent).map(|i| format!("GET /after{i} HTTP/1.1")))
        .collect();
    assert_eq!(lines, expected);
}

/// A client that leaves while the upstream is still thinking gives its
/// request slot back and frees the upstream connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_gives_back_its_slot_and_the_upstream() {
    let up = Recorder::start().await;
    let limits = json!({"max_requests_per_client": 1});
    let (gw, addr) = start(true, document(up.addr, limits, json!({}), json!([]))).await;
    let get: &[u8] = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for _ in 0..2 {
        s.write_all(get).await.expect("request");
        let (head, _) = answer(&mut s, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    }
    let before = gw.flat_served();
    s.write_all(b"GET /hold HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    assert!(
        eventually(Duration::from_secs(3), || up
            .heads()
            .iter()
            .any(|h| h.starts_with("GET /hold ")))
        .await,
        "the upstream was asked"
    );
    assert_flat_served(&gw, before + 1);
    // The one slot is taken while that request waits.
    let mut other = TcpStream::connect(addr).await.expect("connect");
    other.write_all(get).await.expect("request");
    let (head, _) = answer(&mut other, false).await;
    assert!(head.starts_with("HTTP/1.1 429"), "{head}");
    drop(s);
    assert!(
        eventually(Duration::from_secs(3), || up
            .abandoned
            .load(Ordering::SeqCst)
            == 1)
        .await,
        "the upstream connection ends with the client's"
    );
    // The slot is free again: asked until the gateway has seen the close.
    let mut freed = false;
    for _ in 0..50 {
        let mut again = TcpStream::connect(addr).await.expect("connect");
        again.write_all(get).await.expect("request");
        let (head, _) = answer(&mut again, false).await;
        if head.starts_with("HTTP/1.1 200") {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(freed, "the request slot was given back");
}

/// An upstream that does not answer in time is answered for as the
/// nested path answers: the same 504, the same counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_timeout_is_the_same_504() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let timeouts = json!({"response_header_ms": 400});
        let (gw, addr) = start(flat, document(up.addr, json!({}), timeouts, json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .await
                .expect("request");
            let (head, _) = answer(&mut s, false).await;
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        }
        let before = gw.flat_served();
        let started = std::time::Instant::now();
        s.write_all(b"GET /hold HTTP/1.1\r\nHost: h.test\r\nAccept: application/json\r\n\r\n")
            .await
            .expect("request");
        let (head, body) = answer(&mut s, false).await;
        let took = started.elapsed();
        assert!(head.starts_with("HTTP/1.1 504"), "flat {flat}: {head}");
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_millis(2_000),
            "flat {flat}: {took:?}"
        );
        if flat {
            assert_flat_served(&gw, before + 1);
        }
        // The connection goes on, and the upstream's was not kept.
        s.write_all(b"GET /next HTTP/1.1\r\nHost: h.test\r\n\r\n")
            .await
            .expect("request");
        let (next, _) = answer(&mut s, false).await;
        assert!(next.starts_with("HTTP/1.1 200"), "flat {flat}: {next}");
        // The body names a request id of its own.
        let body = String::from_utf8_lossy(&body).into_owned();
        let shape = body
            .split("\"request_id\"")
            .next()
            .unwrap_or_default()
            .to_owned();
        seen.push((
            comparable(&head)
                .into_iter()
                .filter(|l| !l.to_ascii_lowercase().starts_with("content-length"))
                .collect::<Vec<_>>(),
            shape,
            upstream_errors(&gw, "timeout"),
            counters(&gw, up.addr),
            up.connections.load(Ordering::SeqCst),
        ));
    }
    assert_eq!(seen[0], seen[1]);
    assert!(seen[0].2.ends_with(" 1"), "{}", seen[0].2);
    assert_eq!(seen[0].4, 2, "a new upstream connection after the timeout");
}

/// A request in flight when the gateway starts draining is answered and
/// told that the connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_draining_gateway_answers_and_closes() {
    let up = Recorder::start().await;
    let (gw, addr) = start(true, document(up.addr, json!({}), json!({}), json!([]))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for _ in 0..2 {
        s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
            .await
            .expect("request");
        let (head, _) = answer(&mut s, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    }
    let before = gw.flat_served();
    s.write_all(b"GET /hold HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    assert!(
        eventually(Duration::from_secs(3), || up
            .heads()
            .iter()
            .any(|h| h.starts_with("GET /hold ")))
        .await
    );
    assert_flat_served(&gw, before + 1);
    let draining = gw.clone();
    let drain = tokio::spawn(async move { draining.drain(Duration::from_secs(5)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    up.release.add_permits(1);
    let (head, body) = answer(&mut s, false).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, b"held");
    assert!(
        head.to_ascii_lowercase().contains("connection: close"),
        "{head}"
    );
    let mut buf = [0u8; 16];
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    ));
    assert!(drain.await.expect("drain"), "drained in time");
}

/// The limits of a route and of its upstream hold on the flat path: a
/// request over them is refused with the nested path's answer, and the
/// places are free again once the answers are out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_limits_hold_and_are_given_back() {
    for flat in [true, false] {
        let up = Recorder::start().await;
        let gated = json!([{"id": "gated", "tenant": "t", "listeners": ["web"],
            "hosts": ["g.test"],
            "action": {"type": "forward", "upstream": "u"},
            "limits": {"max_in_flight": 1}}]);
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), gated)).await;
        let mut a = TcpStream::connect(addr).await.expect("connect");
        let mut b = TcpStream::connect(addr).await.expect("connect");
        for s in [&mut a, &mut b] {
            for _ in 0..2 {
                s.write_all(b"GET / HTTP/1.1\r\nHost: g.test\r\n\r\n")
                    .await
                    .expect("request");
                let (head, _) = answer(s, false).await;
                assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
            }
        }
        a.write_all(b"GET /hold HTTP/1.1\r\nHost: g.test\r\n\r\n")
            .await
            .expect("request");
        assert!(
            eventually(Duration::from_secs(3), || up
                .heads()
                .iter()
                .any(|h| h.starts_with("GET /hold ")))
            .await
        );
        b.write_all(b"GET / HTTP/1.1\r\nHost: g.test\r\n\r\n")
            .await
            .expect("request");
        let (head, _) = answer(&mut b, false).await;
        assert!(head.starts_with("HTTP/1.1 503"), "flat {flat}: {head}");
        assert!(
            head.to_ascii_lowercase().contains("retry-after: "),
            "flat {flat}: {head}"
        );
        up.release.add_permits(1);
        let (head, body) = answer(&mut a, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        assert_eq!(body, b"held");
        // The place is free once the answer is out.
        let mut ok = false;
        for _ in 0..50 {
            b.write_all(b"GET / HTTP/1.1\r\nHost: g.test\r\n\r\n")
                .await
                .expect("request");
            let (head, _) = answer(&mut b, false).await;
            if head.starts_with("HTTP/1.1 200") {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ok, "flat {flat}: the route's place was given back");
        if flat {
            assert_flat_served(&gw, 3);
        }
    }
}

/// One GET on `s`, answered: the status line's code and the body.
async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    host: &str,
    path: &str,
) -> (u16, String) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("request");
    let (head, body) = answer(s, false).await;
    (
        head[9..12].parse().expect("status"),
        String::from_utf8_lossy(&body).into_owned(),
    )
}

/// Sends a GET on `s` without waiting for its answer.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, host: &str, path: &str) {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("request");
}

async fn asked(up: &Recorder, path: &'static str) -> bool {
    let line = format!("GET {path} ");
    eventually(Duration::from_secs(3), || {
        up.heads().iter().any(|h| h.starts_with(&line))
    })
    .await
}

fn refused(gw: &Gateway, kind: &str) -> u64 {
    let prefix = format!("gateway_overload_rejections_total{{kind=\"{kind}\"}} ");
    gw.metrics()
        .encode()
        .lines()
        .find_map(|l| l.strip_prefix(&prefix)?.parse().ok())
        .unwrap_or(0)
}

/// An upstream with one place and no queue: the place taken for a request
/// (also for the one the flat path hands on after taking it, when no
/// connection is kept yet) is given back exactly once, and a request over
/// the limit is refused as on the nested path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_upstreams_place_is_taken_and_given_back_once() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let mut doc = document(up.addr, json!({}), json!({}), json!([]));
        doc["upstreams"][0]["limits"] = json!({"max_connections": 1, "max_queue": 0});
        let (gw, addr) = start(flat, doc).await;
        let mut a = TcpStream::connect(addr).await.expect("connect");
        let mut b = TcpStream::connect(addr).await.expect("connect");
        // One after another: each finds the place free again. The first
        // has no kept connection (the place goes on to `forward`).
        let mut codes = Vec::new();
        for _ in 0..5 {
            codes.push(get(&mut a, "h.test", "/").await.0);
        }
        assert_eq!(codes, [200; 5], "flat {flat}");
        if flat {
            assert_flat_served(&gw, 3);
        }
        ask(&mut a, "h.test", "/hold").await;
        assert!(asked(&up, "/hold").await);
        let over = get(&mut b, "h.test", "/").await.0;
        assert_eq!(over, 503, "flat {flat}");
        up.release.add_permits(1);
        let (head, body) = answer(&mut a, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        assert_eq!(body, b"held");
        let mut after = Vec::new();
        for _ in 0..50 {
            let code = get(&mut b, "h.test", "/").await.0;
            after.push(code);
            if code == 200 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(after.last(), Some(&200), "flat {flat}: the place is free");
        // Never more than the one refusal plus those while the body of
        // the held answer was still on its way.
        seen.push((codes, over, refused(&gw, "upstream_connections") >= 1));
    }
    assert_eq!(seen[0], seen[1]);
}

/// A tenant's limit on requests in flight holds on the flat path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tenants_limit_holds() {
    for flat in [true, false] {
        let up = Recorder::start().await;
        let limits = json!({"max_in_flight_per_tenant": 1});
        let (gw, addr) = start(flat, document(up.addr, limits, json!({}), json!([]))).await;
        let mut a = TcpStream::connect(addr).await.expect("connect");
        let mut b = TcpStream::connect(addr).await.expect("connect");
        for s in [&mut a, &mut b] {
            for _ in 0..2 {
                assert_eq!(get(s, "h.test", "/").await.0, 200, "flat {flat}");
            }
        }
        ask(&mut a, "h.test", "/hold").await;
        assert!(asked(&up, "/hold").await);
        assert_eq!(get(&mut b, "h.test", "/").await.0, 503, "flat {flat}");
        assert_eq!(refused(&gw, "tenant_in_flight"), 1, "flat {flat}");
        up.release.add_permits(1);
        let (head, _) = answer(&mut a, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        let mut ok = false;
        for _ in 0..50 {
            if get(&mut b, "h.test", "/").await.0 == 200 {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ok, "flat {flat}: the tenant's place was given back");
        if flat {
            assert_flat_served(&gw, 3);
        }
    }
}

/// A request that waited for a place on its route goes where the route
/// goes when the wait is over: to the fallback when the upstream's
/// targets went away meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_gone_while_queued_is_not_asked() {
    for flat in [true, false] {
        let primary = Recorder::start().await;
        let second = Recorder::start().await;
        // The primary's health is asked of a stand-in that can be told
        // to fail.
        let health = upstream("health").await;
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [
                {"id": "u", "tenant": "t", "fallback": "f",
                 "targets": [{"address": primary.addr.to_string()}],
                 "health_check": {"path": "/health", "port": health.addr.port(),
                                  "interval_ms": 100, "timeout_ms": 80,
                                  "healthy_threshold": 1, "unhealthy_threshold": 1}},
                {"id": "f", "tenant": "t", "targets": [{"address": second.addr.to_string()}]}
            ],
            "routes": [{"id": "gated", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"},
                        "limits": {"max_in_flight": 1, "max_queue": 4,
                                   "queue_timeout_ms": 10_000}}]
        });
        let (gw, addr) = start(flat, doc).await;
        let mut a = TcpStream::connect(addr).await.expect("connect");
        let mut b = TcpStream::connect(addr).await.expect("connect");
        for s in [&mut a, &mut b] {
            for _ in 0..2 {
                assert_eq!(get(s, "h.test", "/").await.0, 200, "flat {flat}");
            }
        }
        assert!(second.heads().is_empty(), "flat {flat}");
        ask(&mut a, "h.test", "/hold").await;
        assert!(asked(&primary, "/hold").await);
        // Waits for the route's one place.
        ask(&mut b, "h.test", "/queued").await;
        assert!(
            eventually(Duration::from_secs(3), || gw.queued_requests() == 1).await,
            "flat {flat}: the second request is queued"
        );
        health.healthy.store(false, Ordering::SeqCst);
        let down = format!(
            "gateway_upstream_target_healthy{{upstream=\"u\",target=\"{}\"}} 0",
            primary.addr
        );
        assert!(
            eventually(Duration::from_secs(3), || gw
                .metrics()
                .encode()
                .lines()
                .any(|l| l == down))
            .await,
            "flat {flat}: the primary's target is marked down"
        );
        primary.release.add_permits(1);
        let (head, _) = answer(&mut a, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        let (head, _) = answer(&mut b, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        assert!(
            second.heads().iter().any(|h| h.starts_with("GET /queued ")),
            "flat {flat}: the fallback was asked"
        );
        assert!(
            !primary
                .heads()
                .iter()
                .any(|h| h.starts_with("GET /queued ")),
            "flat {flat}: the upstream that went away was not"
        );
    }
}

/// A kept upstream connection that the upstream closed, and one with
/// bytes after a response, are not used again; the client sees what it
/// sees on the nested path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_spent_upstream_connection_is_not_used_again() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let mut got = Vec::new();
        let mut connections = Vec::new();
        for path in [
            "/",
            "/",
            "/close",
            "/after-close",
            "/",
            "/garbage",
            "/after-garbage",
            "/",
        ] {
            got.push(get(&mut s, "h.test", path).await);
            connections.push(up.connections.load(Ordering::SeqCst));
            // Long enough for the upstream's close to have arrived.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if flat {
            // The second, and the ones on a kept connection after each
            // new one.
            assert_flat_served(&gw, 3);
        }
        seen.push((got, connections, counters(&gw, up.addr)));
    }
    assert_eq!(seen[0], seen[1]);
    let (got, connections, _) = &seen[0];
    assert!(got.iter().all(|(code, _)| *code == 200), "{got:?}");
    assert_eq!(got[5].1, "ok", "only the announced body");
    assert_eq!(
        connections,
        &[1, 1, 1, 2, 2, 2, 3, 3],
        "a new connection after the close and after the stray bytes"
    );
}

/// Requests sent in one piece are answered in order, each asked of the
/// upstream once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_requests_are_answered_in_order() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
        }
        let before = gw.flat_served();
        let mut all = Vec::new();
        for path in ["/p1", "/chunked", "/p3", "/api/p4", "/p5"] {
            all.extend_from_slice(
                format!("GET {path} HTTP/1.1\r\nHost: h.test\r\n\r\n").as_bytes(),
            );
        }
        s.write_all(&all).await.expect("requests");
        let mut text = Vec::new();
        let mut buf = [0u8; 4096];
        while text.windows(12).filter(|w| w == b"HTTP/1.1 200").count() < 5
            || !text.ends_with(b"hello")
        {
            let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
                .await
                .expect("answers in time")
                .expect("read");
            assert!(n > 0, "closed early");
            text.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8_lossy(&text).into_owned();
        // The bodies, in the order asked.
        let bodies: Vec<&str> = text
            .split("HTTP/1.1 200 OK\r\n")
            .skip(1)
            .map(|a| a.split_once("\r\n\r\n").expect("head").1)
            .collect();
        assert_eq!(
            bodies,
            [
                "hello",
                "3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n",
                "hello",
                "hello",
                "hello"
            ],
            "flat {flat}"
        );
        if flat {
            assert_flat_served(&gw, before + 5);
        }
        let lines: Vec<String> = up
            .heads()
            .iter()
            .map(|h| h.lines().next().unwrap_or_default().to_owned())
            .collect();
        seen.push((lines, up.connections.load(Ordering::SeqCst)));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(
        seen[0].0[2..],
        [
            "GET /p1 HTTP/1.1",
            "GET /chunked HTTP/1.1",
            "GET /p3 HTTP/1.1",
            "GET /p4 HTTP/1.1",
            "GET /p5 HTTP/1.1"
        ]
    );
}

/// A client that leaves while its request waits for a place on the route
/// gives back its request slot and its place in the queue; the upstream
/// never hears of the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_the_queue_gives_everything_back() {
    for flat in [true, false] {
        let up = Recorder::start().await;
        let gated = json!([{"id": "gated", "tenant": "t", "listeners": ["web"],
            "hosts": ["g.test"],
            "action": {"type": "forward", "upstream": "u"},
            "limits": {"max_in_flight": 1, "max_queue": 1, "queue_timeout_ms": 10_000}}]);
        let limits = json!({"max_requests_per_client": 2});
        let (gw, addr) = start(flat, document(up.addr, limits, json!({}), gated)).await;
        let mut a = TcpStream::connect(addr).await.expect("connect");
        let mut b = TcpStream::connect(addr).await.expect("connect");
        for s in [&mut a, &mut b] {
            for _ in 0..2 {
                assert_eq!(get(s, "g.test", "/").await.0, 200, "flat {flat}");
            }
        }
        ask(&mut a, "g.test", "/hold").await;
        assert!(asked(&up, "/hold").await);
        // The one place in the queue and the client's second slot.
        ask(&mut b, "g.test", "/left").await;
        assert!(
            eventually(Duration::from_secs(3), || gw.queued_requests() == 1).await,
            "flat {flat}: the second request is queued"
        );
        let mut c = TcpStream::connect(addr).await.expect("connect");
        assert_eq!(
            get(&mut c, "g.test", "/").await.0,
            429,
            "flat {flat}: both slots are taken"
        );
        drop(b);
        // The gateway has seen the close: the place in the queue is free.
        assert!(
            eventually(Duration::from_secs(3), || gw.queued_requests() == 0).await,
            "flat {flat}: the place in the queue was given back"
        );
        // The next request takes it, once the slot is free as well (it is
        // let go with the queue's place; refused with 429 until then).
        let mut waiting = None;
        for _ in 0..50 {
            let mut d = TcpStream::connect(addr).await.expect("connect");
            ask(&mut d, "g.test", "/next").await;
            let mut first = [0u8; 12];
            let refused = tokio::select! {
                read = d.read_exact(&mut first) => {
                    read.expect("an answer");
                    true
                }
                queued = eventually(Duration::from_secs(3), || gw.queued_requests() == 1) => {
                    assert!(queued, "flat {flat}: neither answered nor queued");
                    false
                }
            };
            if !refused {
                waiting = Some(d);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut d = waiting.unwrap_or_else(|| panic!("flat {flat}: slot and place given back"));
        up.release.add_permits(1);
        let (head, _) = answer(&mut a, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        let (head, _) = answer(&mut d, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        assert!(
            !up.heads().iter().any(|h| h.starts_with("GET /left ")),
            "flat {flat}: a request nobody waits for is not sent"
        );
    }
}

/// The budget for the whole request ends the wait for the upstream with
/// the nested path's 504 and count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_total_timeout_is_the_same_504() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let timeouts = json!({"response_header_ms": 5_000, "total_ms": 400});
        let (gw, addr) = start(flat, document(up.addr, json!({}), timeouts, json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
        }
        let before = gw.flat_served();
        let started = std::time::Instant::now();
        let (code, _) = get(&mut s, "h.test", "/hold").await;
        let took = started.elapsed();
        assert_eq!(code, 504, "flat {flat}");
        assert!(
            took >= Duration::from_millis(350) && took < Duration::from_millis(2_000),
            "flat {flat}: {took:?}"
        );
        if flat {
            assert_flat_served(&gw, before + 1);
        }
        assert_eq!(get(&mut s, "h.test", "/next").await.0, 200, "flat {flat}");
        seen.push((
            upstream_errors(&gw, "total_timeout"),
            counters(&gw, up.addr),
            up.connections.load(Ordering::SeqCst),
        ));
    }
    assert_eq!(seen[0], seen[1]);
    assert!(seen[0].0.ends_with(" 1"), "{}", seen[0].0);
}

/// On a TLS listener: served the same, with `https` told to the upstream,
/// and a host that the connection's certificate is not for is refused
/// (421) before the flat path or anything else asks an upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tls_listener_is_served_and_keeps_its_certificates_apart() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let (a, b) = (Recorder::start().await, Recorder::start().await);
        let dir = TempDir::new("flat-tls");
        let cert_a = self_signed(dir.path(), "a", &["a.example.com"]);
        let cert_b = self_signed(dir.path(), "b", &["b.example.com"]);
        let doc = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "https"}],
            "certificates": [
                {"name": "cert-a", "hosts": ["a.example.com"],
                 "cert_path": cert_a.cert_path, "key_path": cert_a.key_path},
                {"name": "cert-b", "hosts": ["b.example.com"],
                 "cert_path": cert_b.cert_path, "key_path": cert_b.key_path}
            ],
            "upstreams": [
                {"id": "ua", "tenant": "org-a", "targets": [{"address": a.addr.to_string()}]},
                {"id": "ub", "tenant": "org-b", "targets": [{"address": b.addr.to_string()}]}
            ],
            "routes": [
                {"id": "ra", "tenant": "org-a", "listeners": ["web"], "hosts": ["a.example.com"],
                 "action": {"type": "forward", "upstream": "ua"}},
                {"id": "rb", "tenant": "org-b", "listeners": ["web"], "hosts": ["b.example.com"],
                 "action": {"type": "forward", "upstream": "ub"}}
            ]
        });
        let (gw, addr) = start(flat, doc).await;
        let connector = tls_connector(&[&cert_a, &cert_b]);
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let name = rustls::pki_types::ServerName::try_from("a.example.com").expect("name");
        let mut s = connector.connect(name, tcp).await.expect("handshake");
        let mut got = Vec::new();
        for _ in 0..3 {
            got.push(get(&mut s, "a.example.com", "/").await);
        }
        if flat {
            assert_flat_served(&gw, 2);
        }
        let served = gw.flat_served();
        // The other tenant's host, on a connection set up for this one's
        // certificate.
        got.push(get(&mut s, "b.example.com", "/").await);
        assert_eq!(gw.flat_served(), served, "flat {flat}");
        assert!(b.heads().is_empty(), "flat {flat}: {:?}", b.heads());
        got.push(get(&mut s, "a.example.com", "/chunked").await);
        let counted: Vec<String> = counters(&gw, a.addr)
            .into_iter()
            .map(|l| l.replace(&b.addr.to_string(), "other"))
            .collect();
        seen.push((got, a.heads(), counted));
    }
    assert_eq!(seen[0], seen[1]);
    let codes: Vec<u16> = seen[0].0.iter().map(|(c, _)| *c).collect();
    assert_eq!(codes, [200, 200, 200, 421, 200]);
    let head = seen[0].1[1].to_ascii_lowercase();
    assert!(head.contains("x-forwarded-proto: https\r\n"), "{head}");
}

/// Behind a trusted proxy the client is the one the proxy names: what
/// the proxy sent in `X-Forwarded-For` is kept and added to, as on the
/// nested path; from anyone else it is replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trusted_proxys_forwarded_for_is_kept() {
    for trusted in [true, false] {
        let mut seen = Vec::new();
        for flat in [true, false] {
            let up = Recorder::start().await;
            let dir = TempDir::new("flat-xff");
            let path = dir.path().join("access.log");
            let mut doc = document(up.addr, json!({}), json!({}), json!([]));
            if trusted {
                doc["listeners"][0]["trusted_proxies"] = json!(["127.0.0.0/8"]);
            }
            let gw = Gateway::new(None);
            gw.set_http1_fast(true);
            gw.set_http1_flat(flat);
            let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
            gw.set_access_log(log.clone());
            gw.apply(config(doc)).await.expect("valid configuration");
            let addr = gw.listener_addr("web").await.expect("listener");
            let mut s = TcpStream::connect(addr).await.expect("connect");
            let req = b"GET /x HTTP/1.1\r\nHost: h.test\r\nX-Forwarded-For: 6.6.6.6, 198.51.100.7\r\nX-Forwarded-Proto: https\r\nX-Real-IP: 6.6.6.6\r\n\r\n";
            for _ in 0..3 {
                s.write_all(req).await.expect("request");
                let (head, _) = answer(&mut s, false).await;
                assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            }
            if flat {
                assert_flat_served(&gw, 2);
            }
            let lines = log_lines(&path, 3).await;
            seen.push((up.heads(), counters(&gw, up.addr), lines));
        }
        assert_eq!(seen[0], seen[1], "trusted {trusted}");
        let head = seen[0].0[2].to_ascii_lowercase();
        if trusted {
            assert!(
                head.contains("x-forwarded-for: 6.6.6.6, 198.51.100.7, 127.0.0.1\r\n"),
                "{head}"
            );
            assert_eq!(seen[0].2[2]["ClientHost"], "198.51.100.7");
        } else {
            assert!(head.contains("x-forwarded-for: 127.0.0.1\r\n"), "{head}");
            assert!(!head.contains("6.6.6.6"), "{head}");
            assert_eq!(seen[0].2[2]["ClientHost"], "127.0.0.1");
        }
    }
}

/// A configuration applied while a request waits for its upstream does
/// not change that request; the next one on the connection is served by
/// the new configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_does_not_change_a_request_in_flight() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let mut got = Vec::new();
        for _ in 0..2 {
            got.push(get(&mut s, "h.test", "/api/x").await.0);
        }
        let before = gw.flat_served();
        // Through the route with a rewrite and header rules.
        ask(&mut s, "h.test", "/api/hold").await;
        assert!(asked(&up, "/hold").await);
        if flat {
            assert_flat_served(&gw, before + 1);
        }
        // The new configuration: the route is gone, the plain one answers
        // for another host only.
        let mut next = document(up.addr, json!({}), json!({}), json!([]));
        next["routes"] = json!([{"id": "plain", "tenant": "t", "listeners": ["web"],
            "hosts": ["other.test"], "action": {"type": "forward", "upstream": "u"}}]);
        gw.apply(config(next)).await.expect("reload");
        up.release.add_permits(1);
        let (head, body) = answer(&mut s, false).await;
        assert!(head.starts_with("HTTP/1.1 200"), "flat {flat}: {head}");
        assert_eq!(body, b"held");
        // The old route's response rules still made this answer.
        assert!(
            head.to_ascii_lowercase().contains("x-route: ruled"),
            "flat {flat}: {head}"
        );
        got.push(get(&mut s, "h.test", "/api/x").await.0);
        got.push(get(&mut s, "other.test", "/").await.0);
        got.push(get(&mut s, "other.test", "/").await.0);
        seen.push((got, up.heads()));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0].0, [200, 200, 404, 200, 200]);
}

/// A kept upstream connection of hyper's exchange (left by a request with
/// a body) is not taken by the flat path: the request goes the nested
/// way on that connection, and no second connection is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hypers_kept_connection_is_left_to_the_nested_path() {
    let up = Recorder::start().await;
    let (gw, addr) = start(true, document(up.addr, json!({}), json!({}), json!([]))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for _ in 0..3 {
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
    }
    assert_flat_served(&gw, 2);
    // The connection of the gateway's own exchange is closed by the
    // upstream; the request with a body then opens hyper's.
    assert_eq!(get(&mut s, "h.test", "/close").await.0, 200);
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.write_all(b"POST /post HTTP/1.1\r\nHost: h.test\r\nContent-Length: 4\r\n\r\nbody")
        .await
        .expect("request");
    let (head, _) = answer(&mut s, false).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let served = gw.flat_served();
    for _ in 0..4 {
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
    }
    assert_eq!(
        gw.flat_served(),
        served,
        "hyper's connection was not leased"
    );
    assert_eq!(
        up.connections.load(Ordering::SeqCst),
        2,
        "and was used again"
    );
    assert_eq!(up.heads().len(), 9);
}

/// Bodies with a length (4 KiB, 256 KiB) and in chunks that come a moment
/// apart arrive whole and framed as on the nested path, a HEAD gets no
/// body, and the access log counts the same bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_of_every_framing_arrive_whole() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let dir = TempDir::new("flat-bodies");
        let path = dir.path().join("access.log");
        let gw = Gateway::new(None);
        gw.set_http1_fast(true);
        gw.set_http1_flat(flat);
        let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
        gw.set_access_log(log.clone());
        gw.apply(config(document(up.addr, json!({}), json!({}), json!([]))))
            .await
            .expect("valid configuration");
        let addr = gw.listener_addr("web").await.expect("listener");
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let mut got = Vec::new();
        for (method, path) in [
            ("GET", "/"),
            ("GET", "/k4"),
            ("GET", "/k256"),
            ("GET", "/stream"),
            ("HEAD", "/k4"),
            ("GET", "/api/k256"),
            ("GET", "/k4"),
        ] {
            let req = format!("{method} {path} HTTP/1.1\r\nHost: h.test\r\n\r\n");
            s.write_all(req.as_bytes()).await.expect("request");
            let (head, body) = answer(&mut s, method == "HEAD").await;
            got.push((comparable(&head), body));
        }
        if flat {
            // All but the first, and the one after the HEAD (its upstream
            // connection is not kept).
            assert_flat_served(&gw, 5);
        }
        let lines = log_lines(&path, 7).await;
        assert_eq!(log.dropped(), 0);
        let sizes: Vec<u64> = lines
            .iter()
            .map(|l| l["DownstreamContentSize"].as_u64().expect("size"))
            .collect();
        seen.push((got, sizes, lines, counters(&gw, up.addr)));
        assert_eq!(up.cut_short.load(Ordering::SeqCst), 0, "flat {flat}");
        // One, and a second after the HEAD.
        assert_eq!(up.connections.load(Ordering::SeqCst), 2, "flat {flat}");
    }
    assert_eq!(seen[0].0.len(), seen[1].0.len());
    for (i, (f, n)) in seen[0].0.iter().zip(&seen[1].0).enumerate() {
        assert_eq!(f.0, n.0, "head {i}");
        assert!(f.1 == n.1, "body {i}");
    }
    assert_eq!(seen[0].1, seen[1].1, "logged sizes");
    assert_eq!(seen[0].2, seen[1].2, "access log");
    assert_eq!(seen[0].3, seen[1].3, "counters");
    let got = &seen[0].0;
    assert!(got[1].1 == pattern(0, 4096));
    assert!(got[2].1 == pattern(0, 256 * 1024));
    let chunk = {
        let mut c = b"3e8\r\n".to_vec();
        c.extend_from_slice(&pattern(0, 1000));
        c.extend_from_slice(b"\r\n");
        c
    };
    let mut stream = chunk.repeat(5);
    stream.extend_from_slice(b"0\r\n\r\n");
    // The same bytes, whatever pieces they came in.
    let unchunked = |wire: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = wire;
        loop {
            let line = rest.windows(2).position(|w| w == b"\r\n").expect("size");
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..line]).expect("hex"), 16)
                .expect("size");
            if size == 0 {
                return out;
            }
            out.extend_from_slice(&rest[line + 2..line + 2 + size]);
            rest = &rest[line + 2 + size + 2..];
        }
    };
    assert!(unchunked(&got[3].1) == unchunked(&stream));
    assert!(got[4].1.is_empty());
    assert!(
        got[4]
            .0
            .iter()
            .any(|l| l.eq_ignore_ascii_case("content-length: 4096")),
        "{:?}",
        got[4].0
    );
    assert!(got[5].1 == pattern(0, 256 * 1024));
    assert_eq!(seen[0].1, [5, 4096, 262_144, 5000, 0, 262_144, 4096]);
}

/// A client that does not read holds the upstream back: nothing piles up
/// in the gateway, and what was sent arrives whole once the client reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_holds_the_upstream_back() {
    for flat in [true, false] {
        let up = Recorder::start().await;
        let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
        }
        let before = gw.flat_served();
        ask(&mut s, "h.test", "/huge").await;
        let mut buf = vec![0u8; 64 * 1024];
        let mut pending = Vec::new();
        let end = loop {
            let n = s.read(&mut buf).await.expect("read");
            assert!(n > 0, "flat {flat}: closed before a head");
            pending.extend_from_slice(&buf[..n]);
            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                break end + 4;
            }
        };
        let head = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
        assert!(head.contains(&format!("content-length: {HUGE}")), "{head}");
        if flat {
            assert_flat_served(&gw, before + 1);
        }
        // Not read for a while: the upstream cannot have sent it all.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            up.huge_sent.load(Ordering::SeqCst),
            0,
            "flat {flat}: 32 MiB were taken from the upstream with nobody reading"
        );
        let mut at = 0usize;
        let mut check = |bytes: &[u8]| {
            for (i, b) in bytes.iter().enumerate() {
                assert_eq!(
                    *b,
                    (((at + i) % PIECE) % 251) as u8,
                    "flat {flat}: byte {}",
                    at + i
                );
            }
            at += bytes.len();
        };
        check(&pending[end..]);
        let mut left = HUGE - (pending.len() - end);
        while left > 0 {
            let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf))
                .await
                .expect("the body goes on")
                .expect("read");
            assert!(n > 0, "flat {flat}: closed with {left} bytes to come");
            assert!(n <= left, "flat {flat}: more than announced");
            check(&buf[..n]);
            left -= n;
        }
        assert!(
            eventually(Duration::from_secs(3), || up
                .huge_sent
                .load(Ordering::SeqCst)
                == 1)
            .await
        );
        // The connections, the client's and the upstream's, go on.
        assert_eq!(get(&mut s, "h.test", "/").await.0, 200, "flat {flat}");
        assert_eq!(up.connections.load(Ordering::SeqCst), 1, "flat {flat}");
    }
}

/// A client that leaves in the middle of a body ends the upstream's
/// connection and gives its request slot back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_mid_body_frees_everything() {
    for flat in [true, false] {
        let up = Recorder::start().await;
        let limits = json!({"max_requests_per_client": 1});
        let (gw, addr) = start(flat, document(up.addr, limits, json!({}), json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
        }
        let before = gw.flat_served();
        ask(&mut s, "h.test", "/huge").await;
        let mut buf = vec![0u8; 64 * 1024];
        let mut read = 0;
        while read < 256 * 1024 {
            let n = s.read(&mut buf).await.expect("read");
            assert!(n > 0, "flat {flat}: closed early");
            read += n;
        }
        if flat {
            assert_flat_served(&gw, before + 1);
        }
        // The one slot is this request's.
        let mut other = TcpStream::connect(addr).await.expect("connect");
        assert_eq!(get(&mut other, "h.test", "/").await.0, 429, "flat {flat}");
        drop(s);
        assert!(
            eventually(Duration::from_secs(3), || up
                .cut_short
                .load(Ordering::SeqCst)
                == 1)
            .await,
            "flat {flat}: the upstream's connection ends with the client's"
        );
        let mut freed = false;
        for _ in 0..50 {
            let mut again = TcpStream::connect(addr).await.expect("connect");
            if get(&mut again, "h.test", "/").await.0 == 200 {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(freed, "flat {flat}: the request slot was given back");
        assert_eq!(up.huge_sent.load(Ordering::SeqCst), 0, "flat {flat}");
    }
}

/// An upstream that goes away in the middle of a body: the client gets
/// what came and then the end of its connection, never a response that
/// looks complete; the same bytes as on the nested path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_dies_mid_body_ends_the_clients_response() {
    for path in ["/die", "/die-chunked"] {
        let mut seen = Vec::new();
        for flat in [true, false] {
            let up = Recorder::start().await;
            let (gw, addr) = start(flat, document(up.addr, json!({}), json!({}), json!([]))).await;
            let mut s = TcpStream::connect(addr).await.expect("connect");
            for _ in 0..2 {
                assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
            }
            let before = gw.flat_served();
            ask(&mut s, "h.test", path).await;
            let mut all = Vec::new();
            let ended = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut all)).await;
            assert!(
                matches!(ended, Ok(Ok(_) | Err(_))),
                "{path}, flat {flat}: the client's connection was not ended"
            );
            if flat {
                assert_flat_served(&gw, before + 1);
            }
            let text = String::from_utf8_lossy(&all).into_owned();
            let (head, body) = text.split_once("\r\n\r\n").expect("a head");
            assert!(
                head.starts_with("HTTP/1.1 200"),
                "{path}, flat {flat}: {head}"
            );
            // A new connection is served: the target is not thought dead
            // for one broken body any more than on the nested path.
            let mut next = TcpStream::connect(addr).await.expect("connect");
            let after = get(&mut next, "h.test", "/").await.0;
            seen.push((
                comparable(head),
                body.to_owned(),
                after,
                counters(&gw, up.addr),
            ));
        }
        assert_eq!(seen[0], seen[1], "{path}");
        let body = &seen[0].1;
        assert!(body.contains("0123456789"), "{path}: {body:?}");
        assert!(!body.ends_with("0\r\n\r\n"), "{path}: {body:?}");
    }
}

/// An upstream that starts a body and then stalls is cut after
/// `response_body_idle_ms` and blamed for it, the same on both paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_stalls_is_cut_and_counted() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let timeouts = json!({"response_body_idle_ms": 300});
        let (gw, addr) = start(flat, document(up.addr, json!({}), timeouts, json!([]))).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            assert_eq!(get(&mut s, "h.test", "/").await.0, 200);
        }
        let served = gw.flat_served();
        ask(&mut s, "h.test", "/stall").await;
        let started = std::time::Instant::now();
        let mut all = Vec::new();
        let ended = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut all)).await;
        assert!(ended.is_ok(), "flat {flat}: the stalled body was not cut");
        assert!(
            started.elapsed() >= Duration::from_millis(250),
            "flat {flat}"
        );
        if flat {
            assert_flat_served(&gw, served + 1);
        }
        let text = String::from_utf8_lossy(&all).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").expect("a head");
        assert!(
            eventually(Duration::from_secs(3), || up
                .cut_short
                .load(Ordering::SeqCst)
                == 1)
            .await,
            "flat {flat}: the stalled connection is closed"
        );
        seen.push((comparable(head), body.to_owned(), counters(&gw, up.addr)));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[0].1, "0123456789");
    assert!(
        seen[0].2.iter().any(|l| l.contains("timeout")),
        "{:?}",
        seen[0].2
    );
}

/// What a route's access checks and the gateway's own protection refuse
/// is refused the same on a flat route, and what an upstream answers
/// that is no answer to the request (a switch of protocols nobody asked
/// for, bytes that are no head) becomes the same error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refusals_and_broken_answers_are_the_same() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let dir = TempDir::new("flat-refusals");
        let path = dir.path().join("access.log");
        let routes = json!([
            {"id": "listed", "tenant": "t", "listeners": ["web"], "hosts": ["listed.test"],
             "action": {"type": "forward", "upstream": "u"},
             "middlewares": {"ip_allowlist": ["203.0.113.0/24"]}},
            {"id": "guarded", "tenant": "t", "listeners": ["web"], "hosts": ["guarded.test"],
             "action": {"type": "forward", "upstream": "u"},
             "middlewares": {"login_guard": {"paths": ["/login"], "max_failures": 2,
                                             "window_seconds": 60, "ban_seconds": 60}}}
        ]);
        let limits = json!({"memory_shedding": {"interval_ms": 60000, "limit_bytes": 1u64 << 50}});
        let mut doc = document(up.addr, limits, json!({}), routes);
        doc["listeners"][0]["trusted_proxies"] = json!(["127.0.0.0/8"]);
        let gw = Gateway::new(None);
        gw.set_http1_fast(true);
        gw.set_http1_flat(flat);
        let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
        gw.set_access_log(log.clone());
        gw.apply(config(doc)).await.expect("valid configuration");
        let addr = gw.listener_addr("web").await.expect("listener");
        let mut got: Vec<(Vec<String>, String)> = Vec::new();
        let mut s = TcpStream::connect(addr).await.expect("connect");
        // One exchange on `s`, or on a new connection when the last
        // answer closed it.
        async fn send(
            s: &mut TcpStream,
            addr: SocketAddr,
            req: &str,
            got: &mut Vec<(Vec<String>, String)>,
        ) -> u16 {
            if s.write_all(req.as_bytes()).await.is_err() {
                *s = TcpStream::connect(addr).await.expect("connect");
                s.write_all(req.as_bytes()).await.expect("request");
            }
            let (head, body) = answer(s, false).await;
            let status = head[9..12].parse().expect("status");
            if head.to_ascii_lowercase().contains("connection: close") {
                *s = TcpStream::connect(addr).await.expect("connect");
            }
            got.push((
                comparable(&head),
                String::from_utf8_lossy(&body).into_owned(),
            ));
            status
        }
        let from = |host: &str, path: &str, ip: &str| {
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: {ip}\r\n\r\n")
        };
        // The allowlist: the routes are flat ones, and served as such.
        for _ in 0..3 {
            let req = from("listed.test", "/", "203.0.113.9");
            assert_eq!(send(&mut s, addr, &req, &mut got).await, 200);
        }
        if flat {
            assert_flat_served(&gw, 2);
        }
        let served = gw.flat_served();
        let req = from("listed.test", "/", "198.51.100.9");
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 403, "flat {flat}");
        // A refusal is not the upstream's to see.
        assert_eq!(gw.flat_served(), served, "flat {flat}");
        // Memory is short: shed, and served again when it is not.
        let pressure = gw.memory_pressure().clone();
        let reading = |used| ployrix_gateway::memory::Reading {
            used,
            limit: 1000,
            source: "cgroup",
        };
        pressure.observe(reading(950), 90, 80);
        let req = from("h.test", "/", "198.51.100.30");
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 503, "flat {flat}");
        pressure.observe(reading(100), 90, 80);
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 200, "flat {flat}");
        // Answers that are none.
        for path in ["/101", "/malformed"] {
            let before = gw.flat_served();
            // (A kept connection to the upstream, for the flat path.)
            for _ in 0..2 {
                let req = from("h.test", "/", "198.51.100.30");
                assert_eq!(send(&mut s, addr, &req, &mut got).await, 200);
            }
            let req = from("h.test", path, "198.51.100.30");
            let status = send(&mut s, addr, &req, &mut got).await;
            assert_eq!(status, 502, "{path}, flat {flat}");
            if flat {
                assert_flat_served(&gw, before + 2);
            }
        }
        // The login guard, last: its logins have a body, are the nested
        // path's, and leave the upstream's connection in hyper's hands.
        // Two failed logins (a login that is answered 200), then the
        // client is banned from the guarded paths.
        for _ in 0..2 {
            let req = "POST /login HTTP/1.1\r\nHost: guarded.test\r\nX-Forwarded-For: 198.51.100.20\r\nContent-Length: 5\r\n\r\npwd=x";
            assert_eq!(send(&mut s, addr, req, &mut got).await, 200, "flat {flat}");
        }
        let req = from("guarded.test", "/login", "198.51.100.20");
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 429, "flat {flat}");
        // Another client, and the banned one elsewhere on the site.
        let req = from("guarded.test", "/login", "198.51.100.21");
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 200, "flat {flat}");
        let req = from("guarded.test", "/", "198.51.100.20");
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 200, "flat {flat}");
        let req = from("h.test", "/", "198.51.100.30");
        assert_eq!(send(&mut s, addr, &req, &mut got).await, 200, "flat {flat}");
        let lines = log_lines(&path, got.len()).await;
        let heads: Vec<String> = up
            .heads()
            .iter()
            .map(|h| h.lines().next().unwrap_or_default().to_owned())
            .collect();
        seen.push((got, heads, lines, counters(&gw, up.addr)));
    }
    assert_eq!(seen[0].0, seen[1].0, "answers");
    assert_eq!(seen[0].1, seen[1].1, "what the upstream was asked");
    assert_eq!(seen[0].2, seen[1].2, "access log");
    assert_eq!(seen[0].3, seen[1].3, "counters");
}

/// A connection the gateway ends for a client that stopped reading,
/// while its request is still being served: what the request held (its
/// place on the route, the client's request slot) is given back and the
/// upstream's connection is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_expires_mid_request_frees_everything() {
    let mut seen = Vec::new();
    for flat in [true, false] {
        let up = Recorder::start().await;
        let gated = json!([{"id": "gated", "tenant": "t", "listeners": ["web"],
            "hosts": ["g.test"],
            "action": {"type": "forward", "upstream": "u"},
            "limits": {"max_in_flight": 1}}]);
        let limits = json!({"max_requests_per_client": 1, "client_write_timeout_ms": 300});
        let doc = document(up.addr, limits, json!({}), gated);
        let (gw, addr) = start(flat, doc).await;
        let mut s = TcpStream::connect(addr).await.expect("connect");
        for _ in 0..2 {
            assert_eq!(get(&mut s, "g.test", "/").await.0, 200);
        }
        let before = gw.flat_served();
        ask(&mut s, "g.test", "/huge").await;
        let mut head = [0u8; 12];
        s.read_exact(&mut head).await.expect("a head");
        assert_eq!(&head, b"HTTP/1.1 200");
        if flat {
            assert_flat_served(&gw, before + 1);
        }
        // The request holds the route's one place and the one slot.
        let mut other = TcpStream::connect(addr).await.expect("connect");
        let status = get(&mut other, "g.test", "/").await.0;
        assert!(matches!(status, 429 | 503), "flat {flat}: {status}");
        // Not read any further: the gateway gives the client up, and with
        // it the upstream's connection, mid-body.
        assert!(
            eventually(Duration::from_secs(5), || up
                .cut_short
                .load(Ordering::SeqCst)
                == 1)
            .await,
            "flat {flat}: the upstream's connection was closed"
        );
        assert_eq!(up.huge_sent.load(Ordering::SeqCst), 0, "flat {flat}");
        // The place and the slot are free again.
        let mut freed = false;
        for _ in 0..50 {
            let mut again = TcpStream::connect(addr).await.expect("connect");
            if get(&mut again, "g.test", "/").await.0 == 200 {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(freed, "flat {flat}: place and slot were given back");
        assert_eq!(gw.queued_requests(), 0);
        // The client's connection was ended by the gateway.
        let mut rest = vec![0u8; 64 * 1024];
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(s.read(&mut rest).await, Ok(0) | Err(_)) {
                    break;
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "flat {flat}: the client's connection ends");
        // The test's own connections are closed too, and the gateway has
        // seen it: the gauges are read at rest, not while one of them is
        // still being counted down.
        drop(other);
        drop(s);
        assert!(
            eventually(Duration::from_secs(5), || counters(&gw, up.addr)
                .iter()
                .any(|l| l == "gateway_connections_active{listener=\"web\"} 0"))
            .await,
            "flat {flat}: no connection is counted once all are closed"
        );
        let gauges: Vec<String> = counters(&gw, up.addr)
            .into_iter()
            .filter(|l| l.contains("in_flight") || l.contains("active") || l.contains("timeout"))
            .collect();
        seen.push(gauges);
    }
    assert_eq!(seen[0], seen[1], "what is in flight and what timed out");
}
