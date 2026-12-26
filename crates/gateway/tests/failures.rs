//! Failure injection: upstreams that hang, reset, cut responses short or
//! send malformed responses, and clients that send malformed headers. The
//! gateway must answer with a clear status, never hang and never pass the
//! damage on.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Reads the request and never answers.
    Hang,
    /// Reads the request and closes without a byte.
    Reset,
    /// Announces 100 bytes, sends 3 and closes.
    Truncated,
    /// Sends 300 header lines.
    TooManyHeaders,
    /// A header value with a bare CR (response splitting attempt).
    SplitHeader,
    /// Both Content-Length and Transfer-Encoding.
    DoubleFraming,
    /// Hop-by-hop headers that must not reach the client.
    HopByHop,
    /// Not HTTP at all.
    Garbage,
    /// An HTTP/1.0 response delimited by closing the connection.
    Http10,
}

/// A raw TCP backend that misbehaves as told.
async fn faulty(fault: Fault) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let reply: Vec<u8> = match fault {
                    Fault::Hang => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    Fault::Reset => return,
                    Fault::Truncated => {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc".to_vec()
                    }
                    Fault::TooManyHeaders => {
                        let mut r = b"HTTP/1.1 200 OK\r\n".to_vec();
                        for i in 0..300 {
                            r.extend_from_slice(format!("x-h{i}: v\r\n").as_bytes());
                        }
                        r.extend_from_slice(b"Content-Length: 2\r\n\r\nok");
                        r
                    }
                    Fault::SplitHeader => b"HTTP/1.1 200 OK\r\nX-A: a\rSet-Cookie: evil=1\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                    Fault::DoubleFraming => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".to_vec(),
                    Fault::HopByHop => b"HTTP/1.1 200 OK\r\nConnection: x-secret\r\nX-Secret: s\r\nKeep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                    Fault::Garbage => b"SSH-2.0-OpenSSH_9.0\r\n\r\n".to_vec(),
                    Fault::Http10 => b"HTTP/1.0 200 OK\r\nX-A: b\r\n\r\nold".to_vec(),
                };
                let _ = s.write_all(&reply).await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn gateway(target: SocketAddr) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}],
                       "timeouts": {"response_header_ms": 500}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, addr)
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n";

async fn through(fault: Fault) -> (String, Duration) {
    let (_gw, addr) = gateway(faulty(fault).await).await;
    let started = Instant::now();
    let out = raw(addr, GET, Duration::from_secs(5)).await;
    (out, started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hanging_upstream_times_out_with_504() {
    let (out, took) = through(Fault::Hang).await;
    assert!(out.starts_with("HTTP/1.1 504"), "{out}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resets_garbage_and_oversized_heads_are_502() {
    for f in [
        Fault::Reset,
        Fault::Garbage,
        Fault::TooManyHeaders,
        Fault::SplitHeader,
    ] {
        let (out, took) = through(f).await;
        assert!(out.starts_with("HTTP/1.1 502"), "{f:?}: {out}");
        assert!(
            !out.to_ascii_lowercase().contains("set-cookie"),
            "{f:?}: {out}"
        );
        assert!(took < Duration::from_secs(3), "{f:?}: {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_truncated_response_is_cut_off_not_completed() {
    let (out, took) = through(Fault::Truncated).await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    let body = out.split("\r\n\r\n").nth(1).unwrap_or_default();
    assert!(
        body.len() < 100,
        "the client never receives a padded body: {out}"
    );
    assert!(
        took < Duration::from_secs(3),
        "the connection is closed: {took:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_framing_and_hop_by_hop_headers_do_not_reach_the_client() {
    let (out, _) = through(Fault::DoubleFraming).await;
    let head = out
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if head.starts_with("http/1.1 200") {
        let cl = head.contains("content-length:");
        let te = head.contains("transfer-encoding:");
        assert!(!(cl && te), "one framing only: {out}");
    } else {
        assert!(head.starts_with("http/1.1 502"), "{out}");
    }

    let (out, _) = through(Fault::HopByHop).await;
    let head = out
        .split("\r\n\r\n")
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{out}");
    for h in ["x-secret", "keep-alive:", "proxy-connection"] {
        assert!(!head.contains(h), "{h} leaked: {out}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_client_headers_are_refused_before_any_upstream() {
    let backend = upstream("b").await;
    let (_gw, addr) = gateway(backend.addr).await;
    let bad: [&[u8]; 4] = [
        b"GET / HTTP/1.1\r\nHost: h.test\r\nX-A: a\rb\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h.test\r\nX-A: a\r\n b\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h.test\r\nBad Name: a\r\nConnection: close\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h.test\r\nX-A: a\0b\r\nConnection: close\r\n\r\n",
    ];
    for req in bad {
        let out = raw(addr, req, Duration::from_secs(2)).await;
        assert!(
            out.is_empty() || out.starts_with("HTTP/1.1 400"),
            "{:?}: {out}",
            String::from_utf8_lossy(req)
        );
    }
    assert_eq!(
        backend.hits.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "nothing reached the backend"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http10_upstream_is_answered_in_the_clients_version() {
    let (out, _) = through(Fault::Http10).await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        out.contains("\r\nold\r\n"),
        "the body arrives, re-framed: {out}"
    );
}

/// An application that keeps its connections, and ends one just when the
/// next request comes on it. What it does with a request is in the last
/// part of its path. On a connection that has carried one before:
/// - `closes`: it reads the request and closes the connection;
/// - `resets`: as well, by a reset;
/// - `begins`: it sends the start of an answer and closes;
/// - `hints`: it sends an interim answer and closes;
/// - `late`, `hangs`: it closes, `late` after a second and a half.
///
/// These are answered on a new one, but for `late` and `hangs`, which get
/// nothing there. On any connection:
/// - `never`: it closes without an answer;
/// - `third`: as well, but for the third time it is asked;
/// - all else is answered.
struct Leaving {
    addr: SocketAddr,
    /// The requests it has read, and the number of their connections.
    seen: Arc<Mutex<Vec<(usize, String)>>>,
    /// Requests without an answer whose connection the gateway ended.
    given_up: Arc<AtomicUsize>,
    listens: tokio::task::JoinHandle<()>,
}

impl Leaving {
    /// `steady`: one that answers everything.
    async fn start(steady: bool) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let given_up = Arc::new(AtomicUsize::new(0));
        let (all, gone) = (seen.clone(), given_up.clone());
        let listens = tokio::spawn(async move {
            let mut n = 0;
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(Self::serve(s, n, steady, all.clone(), gone.clone()));
                n += 1;
            }
        });
        Self {
            addr,
            seen,
            given_up,
            listens,
        }
    }

    async fn serve(
        mut s: TcpStream,
        n: usize,
        steady: bool,
        seen: Arc<Mutex<Vec<(usize, String)>>>,
        given_up: Arc<AtomicUsize>,
    ) {
        let mut kept = false;
        while let Some(request) = Self::read(&mut s).await {
            let mut line = request.split(' ');
            let head = line.next() == Some("HEAD");
            let path = line.next().unwrap_or_default().to_owned();
            let times = {
                let mut seen = seen.lock().expect("lock");
                seen.push((n, request));
                let asked = |r: &&(usize, String)| r.1.split(' ').nth(1) == Some(&path);
                seen.iter().filter(asked).count()
            };
            let path = path.split('?').next().unwrap_or_default();
            match path.rsplit('/').next().unwrap_or_default() {
                _ if steady => {}
                "closes" if kept => return,
                "resets" if kept => {
                    let s = socket2::SockRef::from(&s);
                    s.set_linger(Some(Duration::ZERO)).expect("option");
                    return;
                }
                "begins" if kept => {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncont").await;
                    return;
                }
                "hints" if kept => {
                    let hints = b"HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\n";
                    let _ = s.write_all(hints).await;
                    return;
                }
                "hangs" if kept => return,
                "late" if kept => return tokio::time::sleep(Duration::from_millis(1500)).await,
                "late" | "hangs" => {
                    let _ = s.read(&mut [0; 64]).await;
                    given_up.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                "never" => return,
                "third" if times < 3 => return,
                _ => {}
            }
            let body = if head { "" } else { "ok" };
            let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{body}");
            if s.write_all(answer.as_bytes()).await.is_err() {
                return;
            }
            kept = true;
        }
    }

    /// The next request, with its body.
    async fn read(s: &mut TcpStream) -> Option<String> {
        let mut got = String::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some((head, body)) = got.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .filter_map(|l| l.split_once(": "))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, n)| n.parse().expect("a length"));
                if body.len() >= length {
                    return Some(got);
                }
            }
            match s.read(&mut buf).await {
                Ok(n) if n > 0 => got.push_str(std::str::from_utf8(&buf[..n]).expect("text")),
                _ => return None,
            }
        }
    }

    /// The requests for a path that ends in `what`, and their connections.
    fn asked(&self, what: &str) -> Vec<(usize, String)> {
        let seen = self.seen.lock().expect("lock");
        let asked = |r: &&(usize, String)| {
            let path = r.1.split(' ').nth(1).unwrap_or_default();
            path.ends_with(what)
        };
        seen.iter().filter(asked).cloned().collect()
    }

    /// Takes no more connections. Those it has go on.
    async fn stops_listening(&mut self) {
        self.listens.abort();
        let _ = (&mut self.listens).await;
    }
}

/// The ways of a request through the gateway: with its own loop for the
/// client's connection or hyper's, and with the flat path or without.
const WAYS: [(bool, bool); 3] = [(false, false), (true, false), (true, true)];

/// A gateway before `targets`; `upstream` and `route` are added to theirs.
async fn before(
    (fast, flat): (bool, bool),
    targets: &[SocketAddr],
    upstream: Value,
    route: Value,
) -> (Arc<Gateway>, SocketAddr) {
    let targets: Vec<_> = targets
        .iter()
        .map(|t| json!({"address": t.to_string()}))
        .collect();
    let mut up = json!({"id": "u", "tenant": "t", "targets": targets});
    let mut r = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                       "action": {"type": "forward", "upstream": "u"}});
    for (all, more) in [(&mut up, upstream), (&mut r, route)] {
        for (k, v) in more.as_object().expect("an object") {
            all[k] = v.clone();
        }
    }
    let gw = Gateway::new(None);
    gw.set_http1_fast(fast);
    gw.set_http1_flat(flat);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                       "trusted_proxies": ["127.0.0.1/32"]}],
        "upstreams": [up],
        "routes": [r]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, addr)
}

/// The bytes of a request; `more`: header lines, and a body after an
/// empty line.
fn request(method: &str, path: &str, more: &str) -> String {
    let (lines, body) = more.split_once("\r\n\r\n").unwrap_or((more, ""));
    let lines = lines.trim_end();
    let end = if lines.is_empty() { "" } else { "\r\n" };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: h.test\r\nX-Forwarded-For: 203.0.113.9\r\n\
         Cookie: a=b; c=d\r\nConnection: close\r\n{lines}{end}\r\n{body}"
    )
}

/// The status of the answer, `0` when there is none.
async fn status(web: SocketAddr, method: &str, path: &str, more: &str) -> u16 {
    let out = raw(
        web,
        request(method, path, more).as_bytes(),
        Duration::from_secs(10),
    )
    .await;
    let code = out.split(' ').nth(1).and_then(|c| c.parse().ok());
    code.unwrap_or(0)
}

/// What the gateway counts as gone wrong: failed targets and retries.
fn troubles(gw: &Gateway) -> Vec<String> {
    let all = gw.metrics().encode();
    let trouble = |l: &&str| {
        (l.starts_with("gateway_upstream_errors_total") || l.starts_with("gateway_retries_total"))
            && !l.ends_with(" 0")
    };
    all.lines().filter(trouble).map(str::to_owned).collect()
}

/// Requests without a body that may be repeated. By the gateway's own
/// exchange the first two, by hyper's the others.
const REPEATABLE: [(&str, &str); 6] = [
    ("GET", ""),
    ("HEAD", ""),
    ("GET", "TE: trailers"),
    ("OPTIONS", ""),
    ("DELETE", ""),
    ("PUT", "Content-Length: 0"),
];

/// Requests that are sent once, whatever becomes of them.
const ONCE: [(&str, &str); 6] = [
    ("POST", "Content-Length: 4\r\n\r\nbody"),
    ("POST", "Content-Length: 0"),
    ("POST", ""),
    ("PATCH", ""),
    ("PUT", "Content-Length: 4\r\n\r\nbody"),
    ("GET", "Content-Length: 4\r\n\r\nbody"),
];

/// Applications close a connection that rests, and that may cross with the
/// next request on it. The visitor gets the answer all the same, and the
/// target has not failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_lost_with_a_kept_connection_is_answered() {
    for way in WAYS {
        // The connection was the gateway's own exchange's, or hyper's.
        for first in ["GET", "OPTIONS"] {
            for (method, more) in REPEATABLE {
                for path in ["/closes", "/resets"] {
                    let what = format!("{way:?}: {first}, then {method} {path} ({more})");
                    let app = Leaving::start(false).await;
                    // One failure would do.
                    let passive = json!({"passive_health": {"max_failures": 1}});
                    let (gw, web) = before(way, &[app.addr], passive, json!({})).await;
                    assert_eq!(status(web, first, "/", "").await, 200, "{what}");
                    assert_eq!(status(web, method, path, more).await, 200, "{what}");
                    let asked = app.asked(path);
                    let on: Vec<_> = asked.iter().map(|a| a.0).collect();
                    assert_eq!(on, [0, 1], "{what}: again, on a new connection");
                    assert_eq!(asked[0].1, asked[1].1, "{what}: the same request");
                    assert_eq!(troubles(&gw), [""; 0], "{what}");
                    assert_eq!(status(web, "GET", "/", "").await, 200, "{what}: after it");
                }
            }
        }
    }
}

/// The flat path is what the third of [`WAYS`] is about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_lost_on_the_flat_path_is_counted_once() {
    let app = Leaving::start(false).await;
    let (gw, web) = before((true, true), &[app.addr], json!({}), json!({})).await;
    assert_eq!(status(web, "GET", "/", "").await, 200);
    for n in 1..=3 {
        assert_eq!(status(web, "GET", "/closes", "").await, 200);
        assert_eq!(gw.flat_served(), n);
    }
    let all = gw.metrics().encode();
    let served = "gateway_requests_total{listener=\"web\",route=\"r\",code=\"2xx\"} 4";
    assert!(all.lines().any(|l| l == served), "{all}");
}

/// Sent a second time they might do twice what they do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_may_not_be_repeated_is_sent_once() {
    for way in WAYS {
        for (method, more) in ONCE {
            for path in ["/closes", "/resets"] {
                let what = format!("{way:?}: {method} {path} ({more})");
                let app = Leaving::start(false).await;
                let (gw, web) = before(way, &[app.addr], json!({}), json!({})).await;
                assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
                assert_eq!(status(web, method, path, more).await, 502, "{what}");
                let asked = app.asked(path);
                assert_eq!(asked.len(), 1, "{what}: {asked:?}");
                assert_eq!(troubles(&gw).len(), 1, "{what}: the target's failure");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_had_begun_is_not_asked_for_again() {
    for way in WAYS {
        for (method, more) in REPEATABLE {
            for path in ["/begins", "/hints"] {
                let what = format!("{way:?}: {method} {path} ({more})");
                let app = Leaving::start(false).await;
                let (_gw, web) = before(way, &[app.addr], json!({}), json!({})).await;
                assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
                assert_eq!(status(web, method, path, more).await, 502, "{what}");
                assert_eq!(app.asked(path).len(), 1, "{what}");
            }
        }
    }
}

/// The second time is the last one, and a new connection is not to be
/// blamed on a race.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_that_never_answers_is_asked_twice() {
    for way in WAYS {
        for (method, more) in REPEATABLE {
            let what = format!("{way:?}: {method} ({more})");
            let app = Leaving::start(false).await;
            let (gw, web) = before(way, &[app.addr], json!({}), json!({})).await;
            assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
            assert_eq!(status(web, method, "/never", more).await, 502, "{what}");
            assert_eq!(app.asked("/never").len(), 2, "{what}");
            let failed = ["gateway_upstream_errors_total{upstream=\"u\",kind=\"protocol\"} 1"];
            assert_eq!(troubles(&gw), failed, "{what}");
            // No connection is left.
            assert_eq!(status(web, method, "/never", more).await, 502, "{what}");
            assert_eq!(app.asked("/never").len(), 3, "{what}");
        }
    }
}

/// An application that went away with all of its connections: its requests
/// go to another target, as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_goes_elsewhere_when_its_target_is_gone() {
    // Done twice to a request, these show.
    let route = json!({"path_prefix": "/api",
        "action": {"type": "forward", "upstream": "u",
                   "rewrite": {"type": "replace_prefix", "with": "/"}},
        "middlewares": {"request_headers": {"x-added": "yes", "cookie": ""}}});
    for way in WAYS {
        for (method, more) in REPEATABLE {
            let what = format!("{way:?}: {method} ({more})");
            let (mut one, two) = (Leaving::start(false).await, Leaving::start(true).await);
            let targets = [one.addr, two.addr];
            let (_gw, web) = before(way, &targets, json!({}), route.clone()).await;
            for _ in 0..4 {
                assert_eq!(status(web, "GET", "/api/", "").await, 200, "{what}");
            }
            assert!(!one.asked("/").is_empty(), "{what}: has a connection");
            one.stops_listening().await;
            // Each of them has its turn.
            for n in 0..4 {
                let path = format!("/api/api/{n}/closes");
                assert_eq!(status(web, method, &path, more).await, 200, "{what}");
            }
            let lost = one.asked("/closes");
            assert_eq!(lost.len(), 1, "{what}: {lost:?}");
            let path = lost[0].1.split(' ').nth(1).expect("a path");
            assert!(path.starts_with("/api/"), "{what}: {path}");
            let there = two.asked(path);
            assert_eq!(there.len(), 1, "{what}: {there:?}");
            assert_eq!(lost[0].1, there[0].1, "{what}: the same request");
            assert_eq!(two.asked("/closes").len(), 4, "{what}");
        }
    }
}

/// It may be the request that ends the application. Then it must not take
/// one target after the other with it, each by the connection kept there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_is_sent_twice_at_most() {
    for way in WAYS {
        for method in ["GET", "OPTIONS"] {
            let what = format!("{way:?}: {method}");
            let (mut one, two) = (Leaving::start(false).await, Leaving::start(false).await);
            // Both stay in turn, whatever becomes of their requests.
            let passive = json!({"passive_health": {"max_failures": 100}});
            let (_gw, web) = before(way, &[one.addr, two.addr], passive, json!({})).await;
            for _ in 0..4 {
                assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
            }
            assert!(!one.asked("/").is_empty(), "{what}: has a connection");
            one.stops_listening().await;
            for n in 0..4 {
                // The second one has a connection again.
                for _ in 0..2 {
                    assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
                }
                let path = format!("/{n}/never");
                assert_eq!(status(web, method, &path, "").await, 502, "{what}");
                let (there, here) = (one.asked(&path).len(), two.asked(&path).len());
                assert!(there + here <= 2, "{what}: {there} and {here} times");
            }
            assert_eq!(one.asked("/never").len(), 1, "{what}: lost there");
        }
    }
}

/// A retry policy is for targets that fail. What was lost with a kept
/// connection costs it nothing, neither of its budget nor of its attempts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_costs_a_retry_policy_nothing() {
    let policy = |more: Value| {
        let mut p = json!({"attempts": 2, "backoff_ms": 0, "max_backoff_ms": 0});
        for (k, v) in more.as_object().expect("an object") {
            p[k] = v.clone();
        }
        json!({"retry": p})
    };
    for way in WAYS {
        for (method, more) in [("GET", ""), ("OPTIONS", "")] {
            let what = format!("{way:?}: {method}");
            let app = Leaving::start(false).await;
            // A budget that allows no retry.
            let route = policy(json!({"budget_percent": 1, "min_retries_per_second": 0}));
            let (gw, web) = before(way, &[app.addr], json!({}), route).await;
            assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
            assert_eq!(status(web, method, "/closes", more).await, 200, "{what}");
            assert_eq!(troubles(&gw), [""; 0], "{what}");

            // Lost, then failed, then the policy's second attempt.
            let app = Leaving::start(false).await;
            let (gw, web) = before(way, &[app.addr], json!({}), policy(json!({}))).await;
            assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
            assert_eq!(status(web, method, "/third", more).await, 200, "{what}");
            let troubles = troubles(&gw);
            assert_eq!(troubles.len(), 2, "{what}: {troubles:?}");
            let retried = "gateway_retries_total{route=\"r\",outcome=\"connect\"} 1";
            assert!(
                troubles.iter().any(|l| l == retried),
                "{what}: {troubles:?}"
            );
        }
    }
}

/// The time limits are for both tries together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_has_no_more_time_than_others() {
    let mut all = tokio::task::JoinSet::new();
    for way in WAYS {
        for limit in [
            json!({"response_header_ms": 3000}),
            json!({"response_header_ms": 20_000, "total_ms": 3000}),
        ] {
            for method in ["GET", "OPTIONS"] {
                let limit = json!({"timeouts": limit});
                all.spawn(async move {
                    let what = format!("{way:?}: {method}, {limit}");
                    let app = Leaving::start(false).await;
                    let (_gw, web) = before(way, &[app.addr], limit, json!({})).await;
                    assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
                    let began = Instant::now();
                    assert_eq!(status(web, method, "/late", "").await, 504, "{what}");
                    let took = began.elapsed();
                    // It was lost after half of the time.
                    let time = Duration::from_millis(3000)..Duration::from_millis(4400);
                    assert!(time.contains(&took), "{what}: {took:?}");
                    assert_eq!(app.asked("/late").len(), 2, "{what}");
                });
            }
        }
    }
    while let Some(done) = all.join_next().await {
        done.expect("as it should be");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_ends_the_second_try_too() {
    for way in WAYS {
        for method in ["GET", "OPTIONS"] {
            let what = format!("{way:?}: {method}");
            let app = Leaving::start(false).await;
            let (gw, web) = before(way, &[app.addr], json!({}), json!({})).await;
            assert_eq!(status(web, "GET", "/", "").await, 200, "{what}");
            let mut client = TcpStream::connect(web).await.expect("connect");
            let sent = request(method, "/hangs", "");
            client.write_all(sent.as_bytes()).await.expect("sent");
            let wait = Duration::from_secs(5);
            let again = || app.asked("/hangs").len() == 2;
            assert!(eventually(wait, again).await, "{what}: asked again");
            assert_eq!(app.given_up.load(Ordering::SeqCst), 0, "{what}");
            drop(client);
            let given_up = || app.given_up.load(Ordering::SeqCst) == 1;
            assert!(eventually(wait, given_up).await, "{what}: given up");
            assert_eq!(troubles(&gw), [""; 0], "{what}");
        }
    }
}
