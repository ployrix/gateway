//! Idle client connections (G-SEC-02): `limits.idle_connection_timeout_ms`
//! closes HTTP/1.1 keep-alive and HTTP/2 connections with no request in
//! flight so their listener slot is reused, and it alone does: the header
//! timeout bounds a head that has begun and a connection's first one, not
//! the wait between two requests.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn http(target: SocketAddr, limits: Value) -> Value {
    json!({
        "version": 1,
        "limits": limits,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

async fn start(cfg: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, addr)
}

/// Sends one keep-alive request and reads its whole answer (the test
/// upstream answers with its name and a Content-Length).
async fn h1_request(s: &mut TcpStream) -> String {
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = s.read(&mut buf).await.expect("answer");
        assert!(n > 0, "closed before the answer ended");
        out.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&out);
        if let Some(end) = text.find("\r\n\r\n") {
            let len: usize = text[..end]
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|v| v.trim().parse().expect("length"))
                })
                .expect("content-length");
            if out.len() >= end + 4 + len {
                return text.into_owned();
            }
        }
    }
}

/// How long until the peer closes `s` (None: still open after `wait`).
async fn closes_within(s: &mut TcpStream, wait: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut buf = [0u8; 256];
    tokio::time::timeout(wait, async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .ok()
    .map(|()| started.elapsed())
}

type H2Sender = hyper::client::conn::http2::SendRequest<http_body_util::Empty<bytes::Bytes>>;

/// An HTTP/2 (prior knowledge) connection that answered one request; the
/// task resolves when the gateway closes the connection.
async fn h2_connection(addr: SocketAddr) -> (H2Sender, tokio::task::JoinHandle<()>) {
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tcp),
    )
    .await
    .expect("h2 handshake");
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("http://h.test/")
        .body(http_body_util::Empty::new())
        .expect("request");
    let resp = send.send_request(req).await.expect("response");
    assert_eq!(resp.status(), http::StatusCode::OK);
    let _ = http_body_util::BodyExt::collect(resp.into_body()).await;
    (send, task)
}

/// With the idle timeout off an idle connection stays, whatever its
/// protocol, and still serves. A connection that never sends a request is
/// closed by the header timeout all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_idle_timeout_idle_connections_stay() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"request_header_timeout_ms": 400, "idle_connection_timeout_ms": 0}),
    ))
    .await;

    let mut s = TcpStream::connect(addr).await.expect("connect");
    assert!(h1_request(&mut s).await.starts_with("HTTP/1.1 200"));
    let (_send, task) = h2_connection(addr).await;
    let mut silent = TcpStream::connect(addr).await.expect("connect");
    let closed = closes_within(&mut silent, Duration::from_secs(3))
        .await
        .expect("a connection without a request is closed by the header timeout");
    assert!(closed < Duration::from_millis(1500), "{closed:?}");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(h1_request(&mut s).await.starts_with("HTTP/1.1 200"));
    assert!(!task.is_finished(), "HTTP/2");
}

trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Conn for T {}

/// How a client reaches the gateway in the tests below.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Via {
    Plain,
    TlsAlpn,
    /// What many load balancers and health checks do.
    TlsNoAlpn,
}

/// A gateway with a 700 ms header and a 2.5 s idle timeout, reached `via`,
/// its own HTTP/1.1 loop on or off (`own`).
struct Setup {
    _gw: Arc<Gateway>,
    _dir: TempDir,
    _up: Upstream,
    addr: SocketAddr,
    tls: Option<tokio_rustls::TlsConnector>,
}

const HEAD: Duration = Duration::from_millis(700);
const IDLE: Duration = Duration::from_millis(2500);

impl Setup {
    async fn new(via: Via, own: bool) -> Self {
        let alpn: &[&[u8]] = match via {
            Via::TlsAlpn => &[b"http/1.1"],
            _ => &[],
        };
        Self::with_alpn(via, own, alpn).await
    }

    async fn with_alpn(via: Via, own: bool, alpn: &[&[u8]]) -> Self {
        let up = upstream("one").await;
        let dir = TempDir::new("idle");
        let mut cfg = http(
            up.addr,
            json!({"request_header_timeout_ms": 700, "idle_connection_timeout_ms": 2500}),
        );
        let mut tls = None;
        if via != Via::Plain {
            let cert = self_signed(dir.path(), "h", &["h.test"]);
            cfg["listeners"][0]["protocol"] = json!("https");
            cfg["certificates"] = json!([{"name": "site", "hosts": ["h.test"],
                "cert_path": cert.cert_path, "key_path": cert.key_path}]);
            tls = Some(tls_connector_alpn(&[&cert], alpn));
        }
        let gw = Gateway::new(None);
        gw.set_http1_fast(own);
        gw.apply(config(cfg)).await.expect("valid configuration");
        let addr = gw.listener_addr("web").await.expect("listener");
        Self {
            _gw: gw,
            _dir: dir,
            _up: up,
            addr,
            tls,
        }
    }

    async fn connect(&self) -> Box<dyn Conn> {
        let tcp = TcpStream::connect(self.addr).await.expect("connect");
        match &self.tls {
            None => Box::new(tcp),
            Some(tls) => {
                let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
                Box::new(tls.connect(name, tcp).await.expect("handshake"))
            }
        }
    }
}

/// Sends `req` and reads its whole answer.
#[track_caller]
fn ask<'a>(s: &'a mut Box<dyn Conn>, req: &'a [u8]) -> impl Future<Output = String> + Send + 'a {
    let from = std::panic::Location::caller().line();
    async move {
        s.write_all(req).await.expect("request");
        s.flush().await.expect("flush");
        answer(s, from).await
    }
}

/// `from`: the line that asked, for the failure message.
async fn answer(s: &mut Box<dyn Conn>, from: u32) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("line {from}: no answer in time"))
            .unwrap_or_else(|e| panic!("line {from}: {e}"));
        assert!(n > 0, "line {from}: closed before the answer ended");
        out.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
        if let Some((head, body)) = text.split_once("\r\n\r\n")
            && let Some(len) = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
            && body.len() >= len.trim().parse::<usize>().expect("length")
        {
            return text;
        }
    }
}

/// When the gateway closes `s`, from now; panics if it does not.
async fn closes(s: &mut Box<dyn Conn>) -> Duration {
    let started = Instant::now();
    let mut buf = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(8), async {
        while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
    })
    .await
    .expect("the connection is still open");
    started.elapsed()
}

fn about(took: Duration, want: Duration) -> bool {
    took + Duration::from_millis(60) >= want && took < want + Duration::from_millis(1200)
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";
/// Not of the shape the gateway's own loop serves: hyper's.
const GET_KEEP: &[u8] = b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: keep-alive\r\n\r\n";

/// Requests hyper serves, answered (404) without their body being read.
const UNREAD: [&[u8]; 2] = [
    b"POST / HTTP/1.1\r\nHost: other.test\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nhi",
    b"POST / HTTP/1.1\r\nHost: other.test\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
];

/// A keep-alive connection idle for longer than the header timeout still
/// serves; it is closed after the idle timeout, counted from its last
/// answer; and a head has the header timeout from its first byte, once.
async fn idle_and_heads(via: Via, own: bool) {
    let g = Setup::new(via, own).await;
    let case = format!("{via:?}, own loop {own}");
    let longer_than_a_head = HEAD + Duration::from_millis(700);
    let kept = async {
        for req in [GET, GET_KEEP] {
            let mut s = g.connect().await;
            for round in 0..3 {
                let a = ask(&mut s, req).await;
                assert!(a.contains(" 200 "), "{case} {round}: {a}");
                tokio::time::sleep(longer_than_a_head).await;
            }
            ask(&mut s, req).await;
            let took = closes(&mut s).await;
            assert!(about(took, IDLE), "{case}, idle: {took:?}");
        }
    };
    let unread = async {
        for req in UNREAD {
            let mut s = g.connect().await;
            assert!(!ask(&mut s, req).await.contains(" 200 "), "{case}");
            tokio::time::sleep(longer_than_a_head).await;
            // The connection is whole: the next request is not the body.
            assert!(ask(&mut s, GET_KEEP).await.contains(" 200 "), "{case}");
            let took = closes(&mut s).await;
            assert!(about(took, IDLE), "{case}, after an unread body: {took:?}");
            // A head that stalls there is due like any other.
            let mut s = g.connect().await;
            ask(&mut s, req).await;
            tokio::time::sleep(longer_than_a_head).await;
            s.write_all(b"GET / HT").await.expect("part");
            s.flush().await.expect("flush");
            let took = closes(&mut s).await;
            assert!(about(took, HEAD), "{case}, stalled after it: {took:?}");
            // Also one whose first part came in one piece with the request
            // before it: noticed when the connection is parked.
            let mut s = g.connect().await;
            ask(&mut s, &[req, b"GET / HT"].concat()).await;
            let took = closes(&mut s).await;
            assert!(
                took < IDLE - Duration::from_millis(300),
                "{case}, sent along: {took:?}"
            );
        }
    };
    let blank = async {
        for req in [GET, GET_KEEP] {
            // An empty line after a request begins no head.
            let mut s = g.connect().await;
            ask(&mut s, req).await;
            s.write_all(b"\r\n").await.expect("line");
            s.flush().await.expect("flush");
            tokio::time::sleep(longer_than_a_head).await;
            assert!(ask(&mut s, req).await.contains(" 200 "), "{case}, blank");
            // The same once the connection is parked.
            tokio::time::sleep(Duration::from_millis(600)).await;
            s.write_all(b"\r\n").await.expect("line");
            s.flush().await.expect("flush");
            tokio::time::sleep(longer_than_a_head).await;
            assert!(
                ask(&mut s, req).await.contains(" 200 "),
                "{case}, parked, blank"
            );
        }
        // Nor do empty lines keep an idle connection open.
        let mut s = g.connect().await;
        ask(&mut s, GET).await;
        let started = Instant::now();
        while started.elapsed() < IDLE * 3 {
            if s.write_all(b"\r\n").await.is_err() || s.flush().await.is_err() {
                break;
            }
            let mut b = [0u8; 1];
            if let Ok(r) = tokio::time::timeout(Duration::from_millis(300), s.read(&mut b)).await {
                assert!(!matches!(r, Ok(n) if n > 0), "{case}, blank lines answered");
                break;
            }
        }
        let took = started.elapsed();
        assert!(
            took < IDLE + Duration::from_millis(1200),
            "{case}, blank lines: {took:?}"
        );
    };
    let stalled = async {
        let mut s = g.connect().await;
        ask(&mut s, GET).await;
        tokio::time::sleep(longer_than_a_head).await;
        let started = Instant::now();
        // A byte now and then buys no time.
        s.write_all(b"GET / HT").await.expect("part");
        s.flush().await.expect("flush");
        tokio::time::sleep(HEAD / 2).await;
        s.write_all(b"T").await.expect("byte");
        s.flush().await.expect("flush");
        closes(&mut s).await;
        let took = started.elapsed();
        assert!(about(took, HEAD), "{case}, stalled head: {took:?}");
    };
    let slow_but_in_time = async {
        let mut s = g.connect().await;
        ask(&mut s, GET).await;
        // Begun just before the idle timeout, whole just after it.
        tokio::time::sleep(IDLE - Duration::from_millis(250)).await;
        s.write_all(&GET[..9]).await.expect("part");
        s.flush().await.expect("flush");
        tokio::time::sleep(Duration::from_millis(450)).await;
        let a = ask(&mut s, &GET[9..]).await;
        assert!(a.contains(" 200 "), "{case}, slow head: {a}");
    };
    let first = async {
        // Nothing sent, and a first head that stalls after one byte (one
        // that could still become the HTTP/2 preface).
        let mut silent = g.connect().await;
        let took = closes(&mut silent).await;
        assert!(about(took, HEAD), "{case}, silent: {took:?}");
        let mut s = g.connect().await;
        s.write_all(b"P").await.expect("byte");
        s.flush().await.expect("flush");
        let took = closes(&mut s).await;
        assert!(about(took, HEAD), "{case}, first head: {took:?}");
        // Each part just in time for a deadline that began anew.
        let mut s = g.connect().await;
        let started = Instant::now();
        for part in [&b"P"[..], b"OST / HT", b"TP/1.1\r\n"] {
            tokio::time::sleep(HEAD * 4 / 10).await;
            if s.write_all(part).await.is_err() || s.flush().await.is_err() {
                break;
            }
        }
        closes(&mut s).await;
        let took = started.elapsed();
        assert!(
            took < HEAD * 17 / 10,
            "{case}, first head in parts: {took:?}"
        );
        // The same byte, then the rest: a request like any other, which
        // idles as long as any other.
        let mut s = g.connect().await;
        let post = b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nhi";
        s.write_all(&post[..1]).await.expect("byte");
        s.flush().await.expect("flush");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(ask(&mut s, &post[1..]).await.contains(" 200 "), "{case}");
        tokio::time::sleep(longer_than_a_head).await;
        assert!(ask(&mut s, GET).await.contains(" 200 "), "{case}");
    };
    tokio::join!(kept, unread, blank, stalled, slow_but_in_time, first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_connections_idle_apart_from_the_header_timeout() {
    tokio::join!(
        idle_and_heads(Via::Plain, true),
        idle_and_heads(Via::Plain, false)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_connections_idle_apart_from_the_header_timeout() {
    tokio::join!(
        idle_and_heads(Via::TlsAlpn, true),
        idle_and_heads(Via::TlsAlpn, false)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_connections_without_alpn_idle_apart_from_the_header_timeout() {
    tokio::join!(
        idle_and_heads(Via::TlsNoAlpn, true),
        idle_and_heads(Via::TlsNoAlpn, false)
    );
}

/// An upstream whose every answer is `len` bytes long and may be cached.
async fn big_upstream(len: usize) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: max-age=600\r\nContent-Length: {len}\r\n\r\n"
                    );
                    if s.write_all(head.as_bytes()).await.is_err()
                        || s.write_all(&vec![b'x'; len]).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

const BIG: usize = 12 * 1024 * 1024;

/// A gateway that answers `GET /` from its cache, in one piece of [`BIG`]
/// bytes: far more than the sockets hold, so all of it is in hyper's hands
/// while most of it still waits for the client.
async fn serving_big(own: bool, limits: Value) -> (Arc<Gateway>, SocketAddr) {
    let mut cfg = http(big_upstream(BIG).await, limits);
    cfg["cache"] = json!({"memory_bytes": 256 * 1024 * 1024, "max_object_bytes": 64 * 1024 * 1024});
    cfg["routes"][0]["middlewares"] = json!({"cache": {"default_ttl_seconds": 600}});
    let gw = Gateway::new(None);
    gw.set_http1_fast(own);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    let mut s: Box<dyn Conn> = Box::new(TcpStream::connect(addr).await.expect("connect"));
    s.write_all(GET_KEEP).await.expect("request");
    let (got, _) = read_for(&mut s, BIG, Duration::from_secs(20)).await;
    assert!(got >= BIG, "the answer to keep: {got}");
    (gw, addr)
}

/// Reads until `want` bytes are in, the connection ends (true) or `wait`
/// is over.
async fn read_for(s: &mut Box<dyn Conn>, want: usize, wait: Duration) -> (usize, bool) {
    let mut got = 0;
    let mut buf = vec![0u8; 256 * 1024];
    let ended = tokio::time::timeout(wait, async {
        while got < want {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(n) => got += n,
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    (got, ended)
}

/// A client that sends its next request, or a part of it, while the end of
/// an answer is still on its way to it gets that answer whole: the next
/// head's time starts when the answer is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_next_head_sent_early_does_not_cut_the_answer_before_it() {
    for own in [true, false] {
        let (_gw, addr) = serving_big(
            own,
            json!({"request_header_timeout_ms": 500, "client_write_timeout_ms": 30_000}),
        )
        .await;
        for early in [GET_KEEP, GET, b"GET / HT"] {
            let mut s: Box<dyn Conn> = Box::new(TcpStream::connect(addr).await.expect("connect"));
            s.write_all(GET_KEEP).await.expect("request");
            tokio::time::sleep(Duration::from_millis(300)).await;
            s.write_all(early).await.expect("early");
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let whole = if early.ends_with(b"\r\n\r\n") { 2 } else { 1 };
            let (got, ended) = read_for(&mut s, BIG * whole, Duration::from_secs(20)).await;
            let case = format!("own loop {own}, {:?}", String::from_utf8_lossy(early));
            assert!(got >= BIG * whole, "{case}: {got} bytes, ended: {ended}");
            if whole == 1 {
                let took = closes(&mut s).await;
                assert!(took < Duration::from_secs(2), "{case}, the part: {took:?}");
            }
        }
    }
}

/// A client that takes nothing of the end of an answer is dropped after the
/// write timeout, also where no idle timeout would do it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_unread_end_of_an_answer_is_bounded_by_the_write_timeout() {
    for own in [true, false] {
        let (_gw, addr) = serving_big(
            own,
            json!({"idle_connection_timeout_ms": 0, "client_write_timeout_ms": 700}),
        )
        .await;
        for req in [GET, GET_KEEP] {
            let mut s: Box<dyn Conn> = Box::new(TcpStream::connect(addr).await.expect("connect"));
            s.write_all(req).await.expect("request");
            tokio::time::sleep(Duration::from_millis(2500)).await;
            let (got, ended) = read_for(&mut s, BIG, Duration::from_secs(5)).await;
            assert!(ended && got < BIG, "own loop {own}: {got} bytes, {ended}");
        }
    }
}

/// A connection whose client takes little ahead of its reading, so that
/// steady reading is steady on the wire too.
async fn small_buffer(addr: SocketAddr) -> Box<dyn Conn> {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(64 * 1024).expect("buffer");
    Box::new(socket.connect(addr).await.expect("connect"))
}

/// How long the slow readers below take for an answer.
const SLOWLY: Duration = Duration::from_millis(3200);

/// A client that takes a long answer slowly but steadily gets all of it,
/// however short the timeouts are; then its connection is as good as any,
/// and idle from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_but_steady_reader_gets_the_whole_answer() {
    const STEPS: u32 = 40;
    let read = |own: bool, idle: u64, write: u64| async move {
        let (_gw, addr) = serving_big(
            own,
            json!({"idle_connection_timeout_ms": idle, "client_write_timeout_ms": write}),
        )
        .await;
        for req in [GET, GET_KEEP] {
            let case = format!("own loop {own}, idle {idle}, write {write}");
            let mut s = small_buffer(addr).await;
            s.write_all(req).await.expect("request");
            let mut got = 0;
            while got < BIG {
                tokio::time::sleep(SLOWLY / STEPS).await;
                let want = (BIG / STEPS as usize).min(BIG - got);
                let (n, ended) = read_for(&mut s, want, Duration::from_secs(5)).await;
                got += n;
                assert!(!ended, "{case}: cut after {got}");
            }
            s.write_all(req).await.expect("the next request");
            let (n, _) = read_for(&mut s, BIG, Duration::from_secs(20)).await;
            assert!(n >= BIG, "{case}: the next answer, {n} bytes");
            if idle > 0 {
                let took = closes(&mut s).await;
                assert!(about(took, Duration::from_millis(idle)), "{case}: {took:?}");
            }
        }
    };
    tokio::join!(
        read(true, 900, 30_000),
        read(false, 900, 30_000),
        read(true, 900, 900),
        read(false, 900, 900),
        read(true, 0, 900),
        read(false, 0, 900),
    );
}

/// The same over HTTP/2, where nothing but the pieces handed out tells
/// how the client gets on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_but_steady_http2_reader_gets_the_whole_answer() {
    use http_body_util::BodyExt;
    let (_gw, addr) = serving_big(
        true,
        json!({"idle_connection_timeout_ms": 900, "client_write_timeout_ms": 900}),
    )
    .await;
    let (mut send, task) = h2_connection(addr).await;
    let req = http::Request::get("http://h.test/")
        .body(http_body_util::Empty::new())
        .expect("request");
    let mut body = send.send_request(req).await.expect("response").into_body();
    let (started, mut got) = (Instant::now(), 0usize);
    while let Some(frame) = body.frame().await {
        let frame = frame.unwrap_or_else(|e| panic!("cut after {got}: {e}"));
        got += frame.data_ref().map_or(0, bytes::Bytes::len);
        let due = SLOWLY.mul_f64(got as f64 / BIG as f64);
        tokio::time::sleep(due.saturating_sub(started.elapsed())).await;
    }
    assert_eq!(got, BIG);
    assert!(started.elapsed() >= SLOWLY * 9 / 10, "read slowly");
    tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .expect("closed once idle")
        .expect("the connection's task");
}

/// A socket that is read no faster than `rate` bytes per second, however
/// much its reader has room for.
struct Slowly {
    inner: TcpStream,
    rate: f64,
    due: std::pin::Pin<Box<tokio::time::Sleep>>,
}

impl tokio::io::AsyncRead for Slowly {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.due.as_mut().poll(cx));
        let mut bytes = [0u8; 16 * 1024];
        let room = bytes.len().min(buf.remaining());
        let mut part = tokio::io::ReadBuf::new(&mut bytes[..room]);
        std::task::ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut part))?;
        let n = part.filled().len();
        buf.put_slice(part.filled());
        let next = this.due.deadline() + Duration::from_secs_f64(n as f64 / this.rate);
        this.due.as_mut().reset(next);
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for Slowly {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// An HTTP/2 client with room for `window` bytes per stream that reads its
/// socket at `rate` bytes per second.
async fn h2_client(addr: SocketAddr, window: u32, rate: f64) -> (H2Sender, JoinHandle<()>) {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(64 * 1024).expect("buffer");
    let io = Slowly {
        inner: socket.connect(addr).await.expect("connect"),
        rate,
        due: Box::pin(tokio::time::sleep(Duration::ZERO)),
    };
    let mut h2 = hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
    h2.initial_stream_window_size(window)
        .initial_connection_window_size(64 * 1024 * 1024)
        .max_concurrent_streams(100);
    let (send, conn) = h2
        .handshake(hyper_util::rt::TokioIo::new(io))
        .await
        .expect("h2 handshake");
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, task)
}

type JoinHandle<T> = tokio::task::JoinHandle<T>;

fn h2_get(send: &mut H2Sender) -> impl Future<Output = hyper::Result<Response>> + use<> {
    let req = http::Request::get("http://h.test/")
        .body(http_body_util::Empty::new())
        .expect("request");
    send.send_request(req)
}

type Response = http::Response<hyper::body::Incoming>;

/// A browser on a slow line asks for a hundred things at once and has room
/// for all of them: it gets them whole, however short the timeouts are. All
/// of the answers are in hyper's hands long before the line has taken them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_http2_answers_at_once_reach_a_slow_reader_whole() {
    use http_body_util::BodyExt;
    const MANY: usize = 100;
    const EACH: usize = 128 * 1024;
    let read = |idle: u64, write: u64| async move {
        let mut cfg = http(
            big_upstream(EACH).await,
            json!({"idle_connection_timeout_ms": idle, "client_write_timeout_ms": write}),
        );
        cfg["cache"] = json!({"memory_bytes": 64 * 1024 * 1024});
        cfg["routes"][0]["middlewares"] = json!({"cache": {"default_ttl_seconds": 600}});
        let (_gw, addr) = start(cfg).await;
        let whole = (MANY * EACH) as f64;
        let rate = whole / SLOWLY.as_secs_f64();
        let (mut send, task) = h2_client(addr, 16 * 1024 * 1024, rate).await;
        let started = Instant::now();
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..MANY {
            let answer = h2_get(&mut send);
            all.spawn(async move {
                let body = answer.await.map_err(|e| e.to_string())?.into_body();
                let body = body.collect().await.map_err(|e| e.to_string())?;
                Ok::<_, String>(body.to_bytes().len())
            });
        }
        let case = format!("idle {idle}, write {write}");
        while let Some(one) = all.join_next().await {
            assert_eq!(one.expect("task"), Ok(EACH), "{case}");
        }
        assert!(started.elapsed() >= SLOWLY * 9 / 10, "{case}: read slowly");
        if idle > 0 {
            tokio::time::timeout(Duration::from_secs(4), task)
                .await
                .expect("closed once idle")
                .expect("the connection's task");
        }
    };
    tokio::join!(read(900, 900), read(900, 0), read(0, 900));
}

/// An HTTP/2 client that keeps its window shut, or takes nothing of what is
/// left of its answers, is dropped after the write timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_client_that_takes_nothing_is_dropped() {
    let small = upstream("one").await;
    for (big, window, rate) in [
        (true, 0, 1e9),
        (false, 0, 1e9),
        (true, 16 * 1024 * 1024, 1000.0),
    ] {
        let limits = json!({"idle_connection_timeout_ms": 0, "client_write_timeout_ms": 700});
        let (gw, addr) = if big {
            serving_big(true, limits).await
        } else {
            start(http(small.addr, limits)).await
        };
        let (mut send, task) = h2_client(addr, window, rate).await;
        let answer = tokio::time::timeout(Duration::from_secs(3), h2_get(&mut send)).await;
        // (Held, so that nothing is given back.)
        let _answer = answer.expect("a head").expect("a head");
        let dropped = eventually(Duration::from_secs(3), || {
            let text = gw.metrics().encode();
            text.contains("gateway_client_limit_rejections_total{kind=\"slow_reader\"} 1")
        });
        assert!(dropped.await, "big {big}, window {window}");
        task.abort();
    }
}

/// A gateway that stops keeps the limits of its connections: one that takes
/// nothing of its answer does not hold it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_does_not_hold_up_a_stop() {
    for (own, h2) in [(true, false), (false, false), (true, true)] {
        let (gw, addr) = serving_big(own, json!({"client_write_timeout_ms": 700})).await;
        let mut s = small_buffer(addr).await;
        let held = if h2 {
            let (mut send, task) = h2_client(addr, 16 * 1024 * 1024, 1000.0).await;
            Some((h2_get(&mut send).await.expect("a head"), send, task))
        } else {
            s.write_all(GET_KEEP).await.expect("request");
            None
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        assert!(gw.drain(Duration::from_secs(8)).await, "own {own}, h2 {h2}");
        let took = started.elapsed();
        assert!(
            took < Duration::from_secs(3),
            "own {own}, h2 {h2}: {took:?}"
        );
        drop(held);
    }
}

/// Requests on their way to idle connections when the gateway stops are
/// still answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_that_meet_a_stop_are_answered() {
    let one = upstream("one").await;
    for own in [true, false] {
        // Parked by then, or not.
        for rest in [700, 0] {
            let gw = Gateway::new(None);
            gw.set_http1_fast(own);
            gw.apply(config(http(one.addr, json!({}))))
                .await
                .expect("valid configuration");
            let addr = gw.listener_addr("web").await.expect("listener");
            let mut all = Vec::new();
            for _ in 0..100 {
                let mut s: Box<dyn Conn> =
                    Box::new(TcpStream::connect(addr).await.expect("connect"));
                ask(&mut s, GET_KEEP).await;
                all.push(s);
            }
            tokio::time::sleep(Duration::from_millis(rest)).await;
            for s in &mut all {
                s.write_all(GET_KEEP).await.expect("request");
            }
            let stop = tokio::spawn(async move { gw.drain(Duration::from_secs(5)).await });
            let mut lost = 0;
            for s in &mut all {
                let mut head = [0u8; 12];
                let read = tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut head));
                lost += usize::from(!matches!(read.await, Ok(Ok(_)) if &head == b"HTTP/1.1 200"));
            }
            assert_eq!(lost, 0, "own loop {own}, after {rest} ms");
            assert!(
                stop.await.expect("drain"),
                "own loop {own}, after {rest} ms"
            );
        }
    }
}

/// An empty line on a parked connection changes nothing: it is still idle,
/// closed in time and at once when the gateway stops, and a head that
/// follows has its own time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_line_does_not_wake_a_parked_connection() {
    for own in [true, false] {
        for via in [Via::Plain, Via::TlsAlpn] {
            let g = Setup::new(via, own).await;
            let case = format!("{via:?}, own loop {own}");
            let parked = async || {
                let mut s = g.connect().await;
                ask(&mut s, GET_KEEP).await;
                let answered = Instant::now();
                tokio::time::sleep(Duration::from_millis(1300)).await;
                s.write_all(b"\r\n").await.expect("line");
                s.flush().await.expect("flush");
                (s, answered)
            };
            let idle = async {
                let (mut s, answered) = parked().await;
                closes(&mut s).await;
                let took = answered.elapsed();
                assert!(about(took, IDLE), "{case}, idle: {took:?}");
            };
            let trickled = async {
                let (mut s, _) = parked().await;
                let started = Instant::now();
                for byte in b"GET / HTTP/1.1\r\nHost: h.test\r\nX: yyyyyyyyyyyyyyyy" {
                    if s.write_all(&[*byte]).await.is_err() || s.flush().await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if started.elapsed() > HEAD * 3 {
                        break;
                    }
                }
                closes(&mut s).await;
                let took = started.elapsed();
                assert!(took < HEAD * 5 / 2, "{case}, trickled: {took:?}");
            };
            tokio::join!(idle, trickled);
            let (mut s, _) = parked().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            let gw = g._gw.clone();
            let stopping = tokio::spawn(async move { gw.drain(Duration::from_secs(5)).await });
            let took = closes(&mut s).await;
            assert!(took < Duration::from_millis(600), "{case}, stop: {took:?}");
            assert!(stopping.await.expect("drain"), "{case}: drained in time");
        }
    }
}

/// A request that arrives together with the end of its handshake while the
/// gateway stops is answered, whichever loop serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_already_there_when_the_gateway_stops_is_answered() {
    for own in [true, false] {
        for via in [Via::TlsAlpn, Via::TlsNoAlpn] {
            for req in [GET, GET_KEEP] {
                let g = Setup::new(via, own).await;
                let tls = g.tls.as_ref().expect("tls").config().clone();
                let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
                let mut tls = rustls::ClientConnection::new(tls, name).expect("client");
                let mut tcp = TcpStream::connect(g.addr).await.expect("connect");
                let mut out = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut out).expect("hello");
                }
                tcp.write_all(&out).await.expect("hello");
                let mut buf = vec![0u8; 16 * 1024];
                while tls.is_handshaking() {
                    let n = tcp.read(&mut buf).await.expect("server's part");
                    assert!(n > 0, "closed in the handshake");
                    let mut part = &buf[..n];
                    while !part.is_empty() {
                        tls.read_tls(&mut part).expect("read");
                        tls.process_new_packets().expect("valid");
                    }
                }
                let gw = g._gw.clone();
                let stopping = tokio::spawn(async move { gw.drain(Duration::from_secs(5)).await });
                tokio::time::sleep(Duration::from_millis(100)).await;
                std::io::Write::write_all(&mut tls.writer(), req).expect("request");
                let mut out = Vec::new();
                while tls.wants_write() {
                    tls.write_tls(&mut out).expect("request");
                }
                tcp.write_all(&out).await.expect("request");
                let mut text = Vec::new();
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf)).await
                {
                    if n == 0 {
                        break;
                    }
                    let mut part = &buf[..n];
                    while !part.is_empty() {
                        tls.read_tls(&mut part).expect("read");
                        let state = tls.process_new_packets().expect("valid");
                        let mut plain = vec![0u8; state.plaintext_bytes_to_read()];
                        std::io::Read::read_exact(&mut tls.reader(), &mut plain).expect("plain");
                        text.extend(plain);
                    }
                }
                let text = String::from_utf8_lossy(&text);
                assert!(
                    text.starts_with("HTTP/1.1 200"),
                    "{via:?}, own loop {own}, {:?}: {text:?}",
                    String::from_utf8_lossy(req)
                );
                assert!(stopping.await.expect("drain"), "drained in time");
            }
        }
    }
}

/// A header timeout shorter than the time to parking still bounds heads
/// only, on hyper's path too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_very_short_header_timeout_does_not_bound_the_idle_wait() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"request_header_timeout_ms": 100, "idle_connection_timeout_ms": 5000}),
    ))
    .await;
    for req in [GET, GET_KEEP, UNREAD[0]] {
        let mut s: Box<dyn Conn> = Box::new(TcpStream::connect(addr).await.expect("connect"));
        for _ in 0..3 {
            ask(&mut s, req).await;
            tokio::time::sleep(Duration::from_millis(180)).await;
        }
        ask(&mut s, req).await;
        tokio::time::sleep(Duration::from_millis(900)).await;
        ask(&mut s, req).await;
    }
}

/// A gateway that stops does not wait for the rest of a head longer than
/// that head had, first head or later one, own loop or hyper.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_waits_for_a_begun_head_no_longer_than_its_timeout() {
    for own in [true, false] {
        for served in [false, true] {
            let g = Setup::new(Via::Plain, own).await;
            let mut s = g.connect().await;
            if served {
                ask(&mut s, GET_KEEP).await;
            }
            s.write_all(b"GET / HT").await.expect("part");
            tokio::time::sleep(Duration::from_millis(100)).await;
            let started = Instant::now();
            let stop = g._gw.drain(Duration::from_secs(6));
            let (_, _) = tokio::join!(stop, closes(&mut s));
            let took = started.elapsed();
            assert!(
                took < HEAD + Duration::from_millis(1000),
                "own {own}, served {served}: {took:?}"
            );
        }
    }
}

/// HTTP/2 agreed on by ALPN: a client that then sends nothing is closed by
/// the header timeout, like any connection without a first request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_h2_connection_is_closed_by_the_header_timeout() {
    let g = Setup::with_alpn(Via::TlsAlpn, true, &[b"h2"]).await;
    let mut s = g.connect().await;
    let took = closes(&mut s).await;
    assert!(about(took, HEAD), "{took:?}");
}

/// HTTP/2 by prior knowledge inside TLS without ALPN is still told by its
/// preface, and so is a cleartext preface that comes in pieces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_preface_is_recognized_whatever_its_pieces() {
    for via in [Via::TlsNoAlpn, Via::Plain] {
        let g = Setup::new(via, true).await;
        let mut s = g.connect().await;
        // Preface and an empty SETTINGS frame; the answer starts with one.
        for part in [
            &b"P"[..],
            b"RI",
            b" * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0",
        ] {
            s.write_all(part).await.expect("preface");
            s.flush().await.expect("flush");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut frame = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut frame))
            .await
            .expect("an answer")
            .expect("read");
        assert_eq!(frame[3], 4, "{via:?}: a SETTINGS frame");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_http2_connection_is_closed_after_the_idle_timeout() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({"idle_connection_timeout_ms": 500}))).await;
    let started = Instant::now();
    let (_send, task) = h2_connection(addr).await;
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("the idle HTTP/2 connection is still open")
        .expect("connection task");
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(450), "closed early: {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_http1_connection_is_closed_before_a_longer_header_timeout() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"request_header_timeout_ms": 30_000, "idle_connection_timeout_ms": 500}),
    ))
    .await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    assert!(h1_request(&mut s).await.starts_with("HTTP/1.1 200"));
    let closed = closes_within(&mut s, Duration::from_secs(3))
        .await
        .expect("the idle HTTP/1.1 connection is still open");
    assert!(
        closed >= Duration::from_millis(400) && closed < Duration::from_secs(2),
        "{closed:?}"
    );
}

/// The point of the timeout: an idle connection's listener slot goes to a
/// waiting client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_connection_frees_its_listener_slot() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"max_connections_per_listener": 1, "idle_connection_timeout_ms": 600}),
    ))
    .await;
    let (_send, held) = h2_connection(addr).await;
    let mut second = TcpStream::connect(addr).await.expect("second");
    second
        .write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("second request");
    let mut buf = [0u8; 512];
    let waited = tokio::time::timeout(Duration::from_millis(300), second.read(&mut buf)).await;
    assert!(waited.is_err(), "served over the listener limit");
    let n = tokio::time::timeout(Duration::from_secs(3), second.read(&mut buf))
        .await
        .expect("the slot was not freed")
        .expect("read");
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    assert!(held.is_finished(), "the idle connection was closed");
}

/// Requests in flight are never cut: a response slower than the timeout
/// completes, a connection kept busy stays open, and so does an upgraded
/// tunnel that is quiet for longer than the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_connections_and_tunnels_are_not_idle() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({"idle_connection_timeout_ms": 300}))).await;

    // HTTP/2: a 500 ms response, then requests every 150 ms for 1.2 s.
    let (mut send, task) = h2_connection(addr).await;
    let req = http::Request::get("http://h.test/slow")
        .body(http_body_util::Empty::new())
        .expect("request");
    let resp = send.send_request(req).await.expect("slow response");
    assert_eq!(resp.status(), http::StatusCode::OK);
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let req = http::Request::get("http://h.test/")
            .body(http_body_util::Empty::new())
            .expect("request");
        let resp = send.send_request(req).await.expect("busy connection kept");
        assert_eq!(resp.status(), http::StatusCode::OK);
    }
    assert!(!task.is_finished());

    // An upgraded tunnel, quiet for three times the timeout.
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .expect("upgrade request");
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.expect("101");
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 101"));
    tokio::time::sleep(Duration::from_millis(900)).await;
    s.write_all(b"still here").await.expect("write to tunnel");
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
        .await
        .expect("tunnel answer")
        .expect("read");
    assert_eq!(&buf[..n], b"still here");
}
