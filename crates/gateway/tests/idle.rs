//! Idle client connections (G-SEC-02): what hyper's header-read timeout
//! covers on its own, and `limits.idle_connection_timeout_ms` closing idle
//! HTTP/1.1 keep-alive and HTTP/2 connections so their listener slot is
//! reused.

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

/// First step of G-SEC-02: with the idle timeout off, what hyper's
/// header-read timeout does to idle connections. An HTTP/1.1 keep-alive
/// connection waiting for its next request is closed after the header
/// timeout (hyper 1.13 starts it when it begins waiting for a head, not at
/// its first byte), so HTTP/1.1 idles at most `request_header_timeout_ms`.
/// HTTP/2 has no such timer: the keep-alive ping only finds dead peers, so
/// an idle but live client keeps its connection, and its slot, for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_an_idle_timeout_only_http1_is_bounded_by_the_header_timeout() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"request_header_timeout_ms": 400, "idle_connection_timeout_ms": 0}),
    ))
    .await;

    let mut s = TcpStream::connect(addr).await.expect("connect");
    assert!(h1_request(&mut s).await.starts_with("HTTP/1.1 200"));
    let closed = closes_within(&mut s, Duration::from_secs(3)).await;
    eprintln!("HTTP/1.1 idle keep-alive closed after {closed:?}");
    let closed = closed.expect("hyper's header timeout closes an idle HTTP/1.1 connection");
    assert!(closed < Duration::from_secs(2), "{closed:?}");

    let (_send, task) = h2_connection(addr).await;
    let waited = tokio::time::timeout(Duration::from_secs(2), task).await;
    assert!(
        waited.is_err(),
        "an idle HTTP/2 connection was closed without an idle timeout"
    );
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
