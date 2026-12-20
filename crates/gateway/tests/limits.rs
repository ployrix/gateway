//! Data-plane limits over real sockets: request head and TLS handshake
//! deadlines, the request header count, the per-listener connection limit
//! and the upstream connect timeout.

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
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}],
                       "timeouts": {"connect_ms": 300, "response_header_ms": 2_000}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

async fn start(cfg: Value, listener: &str) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr(listener).await.expect("listener");
    (gw, addr)
}

/// Reads until the peer closes or `wait` passes; returns what came and
/// whether the connection was closed.
async fn until_closed(s: &mut TcpStream, wait: Duration) -> (String, bool) {
    let mut out = Vec::new();
    let closed = tokio::time::timeout(wait, async {
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .is_ok();
    (String::from_utf8_lossy(&out).into_owned(), closed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_head_sent_too_slowly_is_dropped() {
    let one = upstream("one").await;
    let (_gw, addr) = start(
        http(one.addr, json!({"request_header_timeout_ms": 300})),
        "web",
    )
    .await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n")
        .await
        .expect("part of a head");
    let started = Instant::now();
    let (out, closed) = until_closed(&mut s, Duration::from_secs(3)).await;
    assert!(closed, "the connection stays open past the head deadline");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(out.is_empty() || out.starts_with("HTTP/1.1 408"), "{out}");
    assert_eq!(
        one.hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing reached the upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_request_headers_are_refused() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({"max_request_headers": 8})), "web").await;
    let ok = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: h.test\r\nA: 1\r\nB: 2\r\nConnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    let mut req = String::from("GET / HTTP/1.1\r\nHost: h.test\r\n");
    for i in 0..20 {
        req.push_str(&format!("X-H{i}: v\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    let out = raw(addr, req.as_bytes(), Duration::from_secs(2)).await;
    assert!(out.starts_with("HTTP/1.1 431"), "{out}");
    assert_eq!(one.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A request whose head is about `size` bytes (one long header, or a
/// long path when `in_uri`).
fn head_of(size: usize, in_uri: bool) -> Vec<u8> {
    let base = "GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n".len();
    let fill = "a".repeat(size - base - if in_uri { 0 } else { 5 });
    if in_uri {
        format!("GET /{fill} HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
    } else {
        format!("GET / HTTP/1.1\r\nHost: h.test\r\nX: {fill}\r\nConnection: close\r\n\r\n")
    }
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_request_head_size_is_configurable() {
    let one = upstream("one").await;
    let wait = Duration::from_secs(2);
    let (_gw, addr) = start(
        http(one.addr, json!({"max_request_head_bytes": 16_384})),
        "web",
    )
    .await;
    for in_uri in [false, true] {
        let h = head_of(15_000, in_uri);
        assert_eq!(h.len(), 15_000);
        let ok = raw(addr, &h, wait).await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{in_uri}: {ok:.80}");
        // Over the limit: 431, the URI included (it is part of the head).
        let out = raw(addr, &head_of(17_000, in_uri), wait).await;
        assert!(out.starts_with("HTTP/1.1 431"), "{in_uri}: {out:.80}");
    }
    assert_eq!(one.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    // Without the setting hyper's own buffer limit (417,792 bytes) applies.
    let (_gw2, addr2) = start(http(one.addr, json!({})), "web").await;
    let ok = raw(addr2, &head_of(17_000, false), wait).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok:.80}");
}

#[test]
fn the_request_head_size_must_be_one_hyper_takes() {
    for (v, ok) in [
        (8_191, false),
        (8_192, true),
        (1_048_576, true),
        (1_048_577, false),
    ] {
        let doc = http(
            "127.0.0.1:9".parse().expect("addr"),
            json!({"max_request_head_bytes": v}),
        );
        let r = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes());
        assert_eq!(r.is_ok(), ok, "{v}: {r:?}");
        if let Err(e) = r {
            assert!(
                e.to_string().contains("limits.max_request_head_bytes"),
                "{e}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_tls_client_is_dropped_at_the_handshake_deadline() {
    let dir = TempDir::new("limits-tls");
    let cert = self_signed(dir.path(), "a", &["a.test"]);
    let one = upstream("one").await;
    let cfg = json!({
        "version": 1,
        "limits": {"tls_handshake_timeout_ms": 300},
        "listeners": [{"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "a", "hosts": ["a.test"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["websecure"], "hosts": ["a.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    });
    let (gw, addr) = start(cfg, "websecure").await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let started = Instant::now();
    let (_, closed) = until_closed(&mut s, Duration::from_secs(3)).await;
    assert!(closed, "a client that never says hello is kept");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(
        eventually(Duration::from_secs(5), || gw.metrics().encode().contains(
            "gateway_tls_handshake_failures_total{listener=\"websecure\"} 1"
        ))
        .await,
        "the timeout is counted"
    );
    // A real client still gets through.
    let tls = tls_connector(&[&cert]);
    let (mut send, _) = tls_conn(addr, &tls, "a.test").await;
    assert_eq!(tls_get(&mut send, "a.test", "/").await.1, "one");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_listener_limit_holds_new_connections_until_a_slot_frees() {
    let one = upstream("one").await;
    let (_gw, addr) = start(
        http(
            one.addr,
            json!({"max_connections_per_listener": 1, "request_header_timeout_ms": 30_000}),
        ),
        "web",
    )
    .await;
    // The first connection holds the only slot.
    let mut held = TcpStream::connect(addr).await.expect("first");
    held.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("first request");
    let mut buf = [0u8; 512];
    let n = held.read(&mut buf).await.expect("first answer");
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

    // The second is accepted by the kernel but not served.
    let mut second = TcpStream::connect(addr).await.expect("second");
    second
        .write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("second request");
    let waited = tokio::time::timeout(Duration::from_millis(500), second.read(&mut buf)).await;
    assert!(waited.is_err(), "served over the limit: {waited:?}");

    // Freeing the slot lets it through.
    drop(held);
    let (out, _) = until_closed(&mut second, Duration::from_secs(3)).await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_never_answers_the_connect_hits_the_connect_timeout() {
    // An address that swallows SYNs. Loopback cannot be made to (a full
    // backlog is reset on macOS), so a documentation and a private
    // address are probed; a host that refuses both at once has no route
    // to them and cannot show a hanging connect.
    let mut target = None;
    for a in ["192.0.2.1:81", "10.255.255.1:81"] {
        let a: SocketAddr = a.parse().unwrap();
        if tokio::time::timeout(Duration::from_millis(700), TcpStream::connect(a))
            .await
            .is_err()
        {
            target = Some(a);
            break;
        }
    }
    let Some(target) = target else {
        eprintln!("skipped: no address here leaves a connect hanging");
        return;
    };

    let (_gw, addr) = start(http(target, json!({})), "web").await;
    let started = Instant::now();
    let out = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(5),
    )
    .await;
    assert!(
        // 502/504, or 503 once the only target is set aside after the
        // failed connect.
        ["502", "503", "504"]
            .iter()
            .any(|c| out.starts_with(&format!("HTTP/1.1 {c}"))),
        "{out}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "took {:?}, the connect timeout is 300 ms",
        started.elapsed()
    );
}
