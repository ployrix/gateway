//! HTTP/1.1 connections are taken back from hyper between requests
//! (`park.rs`): everything a kept-alive connection could do before must
//! still work, and nothing may be read as a request that is not one.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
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

/// Reads whole answers (each with a Content-Length) until `count` are in.
async fn answers(s: &mut (impl AsyncReadExt + Unpin), count: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 2048];
    while out.len() < count {
        loop {
            let text = String::from_utf8_lossy(&pending).into_owned();
            let Some(end) = text.find("\r\n\r\n") else {
                break;
            };
            let len: usize = text[..end]
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|v| v.trim().parse().expect("length"))
                })
                .expect("content-length");
            if pending.len() < end + 4 + len {
                break;
            }
            out.push(String::from_utf8_lossy(&pending[..end + 4 + len]).into_owned());
            pending.drain(..end + 4 + len);
            if out.len() == count {
                return out;
            }
        }
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .expect("an answer in time")
            .expect("read");
        assert!(n > 0, "closed after {} of {count} answers", out.len());
        pending.extend_from_slice(&buf[..n]);
    }
    out
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";

/// Lets the gateway park the connection: idle for more than two sweeps.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(520)).await;
}

async fn closed(s: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 64];
    matches!(
        tokio::time::timeout(within, s.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_connection_serves_request_after_request() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for i in 0..20 {
        s.write_all(GET).await.expect("request");
        let a = answers(&mut s, 1).await;
        assert!(
            a[0].starts_with("HTTP/1.1 200") && a[0].ends_with("one"),
            "{i}: {}",
            a[0]
        );
        if i % 2 == 0 {
            settle().await;
        }
    }
    assert_eq!(one.hits.load(Ordering::SeqCst), 20);
}

/// The tests in this file mean nothing if connections are not parked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_are_parked() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let before = ployrix_gateway::debug_parks();
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for _ in 0..5 {
        s.write_all(GET).await.expect("request");
        assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
        settle().await;
    }
    let parked = ployrix_gateway::debug_parks() - before;
    assert!(parked >= 5, "parked {parked} times in 5 idle periods");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_requests_are_answered_in_order() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for round in 0..3 {
        let mut batch = Vec::new();
        for _ in 0..5 {
            batch.extend_from_slice(GET);
        }
        s.write_all(&batch).await.expect("requests");
        let a = answers(&mut s, 5).await;
        assert!(
            a.iter().all(|a| a.starts_with("HTTP/1.1 200")),
            "round {round}"
        );
        settle().await;
    }
    assert_eq!(one.hits.load(Ordering::SeqCst), 15);
}

/// The next request's head arrives in pieces, around the moment the
/// connection is parked: the bytes hyper had already read are not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_head_split_across_parking_is_kept() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for cut in [1usize, 4, 15, 20, GET.len() - 1] {
        // The answer and the first piece of the next head, back to back.
        s.write_all(GET).await.expect("request");
        s.write_all(&GET[..cut]).await.expect("first piece");
        let a = answers(&mut s, 1).await;
        assert!(a[0].starts_with("HTTP/1.1 200"), "cut {cut}");
        settle().await;
        s.write_all(&GET[cut..]).await.expect("second piece");
        let a = answers(&mut s, 1).await;
        assert!(a[0].starts_with("HTTP/1.1 200"), "cut {cut}: {}", a[0]);
        settle().await;
        // And a head whose first piece arrives after the connection parked.
        s.write_all(&GET[..cut]).await.expect("first piece");
        settle().await;
        s.write_all(&GET[cut..]).await.expect("second piece");
        let a = answers(&mut s, 1).await;
        assert!(
            a[0].starts_with("HTTP/1.1 200"),
            "parked cut {cut}: {}",
            a[0]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_with_bodies_keep_the_connection() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for _ in 0..3 {
        s.write_all(b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .expect("sized");
        assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
        settle().await;
        s.write_all(
            b"POST / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
        )
        .await
        .expect("chunked");
        assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
        settle().await;
    }
    assert_eq!(one.hits.load(Ordering::SeqCst), 6);
}

/// A response sent before the request body was read leaves that body on
/// the socket. The connection must end there: read as a new request, the
/// rest of the body would be a request the client never made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unread_request_body_is_never_read_as_a_request() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let smuggled = GET;
    let head = format!(
        "POST / HTTP/1.1\r\nHost: unknown.test\r\nContent-Length: {}\r\n\r\n",
        smuggled.len()
    );
    s.write_all(head.as_bytes()).await.expect("head");
    // The gateway answers (no such host) without reading the body.
    let a = answers(&mut s, 1).await;
    assert!(a[0].starts_with("HTTP/1.1 4"), "{}", a[0]);
    settle().await;
    let _ = s.write_all(smuggled).await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut rest)).await;
    assert!(
        !String::from_utf8_lossy(&rest).contains("HTTP/1.1 200"),
        "the body was served as a request"
    );
    assert_eq!(one.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_asked_to_close_is_closed() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;

    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("request");
    assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
    assert!(
        closed(&mut s, Duration::from_secs(2)).await,
        "Connection: close"
    );

    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.0\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    let mut all = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut all))
        .await
        .expect("HTTP/1.0 connection closed")
        .expect("read");
    assert!(
        String::from_utf8_lossy(&all).starts_with("HTTP/1.0 200")
            || String::from_utf8_lossy(&all).starts_with("HTTP/1.1 200")
    );
}

/// A parked connection the client closes gives its place back at once, and
/// one the client leaves open is closed by the header timeout as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parked_connection_still_ends() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"max_connections_per_listener": 1, "request_header_timeout_ms": 700,
               "idle_connection_timeout_ms": 0}),
    ))
    .await;
    let mut first = TcpStream::connect(addr).await.expect("connect");
    first.write_all(GET).await.expect("request");
    assert!(answers(&mut first, 1).await[0].starts_with("HTTP/1.1 200"));
    settle().await;
    drop(first);
    let mut second = TcpStream::connect(addr).await.expect("connect");
    second.write_all(GET).await.expect("request");
    assert!(answers(&mut second, 1).await[0].starts_with("HTTP/1.1 200"));
    let started = std::time::Instant::now();
    let before = ployrix_gateway::debug_parks();
    assert!(
        closed(&mut second, Duration::from_secs(3)).await,
        "header timeout"
    );
    let took = started.elapsed();
    assert!(
        ployrix_gateway::debug_parks() > before,
        "closed while parked"
    );
    // Never before the header timeout, at most a sweep after it.
    assert!(
        took >= Duration::from_millis(690) && took < Duration::from_millis(1300),
        "{took:?}"
    );
}

/// Draining closes parked connections; the gateway does not wait for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_configuration_keeps_parked_connections_working() {
    let one = upstream("one").await;
    let two = upstream("two").await;
    let (gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(GET).await.expect("request");
    assert!(answers(&mut s, 1).await[0].ends_with("one"));
    settle().await;
    gw.apply(config(http(two.addr, json!({}))))
        .await
        .expect("reload");
    s.write_all(GET).await.expect("request");
    assert!(
        answers(&mut s, 1).await[0].ends_with("two"),
        "the parked connection sees the new routes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_connections_are_parked_and_resumed() {
    let one = upstream("one").await;
    let dir = TempDir::new("park-tls");
    let cert = self_signed(dir.path(), "h", &["h.test"]);
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "site", "hosts": ["h.test"], "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    let connector = tls_connector(&[&cert]);
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
    let mut tls = connector.connect(name, tcp).await.expect("handshake");
    for i in 0..10 {
        tls.write_all(GET).await.expect("request");
        let a = answers(&mut tls, 1).await;
        assert!(a[0].starts_with("HTTP/1.1 200"), "{i}");
        settle().await;
    }
    // Two requests in one TLS record: the second is plaintext rustls
    // already holds when the first has been answered.
    let mut both = GET.to_vec();
    both.extend_from_slice(GET);
    tls.write_all(&both).await.expect("requests");
    assert_eq!(answers(&mut tls, 2).await.len(), 2);
    assert_eq!(one.hits.load(Ordering::SeqCst), 12);
}

/// A byte that ends the parked wait does not start a second header timeout:
/// the head has been awaited since the connection went idle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_byte_after_parking_does_not_extend_the_header_timeout() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(
        one.addr,
        json!({"request_header_timeout_ms": 900, "idle_connection_timeout_ms": 0}),
    ))
    .await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(GET).await.expect("request");
    assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
    let started = std::time::Instant::now();
    let before = ployrix_gateway::debug_parks();
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert!(ployrix_gateway::debug_parks() > before, "parked");
    s.write_all(b"G").await.expect("one byte");
    assert!(closed(&mut s, Duration::from_secs(3)).await, "closed");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(880) && took < Duration::from_millis(1500),
        "{took:?}"
    );
}

/// Requests sent around the moment the sweeper nudges are all answered, on
/// the same connection, in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_at_the_nudge_instant_are_answered() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut conns = Vec::new();
    for _ in 0..8 {
        conns.push(TcpStream::connect(addr).await.expect("connect"));
    }
    // Gaps from just under one sweep to just over two, in small steps.
    for gap in (170..=450).step_by(20) {
        for s in &mut conns {
            s.write_all(GET).await.expect("request");
        }
        for s in &mut conns {
            let a = answers(s, 1).await;
            assert!(a[0].starts_with("HTTP/1.1 200"), "gap {gap}: {}", a[0]);
            assert!(
                !a[0].to_ascii_lowercase().contains("connection: close"),
                "gap {gap}"
            );
        }
        tokio::time::sleep(Duration::from_millis(gap)).await;
    }
    assert_eq!(one.hits.load(Ordering::SeqCst), 8 * 15);
}

/// Answers without a body (HEAD, and a host no route serves) leave the
/// connection usable across a park.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodiless_answers_then_a_park_keep_the_connection() {
    let one = upstream("one").await;
    let (_gw, addr) = start(http(one.addr, json!({}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"HEAD / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("head");
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
        .await
        .expect("answer")
        .expect("read");
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
    settle().await;
    s.write_all(GET).await.expect("request");
    assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
    settle().await;
    s.write_all(GET).await.expect("request");
    assert!(answers(&mut s, 1).await[0].starts_with("HTTP/1.1 200"));
}
