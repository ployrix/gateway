//! Failure injection: upstreams that hang, reset, cut responses short or
//! send malformed responses, and clients that send malformed headers. The
//! gateway must answer with a clear status, never hang and never pass the
//! damage on.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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
