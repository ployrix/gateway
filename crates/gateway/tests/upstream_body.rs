//! Upstream response body idle timeout (G-SEC-04): a target that sends its
//! headers and then stalls is cut after `timeouts.response_body_idle_ms`
//! and blamed; a client that reads slowly never makes a healthy target
//! look stalled.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A raw HTTP/1.1 target. Each request is answered with a 200 announcing
/// `length` bytes; `send` bytes of it go out at once (`chunk` at a time,
/// `pause` apart); when that is less than `length` the target then goes
/// silent, keeping the connection.
struct Fault {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fault {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn fault(length: usize, send: usize, chunk: usize, pause: Duration) -> Fault {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            let h = h.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                // A complete answer keeps the connection for the next
                // request; a cut one leaves it silent.
                loop {
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
                    if s.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut left = send;
                    let data = vec![b'x'; chunk.max(1)];
                    while left > 0 {
                        let n = left.min(data.len());
                        if s.write_all(&data[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                        if !pause.is_zero() {
                            tokio::time::sleep(pause).await;
                        }
                    }
                    if send < length {
                        // Silent, but the connection stays open.
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                }
            });
        }
    });
    Fault { addr, hits, task }
}

fn cfg(target: SocketAddr, timeouts: Value) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}],
                       "passive_health": {"max_failures": 1, "ejection_seconds": 60},
                       "timeouts": timeouts}],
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

/// Sends one request and reads until the gateway closes or `wait` passes:
/// the bytes, and whether the connection closed.
async fn fetch(addr: SocketAddr, wait: Duration) -> (Vec<u8>, bool) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("request");
    let mut out = Vec::new();
    let closed = tokio::time::timeout(wait, async {
        let mut buf = [0u8; 65536];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .is_ok();
    (out, closed)
}

fn body_len(raw: &[u8]) -> usize {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(0, |i| raw.len() - i - 4)
}

fn timeouts_counted(gw: &Gateway) -> bool {
    gw.metrics()
        .encode()
        .contains("gateway_upstream_errors_total{upstream=\"u\",kind=\"timeout\"} 1")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_that_stalls_after_its_headers_is_cut_and_blamed() {
    let stall = fault(1_000, 10, 10, Duration::ZERO).await;
    let (gw, addr) = start(cfg(stall.addr, json!({"response_body_idle_ms": 400}))).await;
    let started = Instant::now();
    let (out, closed) = fetch(addr, Duration::from_secs(4)).await;
    assert!(closed, "the stalled response was kept open");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(350) && took < Duration::from_secs(2),
        "{took:?}"
    );
    assert!(out.starts_with(b"HTTP/1.1 200"), "headers were passed on");
    assert_eq!(body_len(&out), 10, "the client never sees a complete body");
    assert!(timeouts_counted(&gw), "{}", gw.metrics().encode());
    // Blamed: passive health ejected the only target.
    let (out, _) = fetch(addr, Duration::from_secs(2)).await;
    assert!(
        out.starts_with(b"HTTP/1.1 503"),
        "{}",
        String::from_utf8_lossy(&out)
    );
    assert_eq!(stall.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_but_steady_target_is_not_cut() {
    // 10 pieces, 150 ms apart, under a 400 ms idle timeout: 1.35 s in all.
    let steady = fault(100, 100, 10, Duration::from_millis(150)).await;
    let (gw, addr) = start(cfg(steady.addr, json!({"response_body_idle_ms": 400}))).await;
    let (out, closed) = fetch(addr, Duration::from_secs(5)).await;
    assert!(closed);
    assert_eq!(body_len(&out), 100);
    assert!(!timeouts_counted(&gw));
}

/// A client that stops reading stops the gateway from asking the target
/// for more: that wait is the client's, and the target is not blamed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_does_not_make_the_target_look_stalled() {
    // 8 MiB at once: far more than the socket buffers hold.
    const LEN: usize = 8 * 1024 * 1024;
    let big = fault(LEN, LEN, 64 * 1024, Duration::ZERO).await;
    let (gw, addr) = start(cfg(big.addr, json!({"response_body_idle_ms": 300}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("request");
    // Not reading for four times the idle timeout.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = vec![0u8; 256 * 1024];
        while body_len(&out) < LEN {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => out.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .expect("the download finished");
    assert_eq!(body_len(&out), LEN, "the whole body arrived");
    assert!(!timeouts_counted(&gw), "{}", gw.metrics().encode());
    // Not ejected: the next request reaches the target.
    let (out, _) = fetch(addr, Duration::from_millis(500)).await;
    assert!(out.starts_with(b"HTTP/1.1 200"));
    assert_eq!(big.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_turns_the_body_idle_timeout_off() {
    let stall = fault(1_000, 10, 10, Duration::ZERO).await;
    let (gw, addr) = start(cfg(stall.addr, json!({"response_body_idle_ms": 0}))).await;
    let (out, closed) = fetch(addr, Duration::from_millis(1_500)).await;
    assert!(!closed, "cut although the timeout is off");
    assert_eq!(body_len(&out), 10);
    assert!(!timeouts_counted(&gw));
}
