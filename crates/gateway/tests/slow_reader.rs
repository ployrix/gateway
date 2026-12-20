//! Slow readers on the response side (G-SEC-03): a client that stops
//! taking a response (a full TCP window, or an HTTP/2 window it never
//! opens) is dropped after `limits.client_write_timeout_ms`, and the
//! upstream connection its response was reading is released; downloads at
//! normal speed are not affected.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const LEN: usize = 16 * 1024 * 1024;

/// A raw HTTP/1.1 target answering every request with `LEN` bytes, as fast
/// as it may. `released` turns true when the gateway closes a connection
/// in the middle of a body (a write fails).
struct Streamer {
    addr: SocketAddr,
    released: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Streamer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn streamer() -> Streamer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let released = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let (r, h) = (released.clone(), hits.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                continue;
            };
            let (r, h) = (r.clone(), h.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let mut head = Vec::new();
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    h.fetch_add(1, Ordering::SeqCst);
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n");
                    if s.write_all(hdr.as_bytes()).await.is_err() {
                        r.store(true, Ordering::SeqCst);
                        return;
                    }
                    let chunk = vec![b'x'; 64 * 1024];
                    let mut left = LEN;
                    while left > 0 {
                        let n = left.min(chunk.len());
                        if s.write_all(&chunk[..n]).await.is_err() {
                            r.store(true, Ordering::SeqCst);
                            return;
                        }
                        left -= n;
                    }
                }
            });
        }
    });
    Streamer {
        addr,
        released,
        hits,
        task,
    }
}

fn cfg(target: SocketAddr, limits: Value) -> Value {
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

fn slow_readers_counted(gw: &Gateway) -> bool {
    gw.metrics()
        .encode()
        .contains("gateway_client_limit_rejections_total{kind=\"slow_reader\"} 1")
}

/// Reads the first piece, then one byte a second, until the gateway
/// closes (or `limit` passes).
async fn trickle(mut s: TcpStream, limit: Duration) {
    let started = Instant::now();
    let mut first = vec![0u8; 64 * 1024];
    let _ = s.read(&mut first).await;
    let mut one = [0u8; 1];
    while started.elapsed() < limit {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if matches!(s.read(&mut one).await, Ok(0) | Err(_)) {
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_reading_one_byte_a_second_is_cut_and_the_upstream_released() {
    let up = streamer().await;
    let (gw, addr) = start(cfg(up.addr, json!({"client_write_timeout_ms": 500}))).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    let started = Instant::now();
    let reader = tokio::spawn(trickle(s, Duration::from_secs(10)));
    // What the kernel already holds still trickles out after the cut, so
    // the gateway's own state is checked rather than the client's EOF.
    let cut = eventually(Duration::from_secs(6), || slow_readers_counted(&gw)).await;
    assert!(
        cut,
        "the slow reader was not cut: {}",
        gw.metrics().encode()
    );
    assert!(
        started.elapsed() >= Duration::from_millis(400),
        "cut before the deadline"
    );
    assert!(
        eventually(Duration::from_secs(2), || up
            .released
            .load(Ordering::SeqCst))
        .await,
        "the upstream connection was not released"
    );
    reader.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_client_that_keeps_its_window_shut_is_cut() {
    let up = streamer().await;
    let (gw, addr) = start(cfg(up.addr, json!({"client_write_timeout_ms": 500}))).await;
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let (mut send, conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(65_535)
            .handshake(hyper_util::rt::TokioIo::new(tcp))
            .await
            .expect("h2 handshake");
    let conn = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = http::Request::get("http://h.test/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .expect("request");
    let resp = send.send_request(req).await.expect("response head");
    assert_eq!(resp.status(), http::StatusCode::OK);
    // The body is never read: the window stays at 64 KiB.
    let started = Instant::now();
    assert!(
        eventually(Duration::from_secs(5), || slow_readers_counted(&gw)).await,
        "the stalled HTTP/2 reader was not cut"
    );
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert!(
        eventually(Duration::from_secs(2), || up
            .released
            .load(Ordering::SeqCst))
        .await,
        "the upstream connection was not released"
    );
    tokio::time::timeout(Duration::from_secs(2), conn)
        .await
        .expect("the client connection was closed")
        .expect("task");
    drop(resp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_downloads_at_normal_speed_are_not_cut() {
    let up = streamer().await;
    let (gw, addr) = start(cfg(up.addr, json!({"client_write_timeout_ms": 300}))).await;
    for _ in 0..2 {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
            .await
            .expect("request");
        let mut got = 0usize;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got += n,
            }
        }
        assert!(got > LEN, "{got} bytes, the body is {LEN}");
    }
    assert!(!slow_readers_counted(&gw));
    assert!(!up.released.load(Ordering::SeqCst));
    assert_eq!(up.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_turns_the_slow_reader_timeout_off() {
    let up = streamer().await;
    let (gw, addr) = start(cfg(
        up.addr,
        json!({"client_write_timeout_ms": 0, "idle_connection_timeout_ms": 0}),
    ))
    .await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!slow_readers_counted(&gw));
    assert!(!up.released.load(Ordering::SeqCst));
    drop(s);
}

fn slow_rate_counted(gw: &Gateway) -> bool {
    gw.metrics()
        .encode()
        .contains("gateway_client_limit_rejections_total{kind=\"slow_response_rate\"} 1")
}

/// A reader that takes 4 KiB every half second (8 KiB/s) always takes a
/// piece long before the slow-reader timeout, so only the minimum rate can
/// cut it; a normal download is not cut by the same rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trickling_reader_under_the_minimum_rate_is_cut() {
    let up = streamer().await;
    let (gw, addr) = start(cfg(
        up.addr,
        json!({"min_response_rate": 1_048_576, "client_write_timeout_ms": 60_000}),
    ))
    .await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    let started = Instant::now();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if matches!(s.read(&mut buf).await, Ok(0) | Err(_)) {
                return;
            }
        }
    });
    assert!(
        eventually(Duration::from_secs(30), || slow_rate_counted(&gw)).await,
        "the trickling reader was not cut: {}",
        gw.metrics().encode()
    );
    assert!(
        started.elapsed() >= Duration::from_secs(9),
        "cut before a full window"
    );
    assert!(
        !slow_readers_counted(&gw),
        "cut by the rate, not the timeout"
    );
    assert!(
        eventually(Duration::from_secs(2), || up
            .released
            .load(Ordering::SeqCst))
        .await,
        "the upstream connection was not released"
    );
    reader.abort();

    // A download at normal speed is not cut by the same rate.
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("request");
    let mut got = 0usize;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    assert!(got > LEN, "{got} bytes, the body is {LEN}");
    assert!(slow_rate_counted(&gw), "counted once only");
}
