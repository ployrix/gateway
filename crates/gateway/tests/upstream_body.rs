//! Upstream response body idle timeout (G-SEC-04): a target that sends its
//! headers and then stalls is cut after `timeouts.response_body_idle_ms`
//! and blamed; a client that reads slowly, or breaks its own request, never
//! makes a healthy target look stalled or broken.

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

/// A target that may answer before it has the whole request. `/early` gets
/// its headers and five bytes at once and the end after the request's;
/// `/cut` half an answer after the request, and the connection closes;
/// `/half` the same half, and nothing more; `/late` its answer 300 ms after
/// the request and `/hang` none; everything else "ok" after the request.
async fn early() -> Fault {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let task = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            let h = h.clone();
            tokio::spawn(async move {
                let _ = early_answers(s, &h).await;
            });
        }
    });
    Fault { addr, hits, task }
}

async fn early_answers(mut s: TcpStream, hits: &AtomicUsize) -> std::io::Result<()> {
    let mut got = Vec::new();
    loop {
        let head = more_until(&mut s, &mut got, b"\r\n\r\n").await?;
        hits.fetch_add(1, Ordering::SeqCst);
        let head = head.to_ascii_lowercase();
        let is = |path: &str| head.split(' ').nth(1) == Some(path);
        if is("/early") {
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
                .await?;
        }
        if head.contains("transfer-encoding: chunked") {
            more_until(&mut s, &mut got, b"0\r\n\r\n").await?;
        }
        if head.contains("content-length: 5") {
            more_until(&mut s, &mut got, b"hello").await?;
        }
        if is("/late") {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        if is("/hang") {
            return std::future::pending().await;
        }
        if is("/cut") || is("/half") {
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
                .await?;
            return match is("/half") {
                true => std::future::pending().await,
                false => Ok(()),
            };
        }
        s.write_all(match is("/early") {
            true => b"0\r\n\r\n",
            false => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        })
        .await?;
    }
}

/// Reads into `got` until it has `end`, and takes that much out.
async fn more_until(s: &mut TcpStream, got: &mut Vec<u8>, end: &[u8]) -> std::io::Result<String> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(i) = got.windows(end.len()).position(|w| w == end) {
            let taken: Vec<u8> = got.drain(..i + end.len()).collect();
            return Ok(String::from_utf8_lossy(&taken).into_owned());
        }
        match s.read(&mut buf).await? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => got.extend_from_slice(&buf[..n]),
        }
    }
}

/// The status a visitor gets.
async fn visitor(gateway: SocketAddr) -> String {
    let (raw, _) = fetch(gateway, Duration::from_secs(5)).await;
    code(&raw)
}

fn code(raw: &[u8]) -> String {
    let raw = String::from_utf8_lossy(raw);
    raw.split(' ').nth(1).unwrap_or("nothing").to_owned()
}

/// The status of a complete request, `text` without its last line.
async fn asked(gateway: SocketAddr, text: &str) -> String {
    let text = format!("{text}\r\nHost: h.test\r\nConnection: close\r\n\r\n");
    code(
        raw(gateway, text.as_bytes(), Duration::from_secs(5))
            .await
            .as_bytes(),
    )
}

/// Has the only target fail once, which is enough for a second without it.
async fn eject(gateway: SocketAddr) -> Instant {
    let _ = asked(gateway, "GET /cut HTTP/1.1").await;
    assert_eq!(visitor(gateway).await, "503", "ejected");
    Instant::now()
}

fn a_second_without() -> Value {
    json!({"max_failures": 1, "ejection_seconds": 1})
}

/// Begins a request with a body to `path`.
async fn begin(gateway: SocketAddr, path: &str) -> TcpStream {
    let mut s = TcpStream::connect(gateway).await.expect("connect");
    let head = "Host: h.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
    s.write_all(format!("POST {path} HTTP/1.1\r\n{head}").as_bytes())
        .await
        .expect("request");
    s
}

/// Whatever a client does with its request while it is being answered, it
/// cannot take the target away from others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_breaks_off_does_not_blame_the_target() {
    let up = early().await;
    let mut cfg = cfg(up.addr, json!({"response_body_idle_ms": 300}));
    cfg["limits"] = json!({"max_request_body_bytes": 10_000});
    let (gw, addr) = start(cfg).await;
    let long = [b"4e20\r\n".to_vec(), vec![b'x'; 20_000]].concat();
    for how in ["bad chunk", "too long", "half closed", "closed", "stops"] {
        for _ in 0..3 {
            let mut s = begin(addr, "/early").await;
            more_until(&mut s, &mut Vec::new(), b"hello")
                .await
                .expect("an answer");
            match how {
                "bad chunk" => s.write_all(b"ZZ\r\n").await.expect("write"),
                "too long" => {
                    let _ = s.write_all(&long).await;
                }
                "half closed" => s.shutdown().await.expect("shutdown"),
                "closed" => drop(s),
                _ => {
                    // The answer is cut, as ever: it holds the target.
                    let end = more_until(&mut s, &mut Vec::new(), b"0\r\n\r\n").await;
                    assert!(end.is_err(), "{end:?}");
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(visitor(addr).await, "200", "{how}");
        }
    }
    let counted = "gateway_upstream_errors_total{upstream=\"u\",kind=\"timeout\"} 3";
    assert!(
        gw.metrics().encode().contains(counted),
        "the three that stop"
    );

    // Once the target has everything, an answer that breaks off is its own.
    let mut s = begin(addr, "/cut").await;
    s.write_all(b"0\r\n\r\n").await.expect("write");
    let _ = more_until(&mut s, &mut Vec::new(), b"never").await;
    assert_eq!(visitor(addr).await, "503");
}

/// The target's answer and the end of a broken request are there at the same
/// moment: the client hears what was wrong with its request, and not half of
/// an answer to it.
#[test]
fn a_broken_request_is_answered_as_such() {
    use std::io::{Read, Write};
    let target = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let app = target.local_addr().expect("addr");
    let (tell, told) = std::sync::mpsc::channel();
    let (pause, mut paused) = tokio::sync::mpsc::unbounded_channel::<()>();
    let gateway = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let (_gw, addr) = start(cfg(app, json!({}))).await;
            tell.send(addr).expect("told");
            // Nothing is read meanwhile, so what comes is seen as one.
            while paused.recv().await.is_some() {
                std::thread::sleep(Duration::from_millis(60));
            }
        });
    });
    let addr = told.recv().expect("started");
    let wait = Some(Duration::from_secs(5));
    let mut answers = std::collections::BTreeMap::<String, usize>::new();
    for _ in 0..20 {
        let mut c = std::net::TcpStream::connect(addr).expect("connect");
        c.set_read_timeout(wait).expect("timeout");
        c.write_all(
            b"POST / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .expect("write");
        let (mut s, _) = target.accept().expect("accept");
        s.set_read_timeout(wait).expect("timeout");
        let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
        while !got.windows(5).any(|w| w == b"hello") {
            let n = s.read(&mut buf).expect("the request");
            assert!(n > 0, "{:?}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
        }
        pause.send(()).expect("paused");
        std::thread::sleep(Duration::from_millis(20));
        c.write_all(b"ZZ\r\n").expect("write");
        std::thread::sleep(Duration::from_millis(5));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
            .expect("answer");
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let out = String::from_utf8_lossy(&out);
        let code = out.split(' ').nth(1).unwrap_or("nothing");
        *answers.entry(code.to_owned()).or_default() += 1;
    }
    drop(pause);
    gateway.join().expect("gateway");
    // (Which of the two the gateway sees first is up to the system.)
    println!("{answers:?}");
    assert!(answers.get("400").is_some_and(|n| *n >= 10), "{answers:?}");
}

/// Many requests that never end come while a target is out. They do not keep
/// it from the others when it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unfinished_requests_keep_nobody_out() {
    let up = early().await;
    let mut cfg = cfg(up.addr, json!({}));
    cfg["upstreams"][0]["passive_health"] = a_second_without();
    let (_gw, addr) = start(cfg).await;
    let out = eject(addr).await;
    let flood = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(begin(addr, "/slow").await);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    // From a second after the ejection such requests are tried, too: some
    // are with the target when the first visitor comes.
    let before = up.hits.load(Ordering::SeqCst);
    while up.hits.load(Ordering::SeqCst) == before {
        assert!(out.elapsed() < Duration::from_secs(8), "never tried");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(out.elapsed() > Duration::from_millis(1_900), "too early");
    assert_eq!(visitor(addr).await, "200");
    assert_eq!(visitor(addr).await, "200");
    flood.abort();
}

/// The answer's head says that a target is back, whatever its client does
/// with the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_does_not_hold_the_trial() {
    let up = early().await;
    let mut cfg = cfg(up.addr, json!({}));
    cfg["upstreams"][0]["passive_health"] = a_second_without();
    let (_gw, addr) = start(cfg).await;
    eject(addr).await;
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET /half HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    more_until(&mut s, &mut Vec::new(), b"hello")
        .await
        .expect("an answer");
    assert_eq!(visitor(addr).await, "200");
}

/// A request with a body does not try a target that was out, not at first:
/// it goes to the fallback, like all requests until then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_with_a_body_takes_the_fallback() {
    let (up, other) = (early().await, early().await);
    let mut cfg = cfg(up.addr, json!({}));
    cfg["upstreams"][0]["passive_health"] = a_second_without();
    let second =
        json!({"id": "v", "tenant": "t", "targets": [{"address": other.addr.to_string()}]});
    cfg["upstreams"].as_array_mut().expect("list").push(second);
    let (gw, addr) = start(cfg.clone()).await;
    let _ = asked(addr, "GET /cut HTTP/1.1").await;
    // (Only now: the fallback would have answered before.)
    cfg["upstreams"][0]["fallback"] = json!("v");
    gw.apply(config(cfg)).await.expect("valid configuration");
    let hits = |f: &Fault| f.hits.load(Ordering::SeqCst);
    assert_eq!(visitor(addr).await, "200");
    assert_eq!((hits(&up), hits(&other)), (1, 1), "out");
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\n\r\nhello")
        .await
        .expect("request");
    let head = more_until(&mut s, &mut Vec::new(), b"\r\n\r\n").await;
    assert_eq!(code(head.expect("an answer").as_bytes()), "200");
    assert_eq!((hits(&up), hits(&other)), (1, 2), "the fallback's");
    assert_eq!(visitor(addr).await, "200");
    assert_eq!((hits(&up), hits(&other)), (2, 2), "it is back");
}

/// All of a request has its time. When a queue or a slow client takes most
/// of it, what is left says nothing about the target.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn time_that_went_elsewhere_is_not_the_targets() {
    let up = early().await;
    let mut cfg = cfg(up.addr, json!({"total_ms": 1_000}));
    cfg["upstreams"][0]["limits"] =
        json!({"max_connections": 1, "max_queue": 100, "queue_timeout_ms": 5_000});
    let (_gw, addr) = start(cfg.clone()).await;

    // The body's last piece comes 150 ms before the end.
    let mut s = begin(addr, "/late").await;
    tokio::time::sleep(Duration::from_millis(850)).await;
    s.write_all(b"0\r\n\r\n").await.expect("write");
    let head = more_until(&mut s, &mut Vec::new(), b"\r\n\r\n").await;
    assert_eq!(code(head.expect("an answer").as_bytes()), "504");
    assert_eq!(visitor(addr).await, "200", "a late body");

    // One that has most of the time, and ends its body just too late for a
    // target that answers well within the whole of it.
    let mut short = cfg;
    short["upstreams"][0]["timeouts"]["total_ms"] = json!(400);
    let (_short, at) = start(short).await;
    let mut s = begin(at, "/late").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    s.write_all(b"0\r\n\r\n").await.expect("write");
    let head = more_until(&mut s, &mut Vec::new(), b"\r\n\r\n").await;
    assert_eq!(code(head.expect("an answer").as_bytes()), "504");
    assert_eq!(visitor(at).await, "200", "a body that ends too late");

    // The fourth in the queue has 100 ms of the 300 that it takes.
    let all: Vec<_> = (0..5)
        .map(|_| tokio::spawn(async move { asked(addr, "GET /late HTTP/1.1").await }))
        .collect();
    let mut codes = std::collections::BTreeMap::<String, usize>::new();
    for one in all {
        *codes.entry(one.await.expect("asked")).or_default() += 1;
    }
    assert!(codes["200"] >= 2 && codes["200"] < 5, "{codes:?}");
    assert_eq!(visitor(addr).await, "200", "a queue: {codes:?}");

    // One that has all of it and does not answer is to blame.
    assert_eq!(asked(addr, "GET /hang HTTP/1.1").await, "504");
    assert_eq!(visitor(addr).await, "503");
}
