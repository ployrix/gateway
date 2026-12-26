//! Applications that speak HTTP/2 (`h2`, `h2c`): what one client does on
//! the way to them is not to be felt by the others.

mod common;

use bytes::Bytes;
use common::*;
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// A body that is sent piece by piece.
struct Pieces(mpsc::Receiver<Bytes>);

impl http_body::Body for Pieces {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|p| p.map(|b| Ok(Frame::data(b))))
    }
}

/// What the application has seen.
#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    open: AtomicUsize,
    /// The `x-name` of each request that has one.
    names: Mutex<Vec<String>>,
    reads: tokio::sync::Notify,
}

/// `/small` is answered at once, `/big` has 16 MB, `/ticks` ten bytes at a
/// time without end, `/open` a first piece and no end, `/never` nothing at
/// all, `/echo` who was asked for and what was sent, `/deaf` the same as
/// `/ticks` without reading what it is sent, `/later` a whole answer soon,
/// and what was sent is read when [`Seen::reads`] says so; any other POST is
/// read after a moment. A connection has the least room for bodies, takes `streams` requests at once, and is
/// ended in good order `until` some time after its first request: what is on
/// its way by then is read before the socket is closed. (Closed with something
/// unread, it is reset, and nobody hears any more which request was the last
/// one looked at.)
async fn application(streams: u32, until: Option<Duration>) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen = Arc::new(Seen::default());
    let counted = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            counted.connections.fetch_add(1, Ordering::SeqCst);
            counted.open.fetch_add(1, Ordering::SeqCst);
            let counted = counted.clone();
            tokio::spawn(async move {
                let s = s.into_std().expect("socket");
                let mut rest = TcpStream::from_std(s.try_clone().expect("copy")).expect("copy");
                let s = TcpStream::from_std(s).expect("socket");
                let asked = tokio::sync::Notify::new();
                let mut conn = std::pin::pin!(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .max_concurrent_streams(streams)
                        .initial_connection_window_size(65_535)
                        .initial_stream_window_size(65_535)
                        .serve_connection(
                            TokioIo::new(s),
                            service_fn(|r| {
                                asked.notify_one();
                                if let Some(name) = r.headers().get("x-name") {
                                    let name = String::from_utf8_lossy(name.as_bytes());
                                    counted.names.lock().expect("names").push(name.into());
                                }
                                answer(r, counted.clone())
                            })
                        )
                );
                let ends = async {
                    asked.notified().await;
                    match until {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    _ = conn.as_mut() => {}
                    () = ends => {
                        conn.as_mut().graceful_shutdown();
                        let _ = conn.await;
                    }
                }
                counted.open.fetch_sub(1, Ordering::SeqCst);
                let mut unread = [0; 1024];
                let read = async { while matches!(rest.read(&mut unread).await, Ok(1..)) {} };
                let _ = tokio::time::timeout(Duration::from_secs(1), read).await;
            });
        }
    });
    (addr, seen)
}

async fn answer(req: Request<Incoming>, seen: Arc<Seen>) -> Result<Response<Pieces>, Infallible> {
    let (tx, rx) = mpsc::channel(4);
    let path = req.uri().path().to_owned();
    if path == "/never" {
        return std::future::pending().await;
    }
    if path == "/echo" {
        let mut said = format!("{:?} ", req.uri().authority()).into_bytes();
        if let Ok(sent) = req.into_body().collect().await {
            said.extend_from_slice(&sent.to_bytes());
        }
        let _ = tx.send(said.into()).await;
        return Ok(Response::new(Pieces(rx)));
    }
    if path == "/later" {
        tokio::spawn(async move {
            seen.reads.notified().await;
            let _ = req.into_body().collect().await;
            seen.reads.notify_one();
        });
        // (An upload that is not complete by then is cut off.)
        tokio::time::sleep(Duration::from_millis(200)).await;
        return Ok(Response::new(Pieces(rx)));
    }
    if path == "/deaf" {
        tokio::spawn(async move {
            while tx.send(Bytes::from_static(b"0123456789")).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            drop(req);
        });
        return Ok(Response::new(Pieces(rx)));
    }
    if req.method() == "POST" {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = req.into_body().collect().await;
    }
    tokio::spawn(async move {
        let send = async |piece: &'static [u8]| tx.send(Bytes::from_static(piece)).await.is_ok();
        match path.as_str() {
            "/big" => {
                for _ in 0..1024 {
                    if !send(&[b'x'; 16 * 1024]).await {
                        return;
                    }
                }
            }
            "/ticks" => while send(b"0123456789").await {},
            "/open" => {
                send(b"first").await;
                tx.closed().await;
            }
            _ => {
                send(b"ok").await;
            }
        }
    });
    Ok(Response::new(Pieces(rx)))
}

async fn gateway(targets: &[SocketAddr]) -> (Arc<Gateway>, SocketAddr) {
    patient(targets, 1_000).await
}

/// One that waits `ms` milliseconds for an answer.
async fn patient(targets: &[SocketAddr], ms: u32) -> (Arc<Gateway>, SocketAddr) {
    let targets: Vec<_> = targets
        .iter()
        .map(|t| json!({"address": t.to_string()}))
        .collect();
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                       "proxy_protocol": true, "trusted_proxies": ["127.0.0.1/32"]}],
        "upstreams": [{"id": "u", "tenant": "t", "protocol": "h2c", "targets": targets,
                       "timeouts": {"response_header_ms": ms}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}],
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("web").await.expect("addr");
    (gw, at)
}

/// A connection of the client with the address `ip`, its request sent.
async fn ask(web: SocketAddr, ip: &str, request: &str) -> TcpStream {
    let mut s = TcpStream::connect(web).await.expect("connect");
    s.set_nodelay(true).expect("option");
    let head = format!("PROXY TCP4 {ip} 127.0.0.1 1000 80\r\n{request}");
    s.write_all(head.as_bytes()).await.expect("sent");
    s
}

/// The status of a small page for the visitor `ip`, and how long it took.
/// `0`: no answer within three seconds.
async fn visit(web: SocketAddr, ip: &str) -> (u16, Duration) {
    let since = Instant::now();
    let request = "GET /small HTTP/1.1\r\nhost: h.test\r\nconnection: close\r\n\r\n";
    let mut s = ask(web, ip, request).await;
    let mut got = Vec::new();
    let whole = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut got)).await;
    let status = String::from_utf8_lossy(&got);
    let status = status.split(' ').nth(1).and_then(|s| s.parse().ok());
    let status = whole.ok().and(status).unwrap_or(0);
    (status, since.elapsed())
}

/// What `/echo` says of [`upload`].
const ECHOED: &str = "Some(h.test) hello world";

/// The answer to an upload in two pieces.
async fn upload(web: SocketAddr, ip: &str) -> String {
    let request = "POST /echo HTTP/1.1\r\nhost: h.test\r\nconnection: close\r\n\
                   transfer-encoding: chunked\r\n\r\n\
                   6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n";
    let mut s = ask(web, ip, request).await;
    let mut got = String::new();
    s.read_to_string(&mut got).await.expect("read");
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_that_do_not_read_hold_up_nobody() {
    let (app, _) = application(200, None).await;
    let (_gw, web) = gateway(&[app]).await;
    let big = "GET /big HTTP/1.1\r\nhost: h.test\r\n\r\n";
    let mut kept = Vec::new();
    for _ in 0..12 {
        kept.push(ask(web, "198.51.100.1", big).await);
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    // Neither another client nor another request of the same one waits.
    for ip in ["203.0.113.5", "203.0.113.6", "198.51.100.1"] {
        assert_eq!(visit(web, ip).await.0, 200, "{ip}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_requests_than_a_connection_takes_are_answered() {
    let (app, seen) = application(5, None).await;
    let (_gw, web) = gateway(&[app]).await;
    let open = "GET /open HTTP/1.1\r\nhost: h.test\r\n\r\n";
    let mut kept = Vec::new();
    for _ in 0..40 {
        let mut s = ask(web, "198.51.100.1", open).await;
        let mut first = [0; 12];
        let answered = tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut first));
        answered.await.expect("an answer in time").expect("read");
        assert_eq!(&first, b"HTTP/1.1 200");
        kept.push(s);
    }
    for ip in ["203.0.113.5", "198.51.100.1"] {
        assert_eq!(visit(web, ip).await.0, 200, "{ip}");
    }
    assert!(seen.connections.load(Ordering::SeqCst) >= 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_pieces_break_no_request_of_others() {
    let (app, _) = application(200, None).await;
    let (_gw, web) = gateway(&[app]).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let visitors: Vec<_> = (0..6)
        .map(|n| {
            let stop = stop.clone();
            tokio::spawn(async move {
                let ip = format!("203.0.113.{n}");
                let (mut good, mut bad) = (0, 0);
                while !stop.load(Ordering::Relaxed) {
                    match visit(web, &ip).await.0 {
                        200 => good += 1,
                        _ => bad += 1,
                    }
                }
                (good, bad)
            })
        })
        .collect();
    let mut kept = Vec::new();
    for _ in 0..8 {
        // An answer in small pieces that is not read, and an upload in them.
        let ticks = "GET /ticks HTTP/1.1\r\nhost: h.test\r\n\r\n";
        kept.push(ask(web, "198.51.100.1", ticks).await);
        let mut upload =
            "POST /x HTTP/1.1\r\nhost: h.test\r\ntransfer-encoding: chunked\r\n\r\n".to_owned();
        upload.push_str(&"1\r\nx\r\n".repeat(6_000));
        upload.push_str("0\r\n\r\n");
        kept.push(ask(web, "198.51.100.1", &upload).await);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let (mut good, mut bad) = (0, 0);
    for v in visitors {
        let (g, b) = v.await.expect("a visitor");
        (good, bad) = (good + g, bad + b);
    }
    assert!(good > 100, "{good} answers");
    assert_eq!(bad, 0, "of {good}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_is_kept_for_the_next_request() {
    let (app, seen) = application(200, None).await;
    let (_gw, web) = gateway(&[app]).await;
    for _ in 0..30 {
        assert_eq!(visit(web, "203.0.113.5").await.0, 200);
    }
    // An upload too, once the application has read it.
    let upload = "POST /small HTTP/1.1\r\nhost: h.test\r\ncontent-length: 5\r\n\
                  connection: close\r\n\r\nhello";
    for _ in 0..5 {
        let mut s = ask(web, "203.0.113.5", upload).await;
        let mut got = String::new();
        s.read_to_string(&mut got).await.expect("read");
        assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    }
    let made = seen.connections.load(Ordering::SeqCst);
    assert!(made <= 2, "{made} connections");

    // One whose answer nobody waits for any more is closed.
    let open = "GET /open HTTP/1.1\r\nhost: h.test\r\n\r\n";
    let mut s = ask(web, "203.0.113.5", open).await;
    let mut first = [0; 12];
    s.read_exact(&mut first).await.expect("an answer");
    let before = seen.open.load(Ordering::SeqCst);
    drop(s);
    assert!(
        eventually(Duration::from_secs(5), || {
            seen.open.load(Ordering::SeqCst) < before
        })
        .await
    );
    assert_eq!(visit(web, "203.0.113.5").await.0, 200);
}

/// An application may answer before it has read what it was sent. The next
/// one's body does not wait for that; what has none goes the same way as
/// before, and so does everything once it has been read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_application_has_not_read_holds_up_no_other_body() {
    let (app, seen) = application(200, None).await;
    let (_gw, web) = gateway(&[app]).await;
    let made = || seen.connections.load(Ordering::SeqCst);
    let (most, some) = ("x".repeat(60_000), "y".repeat(10_000));
    assert_eq!(code(web, "POST", "/later", &most).await, 200);
    assert_eq!(made(), 1);
    for _ in 0..3 {
        assert_eq!(code(web, "GET", "/small", "").await, 200);
    }
    assert_eq!(made(), 1);
    for _ in 0..3 {
        assert_eq!(code(web, "POST", "/small", &some).await, 200);
    }
    assert_eq!(made(), 2, "one for all the others");

    // The one that was used last is taken, so that is the first.
    assert_eq!(code(web, "GET", "/small", "").await, 200);
    seen.reads.notify_one();
    seen.reads.notified().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..12 {
        let two = tokio::join!(
            code(web, "POST", "/small", &some),
            code(web, "POST", "/echo", &some)
        );
        assert_eq!(two, (200, 200));
    }
    assert_eq!(made(), 2, "both are used again");
}

/// A request that nobody waits for any more takes no place at the
/// application either, whichever side gave up on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_given_up_leaves_no_connection_behind() {
    let (app, seen) = application(200, None).await;
    let (_gw, web) = gateway(&[app]).await;
    let open = || seen.open.load(Ordering::SeqCst);
    let whole = "/never HTTP/1.1\r\nhost: h.test\r\nconnection: close\r\n";
    let started = "POST /never HTTP/1.1\r\nhost: h.test\r\ncontent-length: 9\r\n\r\nhell";

    // The application does not answer in time.
    let mut all = Vec::new();
    for request in [
        format!("GET {whole}\r\n"),
        format!("POST {whole}content-length: 2\r\n\r\nhi"),
    ] {
        for _ in 0..5 {
            all.push(ask(web, "203.0.113.5", &request).await);
        }
    }
    assert!(eventually(Duration::from_secs(1), || open() == 10).await);
    for mut s in all {
        let mut got = String::new();
        s.read_to_string(&mut got).await.expect("read");
        assert!(got.starts_with("HTTP/1.1 504"), "{got}");
    }
    assert!(
        eventually(Duration::from_secs(5), || open() == 0).await,
        "{}",
        open()
    );

    // The client goes: before an answer, and in the middle of its request.
    let mut all = Vec::new();
    for request in [format!("GET {whole}\r\n"), started.to_owned()] {
        for _ in 0..5 {
            all.push(ask(web, "203.0.113.5", &request).await);
        }
    }
    assert!(eventually(Duration::from_secs(1), || open() == 10).await);
    let since = Instant::now();
    drop(all);
    assert!(
        eventually(Duration::from_secs(5), || open() == 0).await,
        "{}",
        open()
    );
    assert!(since.elapsed() < Duration::from_millis(900), "at once");
}

/// The same while the application answers and does not read what it is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_that_does_not_read_keeps_no_connection_of_a_client_that_went() {
    let (app, seen) = application(200, None).await;
    let (_gw, web) = gateway(&[app]).await;
    let open = || seen.open.load(Ordering::SeqCst);
    let request = "POST /deaf HTTP/1.1\r\nhost: h.test\r\ncontent-length: 100000000\r\n\r\n";
    let mut all = Vec::new();
    for _ in 0..3 {
        let mut s = ask(web, "203.0.113.5", request).await;
        let mut first = [0; 12];
        s.read_exact(&mut first).await.expect("an answer");
        // As much as it takes.
        let moment = Duration::from_millis(300);
        let piece = [b'x'; 64 * 1024];
        while let Ok(sent) = tokio::time::timeout(moment, s.write_all(&piece)).await {
            sent.expect("send");
        }
        all.push(s);
    }
    assert_eq!(open(), 3);
    drop(all);
    assert!(
        eventually(Duration::from_secs(5), || open() == 0).await,
        "{}",
        open()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_that_ends_its_connections_loses_no_request() {
    let (app, seen) = application(200, Some(Duration::from_millis(40))).await;
    let (_gw, web) = gateway(&[app]).await;
    let visitors: Vec<_> = (0..4)
        .map(|n| {
            tokio::spawn(async move {
                let ip = format!("203.0.113.{n}");
                let since = Instant::now();
                let (mut asked, mut wrong) = (0, Vec::new());
                while since.elapsed() < Duration::from_secs(2) {
                    let (status, took) = visit(web, &ip).await;
                    if status != 200 {
                        wrong.push(format!("GET: {status} after {took:?}"));
                    }
                    let sent = Instant::now();
                    let got = upload(web, &ip).await;
                    if !got.contains(ECHOED) {
                        wrong.push(format!("POST: {got:?} after {:?}", sent.elapsed()));
                    }
                    asked += 2;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                (asked, wrong)
            })
        })
        .collect();
    for v in visitors {
        let (asked, wrong) = v.await.expect("a visitor");
        assert!(wrong.is_empty(), "of {asked}: {wrong:#?}");
    }
    let made = seen.connections.load(Ordering::SeqCst);
    assert!(made > 8, "{made} connections");
}

/// The end of a connection can be there before the answer to its last request
/// is. That says nothing against the request: it is not sent a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_ends_its_connection_reaches_the_application_once() {
    let (app, seen) = application(200, Some(Duration::ZERO)).await;
    let (_gw, web) = gateway(&[app]).await;
    let visitors: Vec<_> = (0..8)
        .map(|n| {
            tokio::spawn(async move {
                for k in 0..40 {
                    let request = format!(
                        "POST /echo HTTP/1.1\r\nhost: h.test\r\nconnection: close\r\n\
                         x-name: {n}-{k}\r\ncontent-length: 11\r\n\r\nhello world"
                    );
                    let mut s = ask(web, &format!("203.0.113.{n}"), &request).await;
                    let mut got = String::new();
                    s.read_to_string(&mut got).await.expect("read");
                    assert!(got.contains(ECHOED), "{n}-{k}: {got}");
                }
            })
        })
        .collect();
    for v in visitors {
        v.await.expect("a visitor");
    }
    let mut names = std::mem::take(&mut *seen.names.lock().expect("names"));
    assert_eq!(names.len(), 8 * 40);
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 8 * 40, "some came twice");
}

/// Takes no request at all: each connection is ended once something was
/// asked on it, and nothing of that looked at.
async fn takes_nothing() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let made = Arc::new(AtomicUsize::new(0));
    let counted = made.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
                let away = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                let _ = s.write_all(&settings).await;
                let mut asked = [0; 1024];
                let _ = s.read(&mut asked).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = s.write_all(&away).await;
                while matches!(s.read(&mut asked).await, Ok(n) if n > 0) {}
            });
        }
    });
    (addr, made)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_that_takes_no_request_is_not_asked_for_ever() {
    let (nothing, made) = takes_nothing().await;
    let (_gw, web) = gateway(&[nothing]).await;
    for _ in 0..3 {
        let (status, took) = visit(web, "203.0.113.5").await;
        // As for one that cannot be reached.
        assert_eq!(status, 503);
        assert!(took < Duration::from_secs(2), "{took:?}");
    }
    let made = made.load(Ordering::SeqCst);
    assert!((1..=9).contains(&made), "{made} connections");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_one_target_does_not_take_goes_to_another() {
    let gone = {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        l.local_addr().expect("addr")
    };
    let (nothing, made) = takes_nothing().await;
    let (app, _) = application(200, None).await;
    let (_gw, web) = gateway(&[gone, nothing, app]).await;
    for _ in 0..6 {
        // The same request: who was asked for, and the whole upload.
        let got = upload(web, "203.0.113.5").await;
        assert!(got.contains(ECHOED), "{got}");
        assert_eq!(visit(web, "203.0.113.5").await.0, 200);
    }
    assert!(made.load(Ordering::SeqCst) > 0);
}

/// An application that keeps its connections, and ends one without a word
/// (no `GOAWAY`) just when the next request comes on it. On a connection
/// that has carried one before:
/// - `/closes`: it is closed, `/cuts`: by a reset, `/late`: after a second
///   and a half;
/// - `/begins`: it is closed once the answer has begun;
/// - `/takes-back`: it stays, and the request alone is ended;
/// - `/refuses`: as well, as one that was not looked at.
///
/// These are answered on a new one, but for `/late`, which gets nothing
/// there. `/never` ends any connection, and all else is answered.
struct Leaving {
    addr: SocketAddr,
    /// The requests it has read, and the number of their connections.
    seen: Arc<Mutex<Vec<(usize, String)>>>,
    listens: tokio::task::JoinHandle<()>,
}

impl Leaving {
    async fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let all = seen.clone();
        let listens = tokio::spawn(async move {
            let mut n = 0;
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(Self::serve(s, n, all.clone()));
                n += 1;
            }
        });
        Self {
            addr,
            seen,
            listens,
        }
    }

    async fn serve(s: TcpStream, n: usize, seen: Arc<Mutex<Vec<(usize, String)>>>) {
        let s = s.into_std().expect("a socket");
        let same = s.try_clone().expect("a descriptor");
        let s = TcpStream::from_std(s).expect("a socket");
        // `true`: by a reset.
        let (end, mut ends) = mpsc::channel::<bool>(1);
        let before = AtomicUsize::new(0);
        let answer = service_fn(|req: Request<Incoming>| {
            let kept = before.fetch_add(1, Ordering::SeqCst) > 0;
            let (end, seen) = (end.clone(), seen.clone());
            async move {
                let (head, body) = req.into_parts();
                let sent = body.collect().await.expect("a body").to_bytes();
                let path = head.uri.path().to_owned();
                let request = format!("{} {path} {:?} {sent:?}", head.method, head.headers);
                seen.lock().expect("lock").push((n, request));
                let (tx, rx) = mpsc::channel(4);
                let leaves = async |cut: bool| -> Result<Response<Pieces>, h2::Error> {
                    end.send(cut).await.expect("the connection");
                    std::future::pending().await
                };
                match path.as_str() {
                    "/never" => return leaves(false).await,
                    "/closes" if kept => return leaves(false).await,
                    "/cuts" if kept => return leaves(true).await,
                    "/late" if kept => {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                        return leaves(false).await;
                    }
                    "/late" => return std::future::pending().await,
                    "/takes-back" if kept => return Err(h2::Reason::INTERNAL_ERROR.into()),
                    "/refuses" if kept => return Err(h2::Reason::REFUSED_STREAM.into()),
                    "/begins" if kept => {
                        tokio::spawn(async move {
                            let _ = tx.send(Bytes::from_static(b"cont")).await;
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            let _ = end.send(false).await;
                            tx.closed().await;
                        });
                        return Ok(Response::new(Pieces(rx)));
                    }
                    _ => {}
                }
                if head.method != "HEAD" {
                    tx.send(Bytes::from_static(b"ok")).await.expect("taken");
                }
                Ok(Response::new(Pieces(rx)))
            }
        });
        let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(s), answer);
        tokio::select! {
            _ = conn => {}
            cut = ends.recv() => {
                if cut == Some(true) {
                    let same = socket2::SockRef::from(&same);
                    same.set_linger(Some(Duration::ZERO)).expect("option");
                }
            }
        }
    }

    /// The requests for `path`, and their connections.
    fn asked(&self, path: &str) -> Vec<(usize, String)> {
        let seen = self.seen.lock().expect("lock");
        let asked = |r: &&(usize, String)| r.1.split(' ').nth(1) == Some(path);
        seen.iter().filter(asked).cloned().collect()
    }
}

/// The status of the answer to a request with this body, `0` without one.
async fn code(web: SocketAddr, method: &str, path: &str, body: &str) -> u16 {
    let length = match body.len() {
        0 => String::new(),
        n => format!("content-length: {n}\r\n"),
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: h.test\r\ncookie: a=b\r\n{length}\
         connection: close\r\n\r\n{body}"
    );
    let mut s = ask(web, "203.0.113.5", &request).await;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await;
    let got = String::from_utf8_lossy(&got);
    let code = got.split(' ').nth(1).and_then(|c| c.parse().ok());
    code.unwrap_or(0)
}

/// Failed targets, as the gateway counts them.
fn failures(gw: &Gateway) -> Vec<String> {
    let all = gw.metrics().encode();
    let failed = |l: &&str| l.starts_with("gateway_upstream_errors_total") && !l.ends_with(" 0");
    all.lines().filter(failed).map(str::to_owned).collect()
}

const REPEATABLE: [&str; 5] = ["GET", "HEAD", "OPTIONS", "PUT", "DELETE"];

/// A connection that rests is closed by its application, and that may cross
/// with the next request on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_lost_with_a_kept_connection_is_answered() {
    for method in REPEATABLE {
        for path in ["/closes", "/cuts", "/refuses"] {
            let what = format!("{method} {path}");
            let app = Leaving::start().await;
            let (gw, web) = gateway(&[app.addr]).await;
            assert_eq!(code(web, "GET", "/", "").await, 200, "{what}");
            assert_eq!(code(web, method, path, "").await, 200, "{what}");
            let asked = app.asked(path);
            let on: Vec<_> = asked.iter().map(|a| a.0).collect();
            assert_eq!(on, [0, 1], "{what}: again, on a new connection");
            assert_eq!(asked[0].1, asked[1].1, "{what}: the same request");
            assert_eq!(failures(&gw), [""; 0], "{what}");
        }
    }
}

/// Only what may be repeated is, and only without an answer: the end of a
/// request alone is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_may_have_been_done_is_asked_once() {
    for (method, path, body, expected) in [
        ("POST", "/closes", "hello", 502),
        ("POST", "/closes", "", 502),
        ("PATCH", "/closes", "", 502),
        ("PUT", "/closes", "hello", 502),
        ("GET", "/closes", "hello", 502),
        ("POST", "/cuts", "", 502),
        ("GET", "/takes-back", "", 502),
        ("GET", "/begins", "", 200),
    ] {
        let what = format!("{method} {path} {body:?}");
        let app = Leaving::start().await;
        let (_gw, web) = gateway(&[app.addr]).await;
        assert_eq!(code(web, "GET", "/", "").await, 200, "{what}");
        assert_eq!(code(web, method, path, body).await, expected, "{what}");
        let asked = app.asked(path);
        assert_eq!(asked.len(), 1, "{what}: {asked:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_that_never_answers_is_asked_twice() {
    for method in REPEATABLE {
        let app = Leaving::start().await;
        let (gw, web) = gateway(&[app.addr]).await;
        assert_eq!(code(web, "GET", "/", "").await, 200, "{method}");
        assert_eq!(code(web, method, "/never", "").await, 502, "{method}");
        assert_eq!(app.asked("/never").len(), 2, "{method}");
        assert_eq!(failures(&gw).len(), 1, "{method}: the target's failure");
        // No connection is left, and a new one is not to be blamed on a race.
        assert_eq!(code(web, method, "/never", "").await, 502, "{method}");
        assert_eq!(app.asked("/never").len(), 3, "{method}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_goes_elsewhere_when_its_target_is_gone() {
    let mut one = Leaving::start().await;
    let (two, _) = application(200, None).await;
    let (_gw, web) = gateway(&[one.addr, two]).await;
    for _ in 0..4 {
        assert_eq!(code(web, "GET", "/", "").await, 200);
    }
    assert!(!one.asked("/").is_empty(), "has a connection");
    one.listens.abort();
    let _ = (&mut one.listens).await;
    for _ in 0..4 {
        assert_eq!(code(web, "GET", "/closes", "").await, 200);
    }
    assert_eq!(one.asked("/closes").len(), 1);
}

/// It may be the request that ends the application: it is not lost a second
/// time, with the connection kept to another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_is_sent_twice_at_most() {
    let (mut one, two) = (Leaving::start().await, Leaving::start().await);
    let (_gw, web) = gateway(&[one.addr, two.addr]).await;
    for _ in 0..4 {
        assert_eq!(code(web, "GET", "/", "").await, 200);
    }
    assert!(!one.asked("/").is_empty(), "has a connection");
    one.listens.abort();
    let _ = (&mut one.listens).await;
    // Until it is the turn of the first one.
    for _ in 0..8 {
        // The second one has a connection again.
        for _ in 0..2 {
            assert_eq!(code(web, "GET", "/", "").await, 200);
        }
        let before = two.asked("/never").len();
        assert_eq!(code(web, "GET", "/never", "").await, 502);
        if !one.asked("/never").is_empty() {
            assert!(two.asked("/never").len() <= before + 1);
            break;
        }
    }
    assert_eq!(one.asked("/never").len(), 1, "lost there");
}

/// The time limit is for both tries together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_request_has_no_more_time_than_others() {
    let app = Leaving::start().await;
    let (_gw, web) = patient(&[app.addr], 3000).await;
    assert_eq!(code(web, "GET", "/", "").await, 200);
    let since = Instant::now();
    assert_eq!(code(web, "GET", "/late", "").await, 504);
    let took = since.elapsed();
    // It was lost after half of the time.
    let time = Duration::from_millis(3000)..Duration::from_millis(4400);
    assert!(time.contains(&took), "{took:?}");
    assert_eq!(app.asked("/late").len(), 2);
}

const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;

/// A short frame (RFC 9113, 4.1).
fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(payload.len()).expect("a short one");
    let mut f = vec![0, 0, length, kind, flags, 0, 0, 0, stream];
    f.extend_from_slice(payload);
    f
}

/// Frame by frame, for what hyper's server does not send: the first request
/// on a connection is answered, and the next one (on stream 3) gets `last`
/// and the end of the connection.
async fn by_hand(
    mut s: TcpStream,
    n: usize,
    last: Vec<u8>,
    seen: Arc<Mutex<Vec<usize>>>,
) -> std::io::Result<()> {
    // What every client begins with.
    s.read_exact(&mut [0; 24]).await?;
    s.write_all(&frame(SETTINGS, 0, 0, b"")).await?;
    let mut kept = false;
    loop {
        let mut head = [0; 9];
        s.read_exact(&mut head).await?;
        let length = u16::from_be_bytes([head[1], head[2]]);
        s.read_exact(&mut vec![0; length.into()]).await?;
        if head[3] != HEADERS {
            continue;
        }
        seen.lock().expect("lock").push(n);
        if kept {
            break;
        }
        // `:status: 200`: all of the headers, and no body.
        s.write_all(&frame(HEADERS, 5, head[8], b"\x88")).await?;
        kept = true;
    }
    s.write_all(&last).await?;
    s.shutdown().await?;
    // Closed with something unread this would be a reset, which may
    // overtake what was said.
    while s.read(&mut [0; 1024]).await? > 0 {}
    Ok(())
}

/// How a request fares on a kept connection that ends after `last`: its
/// status, the connections it was read on, and whether the target failed.
async fn after(last: &[u8], method: &str) -> (u16, Vec<usize>, bool) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let app = l.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (last, all) = (last.to_vec(), seen.clone());
    tokio::spawn(async move {
        let mut n = 0;
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(by_hand(s, n, last.clone(), all.clone()));
            n += 1;
        }
    });
    let (gw, web) = gateway(&[app]).await;
    assert_eq!(code(web, "GET", "/", "").await, 200);
    let status = code(web, method, "/", "").await;
    let mut on = std::mem::take(&mut *seen.lock().expect("lock"));
    assert_eq!(on.remove(0), 0, "the one before");
    (status, on, !failures(&gw).is_empty())
}

/// hyper tells of an answer when its headers are complete, and of an interim
/// one not at all. So a request may go out again after an interim answer or
/// a part of the headers, unlike over HTTP/1.1. A frame that breaks off is an
/// error of its own, and not the end of a connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_is_seen_when_its_headers_are_complete() {
    let (again, once) = ((200, vec![0, 1], false), (502, vec![0], true));
    let answered = (200, vec![0], false);
    // `:status: 103`; `:status: 200` with more headers to come, and without.
    let interim = frame(HEADERS, 4, 3, b"\x08\x03103");
    let part = frame(HEADERS, 0, 3, b"\x88");
    let whole = [&interim[..], &frame(HEADERS, 5, 3, b"\x88")].concat();
    for (what, last, get, post) in [
        ("an interim answer", &interim[..], &again, &once),
        ("a part of the headers", &part, &again, &once),
        ("a part of a frame", &interim[..11], &once, &once),
        (
            "the answer after an interim one",
            &whole,
            &answered,
            &answered,
        ),
    ] {
        assert_eq!(after(last, "GET").await, *get, "{what}");
        assert_eq!(after(last, "POST").await, *post, "{what}");
    }
}

/// A `GOAWAY` names the last request that the target may have looked at. One
/// after it goes out again, whatever its method. Of the others it says no
/// more than the end of the connection does by itself (RFC 9113, 6.8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_named_in_a_goaway_is_as_good_as_lost_without_one() {
    use h2::Reason;
    let (again, once) = ((200, vec![0, 1], false), (502, vec![0], true));
    // An orderly end begins with the highest number there is.
    for (named, why, post) in [
        (1, Reason::NO_ERROR, &again),
        (3, Reason::NO_ERROR, &once),
        (3, Reason::INTERNAL_ERROR, &once),
        (3, Reason::ENHANCE_YOUR_CALM, &once),
        (u32::MAX >> 1, Reason::NO_ERROR, &once),
    ] {
        let said = [named, why.into()].map(u32::to_be_bytes).concat();
        let last = frame(GOAWAY, 0, 0, &said);
        assert_eq!(after(&last, "GET").await, again, "{named} {why:?}");
        assert_eq!(after(&last, "POST").await, *post, "{named} {why:?}");
    }
}
