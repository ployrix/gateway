//! The gateway's own HTTP/1.1 loop (`http1_server.rs`, experimental): plain requests
//! are answered by it, everything else by hyper on the same connection,
//! and a client cannot tell which of the two served it.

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

async fn start(target: SocketAddr, limits: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.set_http1_fast(true);
    gw.apply(config(json!({
        "version": 1,
        "limits": limits,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    (gw, addr)
}

/// Reads until `count` response heads are in (and the bytes of their
/// `Content-Length` bodies, unless `bodiless`).
async fn answers(s: &mut TcpStream, count: usize, bodiless: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        loop {
            let text = String::from_utf8_lossy(&pending).into_owned();
            let Some(end) = text.find("\r\n\r\n") else {
                break;
            };
            let len: usize = if bodiless {
                0
            } else {
                text[..end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .map(|v| v.trim().parse().expect("length"))
                    })
                    .expect("content-length")
            };
            if pending.len() < end + 4 + len {
                break;
            }
            out.push(String::from_utf8_lossy(&pending[..end + 4 + len]).into_owned());
            pending.drain(..end + 4 + len);
        }
        if out.len() >= count {
            assert!(pending.is_empty(), "bytes after the answers: {pending:?}");
            return out;
        }
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .expect("an answer in time")
            .expect("read");
        assert!(n > 0, "closed after {} of {count} answers", out.len());
        pending.extend_from_slice(&buf[..n]);
    }
}

async fn closed(s: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 64];
    matches!(
        tokio::time::timeout(within, s.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n";

#[tokio::test]
async fn requests_on_one_connection_are_answered_in_order() {
    let one = upstream("one").await;
    let (_gw, addr) = start(one.addr, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for i in 0..3 {
        s.write_all(GET).await.expect("request");
        let a = answers(&mut s, 1, false).await;
        assert!(a[0].starts_with("HTTP/1.1 200 OK\r\n"), "{i}: {}", a[0]);
        assert!(a[0].ends_with("\r\n\r\none"), "{i}: {}", a[0]);
        let head = a[0].to_ascii_lowercase();
        assert!(head.contains("\r\ncontent-length: 3\r\n"), "{}", a[0]);
        assert!(head.contains("\r\ndate: "), "{}", a[0]);
        assert!(!head.contains("transfer-encoding"), "{}", a[0]);
    }
    // Three at once: answered in order, nothing lost between them.
    let mut all = Vec::new();
    for p in ["/a", "/b", "/c"] {
        all.extend_from_slice(format!("GET {p} HTTP/1.1\r\nHost: h.test\r\n\r\n").as_bytes());
    }
    s.write_all(&all).await.expect("requests");
    assert_eq!(answers(&mut s, 3, false).await.len(), 3);
    assert_eq!(one.hits.load(Ordering::SeqCst), 6);
    let paths = one.paths.lock().expect("lock").clone();
    assert_eq!(paths[3..], ["/a", "/b", "/c"]);
}

#[tokio::test]
async fn a_head_request_gets_no_body_and_the_connection_goes_on() {
    let one = upstream("one").await;
    let (_gw, addr) = start(one.addr, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"HEAD / HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    let a = answers(&mut s, 1, true).await;
    assert!(a[0].starts_with("HTTP/1.1 200 OK\r\n"), "{}", a[0]);
    s.write_all(GET).await.expect("request");
    let a = answers(&mut s, 1, false).await;
    assert!(a[0].ends_with("\r\n\r\none"), "{}", a[0]);
}

/// Open connections go off the count again: at once, after an answer, and
/// after a request that makes no sense.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_connections_are_not_counted_as_open() {
    let one = upstream("one").await;
    let (gw, addr) = start(one.addr, json!({})).await;
    let open = || {
        let line = "connections_active{listener=\"web\"} ";
        let metrics = gw.metrics().encode();
        let count = metrics.lines().find_map(|l| l.split_once(line));
        count.map_or(0, |(_, n)| n.parse::<i64>().expect("a number"))
    };
    let limit = Duration::from_secs(5);
    let mut all = Vec::new();
    for ask in [&b""[..], GET, b"NOT HTTP\r\n\r\n"] {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        assert!(eventually(limit, || open() == 1).await, "{}", open());
        s.write_all(ask).await.expect("write");
        if ask == GET {
            answers(&mut s, 1, false).await;
        }
        drop(s);
        assert!(eventually(limit, || open() == 0).await, "{}", open());
    }
    for n in 1..=5 {
        all.push(TcpStream::connect(addr).await.expect("connect"));
        assert!(eventually(limit, || open() == n).await, "{}", open());
    }
    all.truncate(2);
    assert!(eventually(limit, || open() == 2).await, "{}", open());
}

/// A plain `Connection` header does not change who serves a request, and
/// the answer is what hyper's is.
#[tokio::test]
async fn a_plain_connection_header_is_understood() {
    let one = upstream("one").await;
    for fast in [true, false] {
        let (gw, addr) = start(one.addr, json!({})).await;
        gw.set_http1_fast(fast);
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let keep = b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: keep-alive\r\n\r\n";
        for _ in 0..2 {
            s.write_all(keep).await.expect("request");
            let a = answers(&mut s, 1, false).await;
            assert!(a[0].starts_with("HTTP/1.1 200"), "{fast}: {}", a[0]);
            let head = a[0].to_ascii_lowercase();
            assert!(!head.contains("\r\nconnection:"), "{fast}: {}", a[0]);
        }
        // What follows a request that ends the connection is not served.
        let before = one.hits.load(Ordering::SeqCst);
        let mut last = b"GET /last HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n".to_vec();
        last.extend_from_slice(GET);
        s.write_all(&last).await.expect("requests");
        let a = answers(&mut s, 1, false).await;
        assert!(a[0].ends_with("\r\n\r\none"), "{fast}: {}", a[0]);
        let head = a[0].to_ascii_lowercase();
        assert!(
            head.contains("\r\nconnection: close\r\n"),
            "{fast}: {}",
            a[0]
        );
        assert!(closed(&mut s, Duration::from_secs(2)).await, "{fast}");
        assert_eq!(one.hits.load(Ordering::SeqCst), before + 1, "{fast}");
    }
}

#[tokio::test]
async fn other_requests_are_served_by_hyper_on_the_same_connection() {
    let one = upstream("one").await;
    let (_gw, addr) = start(one.addr, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(GET).await.expect("request");
    assert_eq!(answers(&mut s, 1, false).await.len(), 1);
    // A body, with the next plain request right behind it.
    let mut both = b"POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\n\r\nhello".to_vec();
    both.extend_from_slice(GET);
    s.write_all(&both).await.expect("requests");
    let a = answers(&mut s, 2, false).await;
    assert!(a.iter().all(|r| r.starts_with("HTTP/1.1 200")), "{a:?}");
    // A body that comes after its head.
    s.write_all(b"POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 5\r\n\r\nhe")
        .await
        .expect("head");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut rest = b"llo".to_vec();
    rest.extend_from_slice(GET);
    s.write_all(&rest).await.expect("rest");
    let a = answers(&mut s, 2, false).await;
    assert!(a.iter().all(|r| r.starts_with("HTTP/1.1 200")), "{a:?}");
    // Chunked, in two writes.
    s.write_all(
        b"POST /c HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
    )
    .await
    .expect("request");
    tokio::time::sleep(Duration::from_millis(50)).await;
    s.write_all(b"0\r\n\r\n").await.expect("end");
    assert_eq!(answers(&mut s, 1, false).await.len(), 1);
    // Idle long enough for hyper to give the connection back, then plain
    // requests again.
    tokio::time::sleep(Duration::from_millis(520)).await;
    for _ in 0..2 {
        s.write_all(GET).await.expect("request");
        assert_eq!(answers(&mut s, 1, false).await.len(), 1);
    }
    // A head in two pieces.
    s.write_all(b"GET /split HTTP/1.1\r\nHo")
        .await
        .expect("part");
    tokio::time::sleep(Duration::from_millis(50)).await;
    s.write_all(b"st: h.test\r\n\r\n").await.expect("rest");
    assert_eq!(answers(&mut s, 1, false).await.len(), 1);
    // An announced close is honoured.
    s.write_all(b"GET /last HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("request");
    let a = answers(&mut s, 1, false).await;
    assert!(
        a[0].to_ascii_lowercase().contains("connection: close"),
        "{}",
        a[0]
    );
    assert!(closed(&mut s, Duration::from_secs(2)).await);
    let paths = one.paths.lock().expect("lock").clone();
    assert_eq!(
        paths,
        ["/", "/p", "/", "/p", "/", "/c", "/", "/", "/split", "/last"]
    );
}

#[tokio::test]
async fn an_upgrade_after_plain_requests_still_switches() {
    let one = upstream("one").await;
    let (_gw, addr) = start(one.addr, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(GET).await.expect("request");
    assert_eq!(answers(&mut s, 1, false).await.len(), 1);
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .expect("request");
    let a = answers(&mut s, 1, true).await;
    assert!(a[0].starts_with("HTTP/1.1 101"), "{}", a[0]);
    s.write_all(b"ping").await.expect("data");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("echo in time")
        .expect("read");
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn what_hyper_refuses_is_still_refused() {
    let one = upstream("one").await;
    let (_gw, addr) = start(one.addr, json!({})).await;
    for bad in [
        &b"GET / HTTP/1.1\r\nHost : h.test\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        b"GET / HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"G@T / HTTP/1.1\r\nHost: h.test\r\n\r\n",
    ] {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(GET).await.expect("request");
        assert_eq!(answers(&mut s, 1, false).await.len(), 1);
        s.write_all(bad).await.expect("request");
        let a = answers(&mut s, 1, false).await;
        assert!(a[0].starts_with("HTTP/1.1 400"), "{}", a[0]);
        assert!(closed(&mut s, Duration::from_secs(2)).await);
    }
    assert_eq!(
        one.hits.load(Ordering::SeqCst),
        4,
        "only the plain requests"
    );
}

#[tokio::test]
async fn an_idle_and_a_stalled_connection_end_each_by_its_timeout() {
    let one = upstream("one").await;
    let (_gw, addr) = start(
        one.addr,
        json!({"request_header_timeout_ms": 700, "idle_connection_timeout_ms": 1500}),
    )
    .await;
    // Idle after an answer.
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(GET).await.expect("request");
    assert_eq!(answers(&mut s, 1, false).await.len(), 1);
    let started = std::time::Instant::now();
    assert!(closed(&mut s, Duration::from_secs(4)).await, "idle");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1450) && took < Duration::from_millis(2500),
        "{took:?}"
    );
    // A head that never ends; a byte before the deadline buys no time.
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let started = std::time::Instant::now();
    s.write_all(b"GET / HTTP/1.1\r\nHo").await.expect("part");
    tokio::time::sleep(Duration::from_millis(400)).await;
    s.write_all(b"st").await.expect("byte");
    assert!(closed(&mut s, Duration::from_secs(3)).await, "stalled");
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(650) && took < Duration::from_millis(1300),
        "{took:?}"
    );
}

/// Reads start small and grow with the heads a connection sends: a head
/// larger than the first read, a small one after it and a larger one
/// again are all answered on the same connection.
#[tokio::test]
async fn heads_larger_than_the_first_read_are_served() {
    let one = upstream("one").await;
    let (_gw, addr) = start(one.addr, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for cookie in [2600, 40, 3400, 900] {
        let req = format!(
            "GET / HTTP/1.1\r\nHost: h.test\r\nCookie: c={}\r\n\r\n",
            "x".repeat(cookie)
        );
        s.write_all(req.as_bytes()).await.expect("request");
        let a = answers(&mut s, 1, false).await;
        assert!(a[0].starts_with("HTTP/1.1 200"), "{cookie}: {}", a[0]);
    }
}

#[tokio::test]
async fn a_draining_gateway_answers_and_closes() {
    let one = upstream("one").await;
    let (gw, addr) = start(one.addr, json!({})).await;
    let mut idle = TcpStream::connect(addr).await.expect("connect");
    idle.write_all(GET).await.expect("request");
    assert_eq!(answers(&mut idle, 1, false).await.len(), 1);
    let mut busy = TcpStream::connect(addr).await.expect("connect");
    busy.write_all(b"GET /slow HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let drain = tokio::spawn(async move { gw.drain(Duration::from_secs(5)).await });
    assert!(
        closed(&mut idle, Duration::from_secs(2)).await,
        "idle one closes"
    );
    let a = answers(&mut busy, 1, false).await;
    assert!(a[0].starts_with("HTTP/1.1 200"), "{}", a[0]);
    assert!(
        a[0].to_ascii_lowercase().contains("connection: close"),
        "{}",
        a[0]
    );
    assert!(closed(&mut busy, Duration::from_secs(2)).await);
    let _ = drain.await;
}

/// An upstream that answers every request with the body it was sent, and
/// counts its connections.
async fn echo_upstream() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = conns.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut pending: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&pending).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len: usize = text[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(|v| v.trim().parse().expect("length"))
                            })
                            .unwrap_or(0);
                        if pending.len() >= end + 4 + len {
                            let body: Vec<u8> = pending[end + 4..end + 4 + len].to_vec();
                            pending.drain(..end + 4 + len);
                            let mut out = format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                                body.len()
                            )
                            .into_bytes();
                            out.extend_from_slice(&body);
                            if s.write_all(&out).await.is_err() {
                                return;
                            }
                            continue;
                        }
                    }
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&buf[..n]),
                    }
                }
            });
        }
    });
    (addr, conns)
}

/// A body that arrives with its head is handed to the upstream as it is,
/// the request behind it is not taken for part of it, and the upstream
/// connection is used again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_small_body_is_forwarded_whole() {
    let (target, conns) = echo_upstream().await;
    let (_gw, addr) = start(target, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    for round in 0..3 {
        let mut both =
            b"POST /p HTTP/1.1\r\nHost: h.test\r\nContent-Length: 11\r\n\r\nhello world".to_vec();
        both.extend_from_slice(GET);
        both.extend_from_slice(b"PUT /e HTTP/1.1\r\nHost: h.test\r\nContent-Length: 0\r\n\r\n");
        s.write_all(&both).await.expect("requests");
        let a = answers(&mut s, 3, false).await;
        assert!(
            a[0].ends_with("\r\n\r\nhello world"),
            "round {round}: {}",
            a[0]
        );
        assert!(a[1].ends_with("\r\n\r\n"), "round {round}: {}", a[1]);
        assert!(a[2].ends_with("\r\n\r\n"), "round {round}: {}", a[2]);
        assert!(a.iter().all(|r| r.starts_with("HTTP/1.1 200")), "{a:?}");
    }
    assert_eq!(conns.load(Ordering::SeqCst), 1, "one upstream connection");
}

/// A client that goes away while a response body is slow to come ends the
/// exchange: the upstream connection is closed, not held until it speaks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_mid_body_frees_the_upstream() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let target = listener.local_addr().expect("addr");
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf).await;
        // The head and a part of the body, then silence.
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc")
            .await
            .expect("head");
        // The end of the gateway's side shows as the end of the stream.
        let ended = matches!(s.read(&mut buf).await, Ok(0) | Err(_));
        let _ = closed_tx.send(ended);
    });
    let (_gw, addr) = start(target, json!({})).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(GET).await.expect("request");
    let mut got = [0u8; 4096];
    let n = s.read(&mut got).await.expect("head");
    assert!(got[..n].starts_with(b"HTTP/1.1 200"));
    drop(s);
    let ended = tokio::time::timeout(Duration::from_secs(3), closed_rx)
        .await
        .expect("the upstream connection ends soon after the client's")
        .expect("upstream task");
    assert!(ended);
}

/// A TLS stream that broke right behind a request (a record that does
/// not decrypt, read with the request's last bytes) is closed at once,
/// not when the next head would have been due. (The error of such a read
/// is kept by the stream; `ParkIo::poll_park` asks for it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tls_stream_that_broke_behind_a_request_is_closed_at_once() {
    use std::io::Write as _;
    let one = upstream("one").await;
    let dir = TempDir::new("own-loop-tls");
    let cert = self_signed(dir.path(), "a", &["h.test"]);
    let gw = Gateway::new(None);
    gw.set_http1_fast(true);
    gw.apply(config(json!({
        "version": 1,
        "limits": {"request_header_timeout_ms": 20_000},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "c", "hosts": ["h.test"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    // Where the server's TLS stops reading from the socket is its own
    // business (how much it asks for at a time, how the bytes arrive), so
    // the broken record is sent behind requests of several sizes, in one
    // write with them: one that fills a read of 4096 bytes exactly (the
    // record behind it is then met by a later read of the same request),
    // and others that leave it in the same read or the next request's.
    // Wherever the error is met, the connection must not stay open until
    // the next head would have been due (20 s here).
    for pad in [0usize, 1024, 4096 - 22 - 41, 9000] {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
        let tls = tls_connector(&[&cert])
            .connect(name, tcp)
            .await
            .expect("handshake");
        let (mut tcp, mut session) = tls.into_inner();
        let mut request = b"GET / HTTP/1.1\r\nHost: h.test\r\nX-Pad: ".to_vec();
        request.resize(request.len() + pad, b'p');
        request.extend_from_slice(b"\r\n\r\n");
        session.writer().write_all(&request).expect("plaintext");
        let mut wire = Vec::new();
        while session.wants_write() {
            session.write_tls(&mut wire).expect("record");
        }
        // Application data that no key made.
        wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x20]);
        wire.extend_from_slice(&[0xa5; 32]);
        tcp.write_all(&wire).await.expect("request");
        let started = std::time::Instant::now();
        let mut buf = [0u8; 4096];
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(tcp.read(&mut buf).await, Ok(0) | Err(_)) {
                    break;
                }
            }
        })
        .await;
        assert!(
            closed.is_ok(),
            "padding {pad}: still open after {:?}: closed only by the header timeout",
            started.elapsed()
        );
    }
}

/// A client that sends its first request as the gateway begins to stop is
/// answered.
#[tokio::test]
async fn a_first_request_that_meets_a_stop_is_answered() {
    let one = upstream("one").await;
    let (gw, addr) = start(one.addr, json!({})).await;
    let mut all = Vec::new();
    for _ in 0..8 {
        all.push(TcpStream::connect(addr).await.expect("connect"));
    }
    // Accepted, and waiting for the first byte.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let drain = tokio::spawn(async move { gw.drain(Duration::from_secs(5)).await });
    for s in &mut all {
        s.write_all(GET).await.expect("request");
    }
    for s in &mut all {
        let a = answers(s, 1, false).await;
        assert!(a[0].starts_with("HTTP/1.1 200"), "{}", a[0]);
        assert!(closed(s, Duration::from_secs(2)).await);
    }
    let _ = drain.await;
}

/// Over TLS, what the gateway has of an answer reaches the client although
/// the application pauses: a full socket leaves some of it in the TLS
/// stream, and it must not stay there until the next piece comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_of_an_answer_waits_for_the_application() {
    // More than the sockets between hold.
    const HALF: usize = 4 * 1024 * 1024;
    const PAUSE: Duration = Duration::from_secs(12);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let target = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = vec![0u8; 4096];
                let n = s.read(&mut head).await.unwrap_or(0);
                let sized = head[..n].starts_with(b"GET /sized");
                let half = if sized {
                    vec![b'x'; HALF]
                } else {
                    let mut chunk = b"8000\r\n".to_vec();
                    chunk.resize(chunk.len() + 0x8000, b'x');
                    chunk.extend_from_slice(b"\r\n");
                    chunk.repeat(HALF / 0x8000)
                };
                let framing = if sized {
                    format!("Content-Length: {}", 2 * HALF)
                } else {
                    "Transfer-Encoding: chunked".to_owned()
                };
                let head = format!("HTTP/1.1 200 OK\r\n{framing}\r\n\r\n");
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&half).await;
                tokio::time::sleep(PAUSE).await;
                let _ = s.write_all(&half).await;
                if !sized {
                    let _ = s.write_all(b"0\r\n\r\n").await;
                }
            });
        }
    });
    let dir = TempDir::new("own-loop-flush");
    let cert = self_signed(dir.path(), "a", &["h.test"]);
    let gw = Gateway::new(None);
    gw.set_http1_fast(true);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [{"name": "c", "hosts": ["h.test"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    let mut all = tokio::task::JoinSet::new();
    for path in ["/sized", "/chunked"].repeat(4) {
        let connector = tls_connector(&[&cert]);
        all.spawn(async move {
            let started = std::time::Instant::now();
            let tcp = TcpStream::connect(addr).await.expect("connect");
            let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
            let mut tls = connector.connect(name, tcp).await.expect("handshake");
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: h.test\r\nConnection: keep-alive\r\n\r\n");
            tls.write_all(request.as_bytes()).await.expect("request");
            // Slower than the gateway writes: the socket is full to the end.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let (mut got, mut buf) = (0, vec![0u8; 64 * 1024]);
            while got < HALF && started.elapsed() < PAUSE - Duration::from_millis(500) {
                let left = PAUSE - Duration::from_millis(500) - started.elapsed();
                if let Ok(n) = tokio::time::timeout(left, tls.read(&mut buf)).await {
                    got += buf[..n.expect("read")]
                        .iter()
                        .filter(|b| **b == b'x')
                        .count();
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
            (path, got)
        });
    }
    while let Some(one) = all.join_next().await {
        let (path, got) = one.expect("client");
        assert!(got >= HALF, "{path}: {} bytes held back", HALF - got);
    }
}

/// The end of a connection goes with the last of its answer: all of the
/// answer is there, whatever its size and shape, the end comes with it, and
/// nothing is held back until a timer of the kernel sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_answer_and_the_end_come_together() {
    let big = "x".repeat(3_000_000);
    let shapes = [
        ("/none", "HTTP/1.1 204 No Content\r\n\r\n".to_owned(), 0),
        (
            "/small",
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_owned(),
            5,
        ),
        (
            "/empty",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned(),
            0,
        ),
        (
            "/chunks",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
                .to_owned(),
            5,
        ),
        (
            "/big",
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{big}",
                big.len()
            ),
            big.len(),
        ),
        (
            "/bigchunk",
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big}\r\n0\r\n\r\n",
                big.len()
            ),
            big.len(),
        ),
    ];
    let answers: std::collections::HashMap<&str, String> = shapes
        .iter()
        .map(|(path, answer, _)| (*path, answer.clone()))
        .collect();
    let answers = Arc::new(answers);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let target = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let answers = answers.clone();
            tokio::spawn(async move {
                let mut asked = Vec::new();
                while s.read_buf(&mut asked).await.is_ok_and(|n| n > 0) {
                    if !asked.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&asked).into_owned();
                    let path = text.split(' ').nth(1).expect("a path");
                    if s.write_all(answers[path].as_bytes()).await.is_err() {
                        return;
                    }
                    asked.clear();
                }
            });
        }
    });
    let (_gw, addr) = start(target, json!({})).await;
    let started = std::time::Instant::now();
    let rounds = 20;
    for round in 0..rounds {
        for (path, _, len) in &shapes {
            // (Read slowly, the big ones do not fit the socket at once.)
            for ask in [
                format!("GET {path} HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n"),
                format!("GET {path} HTTP/1.0\r\nHost: h.test\r\n\r\n"),
            ] {
                let mut s = TcpStream::connect(addr).await.expect("connect");
                s.write_all(ask.as_bytes()).await.expect("write");
                let mut got = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got))
                    .await
                    .expect("the end comes")
                    .expect("not reset");
                let at = got
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("a head")
                    + 4;
                let head = String::from_utf8_lossy(&got[..at]).to_ascii_lowercase();
                let chunked = head.contains("transfer-encoding: chunked");
                let body = got.len() - at;
                if chunked {
                    assert!(got.ends_with(b"\r\n0\r\n\r\n"), "{path}, round {round}");
                    assert!(body > *len, "{path}: {body}");
                } else {
                    assert_eq!(body, *len, "{path}, round {round}: {head}");
                }
            }
        }
    }
    // Held back, an answer would wait for 200 ms.
    let each = started.elapsed() / (rounds * shapes.len() as u32 * 2);
    assert!(each < Duration::from_millis(100), "{each:?} each");
}
