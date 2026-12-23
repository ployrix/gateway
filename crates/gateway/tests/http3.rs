//! HTTP/3 over QUIC (feature `http3`): requests reach the same routes as
//! over TCP, bodies stream both ways, HTTPS on TCP advertises `Alt-Svc`,
//! the host must match the connection's certificate, and turning HTTP/3
//! on and off applies to a running listener.
#![cfg(feature = "http3")]

mod common;

use bytes::{Buf, Bytes, BytesMut};
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Answers with what it received: method, path, framing and body length.
/// `/big` answers 1 MiB.
async fn app() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    if req.uri().path() == "/late" {
                        let _ = req.into_body().collect().await;
                        tokio::time::sleep(Duration::from_millis(2_500)).await;
                        return Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())));
                    }
                    if req.uri().path() == "/big" {
                        let body = Bytes::from(vec![b'x'; 1 << 20]);
                        return Ok(Response::new(Full::new(body)));
                    }
                    let h = |n: &str| {
                        req.headers()
                            .get(n)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-")
                            .to_owned()
                    };
                    let line = format!(
                        "{} {} te={} cl={} proto={} host={}",
                        req.method(),
                        req.uri().path(),
                        h("transfer-encoding"),
                        h("content-length"),
                        h("x-forwarded-proto"),
                        h("host"),
                    );
                    let body = req.into_body().collect().await.expect("body").to_bytes();
                    Ok(Response::new(Full::new(Bytes::from(format!(
                        "{line} len={}",
                        body.len()
                    )))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

fn doc(app: SocketAddr, cert: &TestCert, other: &TestCert, h3: bool) -> serde_json::Value {
    let mut listener = json!({"name": "secure", "address": "127.0.0.1:0", "protocol": "https"});
    if h3 {
        listener["http3"] = json!({});
    }
    json!({
        "version": 1,
        "listeners": [listener],
        "certificates": [
            {"name": "site", "hosts": ["h3.test"], "cert_path": cert.cert_path, "key_path": cert.key_path},
            {"name": "other", "hosts": ["other.test"], "cert_path": other.cert_path, "key_path": other.key_path}
        ],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.to_string()}]}],
        "routes": [
            {"id": "r", "tenant": "t", "listeners": ["secure"], "hosts": ["h3.test", "other.test"],
             "action": {"type": "forward", "upstream": "u"}}
        ]
    })
}

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

async fn h3_client(addr: SocketAddr, roots: &[&TestCert], sni: &str) -> Sender {
    h3_connection(addr, roots, sni, quinn::TransportConfig::default())
        .await
        .0
}

async fn quic_connection(
    addr: SocketAddr,
    roots: &[&TestCert],
    sni: &str,
    transport: quinn::TransportConfig,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut store = rustls::RootCertStore::empty();
    for c in roots {
        store.add(c.der.clone()).expect("root");
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("addr")).expect("udp");
    let mut client = quinn::ClientConfig::new(Arc::new(quic));
    client.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client);
    let conn = endpoint
        .connect(addr, sni)
        .expect("connect")
        .await
        .expect("QUIC handshake");
    (endpoint, conn)
}

async fn h3_connection(
    addr: SocketAddr,
    roots: &[&TestCert],
    sni: &str,
    transport: quinn::TransportConfig,
) -> (Sender, quinn::Connection) {
    let (endpoint, conn) = quic_connection(addr, roots, sni, transport).await;
    let quic = conn.clone();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3 client");
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        drop(endpoint);
    });
    (send, quic)
}

async fn h3_request(
    send: &mut Sender,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let req = Request::builder()
        .method(method)
        .uri(url)
        .body(())
        .expect("request");
    let mut stream = send.send_request(req).await.expect("send");
    if let Some(b) = body {
        // In small pieces, as a streaming upload would arrive.
        for c in b.chunks(1000) {
            stream
                .send_data(Bytes::copy_from_slice(c))
                .await
                .expect("data");
        }
    }
    stream.finish().await.expect("finish");
    let resp = stream.recv_response().await.expect("response");
    let mut out = BytesMut::new();
    while let Some(mut chunk) = stream.recv_data().await.expect("data") {
        out.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    (resp.status(), resp.headers().clone(), out.freeze())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_over_http3_reach_the_same_routes() {
    let dir = TempDir::new("h3");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let app = app().await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(app, &cert, &other, true)))
        .await
        .expect("apply");
    let tcp = gw.listener_addr("secure").await.expect("tcp addr");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    assert_eq!(tcp.port(), udp.port(), "same port number");

    // HTTPS over TCP advertises HTTP/3 on that port.
    let connector = tls_connector(&[&cert]);
    let (mut send, _) = tls_conn(tcp, &connector, "h3.test").await;
    let req = Request::get("/")
        .header(http::header::HOST, "h3.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .expect("req");
    let resp = send.send_request(req).await.expect("resp");
    assert_eq!(
        resp.headers()["alt-svc"],
        format!("h3=\":{}\"; ma=86400", udp.port())
    );

    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    // A GET has no body upstream: neither chunked nor a length.
    let (code, headers, body) = h3_request(&mut c, "GET", "https://h3.test/a", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, "GET /a te=- cl=- proto=https host=h3.test len=0");
    assert!(!headers.contains_key("connection"));
    // An upload streams through.
    let data = vec![7u8; 100_000];
    let (code, _, body) = h3_request(&mut c, "POST", "https://h3.test/up", Some(&data)).await;
    assert_eq!(code, StatusCode::OK);
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(
        body.starts_with("POST /up te=chunked") && body.ends_with("len=100000"),
        "{body}"
    );
    // A large response arrives whole.
    let (code, _, body) = h3_request(&mut c, "GET", "https://h3.test/big", None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body.len(), 1 << 20);
    // Several requests at once on one connection.
    let mut tasks = Vec::new();
    for i in 0..20 {
        let mut c = c.clone();
        tasks.push(tokio::spawn(async move {
            h3_request(&mut c, "GET", &format!("https://h3.test/p{i}"), None).await
        }));
    }
    for (i, t) in tasks.into_iter().enumerate() {
        let (code, _, body) = t.await.expect("task");
        assert_eq!(code, StatusCode::OK);
        assert!(body.starts_with(format!("GET /p{i} ").as_bytes()));
    }
    // A host served by another certificate is refused on this connection.
    let (code, _, _) = h3_request(&mut c, "GET", "https://other.test/", None).await;
    assert_eq!(code, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_turns_on_and_off_on_a_running_listener() {
    let dir = TempDir::new("h3-toggle");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let app = app().await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(app, &cert, &other, false)))
        .await
        .expect("apply");
    let tcp = gw.listener_addr("secure").await.expect("addr");
    assert!(gw.http3_addr("secure").await.is_none());

    gw.apply(config(doc(app, &cert, &other, true)))
        .await
        .expect("apply with HTTP/3");
    assert_eq!(gw.listener_addr("secure").await, Some(tcp), "TCP kept");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 started");
    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    let (code, _, _) = h3_request(&mut c, "GET", "https://h3.test/", None).await;
    assert_eq!(code, StatusCode::OK);

    gw.apply(config(doc(app, &cert, &other, false)))
        .await
        .expect("apply without HTTP/3");
    assert!(gw.http3_addr("secure").await.is_none());
    // TCP responses no longer advertise it.
    let connector = tls_connector(&[&cert]);
    let (mut send, _) = tls_conn(tcp, &connector, "h3.test").await;
    let resp = send
        .send_request(
            Request::get("/")
                .header(http::header::HOST, "h3.test")
                .body(http_body_util::Empty::<Bytes>::new())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert!(!resp.headers().contains_key("alt-svc"));
}

/// A client that does not read its answer loses it after the write timeout,
/// one that reads slowly but steadily gets it whole, and one that asks for
/// nothing loses the connection: its own keep-alive answers do not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_and_idle_http3_clients_have_the_limits_of_the_others() {
    let dir = TempDir::new("h3-slow");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    let mut cfg = doc(app().await, &cert, &other, true);
    cfg["limits"] = json!({
        "client_write_timeout_ms": 600, "idle_connection_timeout_ms": 1_500,
        "request_header_timeout_ms": 1_000
    });
    gw.apply(config(cfg)).await.expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    // Room for a small part of the answer only.
    let narrow = || {
        let mut t = quinn::TransportConfig::default();
        t.stream_receive_window((64u32 * 1024).into())
            .receive_window((1u32 << 20).into())
            .keep_alive_interval(Some(Duration::from_millis(200)));
        t
    };
    let ask = || {
        let req = Request::get("https://h3.test/big").body(());
        req.expect("request")
    };
    let (mut c, quic) = h3_connection(udp, &[&cert], "h3.test", narrow()).await;

    let mut slow = c.send_request(ask()).await.expect("send");
    slow.finish().await.expect("finish");
    slow.recv_response().await.expect("response");
    let mut got = 0;
    // The answer is a megabyte: this takes about two seconds.
    while let Some(piece) = slow.recv_data().await.expect("steady reader") {
        got += piece.remaining();
        tokio::time::sleep(Duration::from_micros(piece.remaining() as u64 * 2)).await;
    }
    assert_eq!(got, 1 << 20);

    let mut stuck = c.send_request(ask()).await.expect("send");
    stuck.finish().await.expect("finish");
    stuck.recv_response().await.expect("response");
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let mut got = 0;
    let end = loop {
        match stuck.recv_data().await {
            Ok(Some(piece)) => got += piece.remaining(),
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    assert!(end.is_err() && got < 1 << 20, "{got} bytes, {end:?}");
    let metrics = gw.metrics().encode();
    assert!(
        metrics.contains("gateway_client_limit_rejections_total{kind=\"slow_reader\"} 1"),
        "counted"
    );
    // The connection itself is fine, and in use for as long as it is used.
    for _ in 0..4 {
        let (code, _, _) = h3_request(&mut c, "GET", "https://h3.test/a", None).await;
        assert_eq!(code, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    let idle_since = std::time::Instant::now();
    let limit = Duration::from_secs(10);
    tokio::time::timeout(limit, quic.closed())
        .await
        .expect("idle: closed");
    assert!(idle_since.elapsed() > Duration::from_millis(500));

    // One that never asks has as long as a first request would.
    let (_c, quic) = h3_connection(udp, &[&cert], "h3.test", narrow()).await;
    let since = std::time::Instant::now();
    tokio::time::timeout(limit, quic.closed())
        .await
        .expect("no request: closed");
    assert!(
        since.elapsed() < Duration::from_secs(5),
        "{:?}",
        since.elapsed()
    );
}

/// Between a client and the gateway: what goes to the client passes at
/// `rate` bytes per second, nothing is lost.
async fn narrow_line(gateway: SocketAddr, rate: u64) -> SocketAddr {
    let front = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("udp"),
    );
    let back = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("udp"),
    );
    back.connect(gateway).await.expect("connect");
    let addr = front.local_addr().expect("addr");
    let client = Arc::new(std::sync::OnceLock::new());
    let (queue, mut queued) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (from, to, who) = (front.clone(), back.clone(), client.clone());
    tokio::spawn(async move {
        let mut buf = [0u8; 65_536];
        while let Ok((n, peer)) = from.recv_from(&mut buf).await {
            let _ = who.set(peer);
            let _ = to.send(&buf[..n]).await;
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 65_536];
        while let Ok(n) = back.recv(&mut buf).await {
            if queue.send(buf[..n].to_vec()).is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        let mut free = tokio::time::Instant::now();
        while let Some(packet) = queued.recv().await {
            free = free.max(tokio::time::Instant::now())
                + Duration::from_micros(packet.len() as u64 * 1_000_000 / rate);
            tokio::time::sleep_until(free).await;
            if let Some(peer) = client.get() {
                let _ = front.send_to(&packet, *peer).await;
            }
        }
    });
    addr
}

async fn whole(send: &mut Sender, path: &str, pause: impl Fn(usize) -> Duration) -> usize {
    let req = Request::get(format!("https://h3.test{path}")).body(());
    let mut stream = send
        .send_request(req.expect("request"))
        .await
        .expect("send");
    stream.finish().await.expect("finish");
    stream.recv_response().await.expect("response");
    let mut got = 0;
    while let Some(piece) = stream.recv_data().await.expect("the whole answer") {
        got += piece.remaining();
        tokio::time::sleep(pause(piece.remaining())).await;
    }
    got
}

/// What an answer needs besides its body (its head, the gateway's own
/// settings) waits for the client no longer than the body does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http3_client_that_leaves_no_room_at_all_is_dropped() {
    let dir = TempDir::new("h3-room");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    let mut cfg = doc(app().await, &cert, &other, true);
    cfg["limits"] = json!({"client_write_timeout_ms": 600, "request_header_timeout_ms": 1_000});
    cfg["routes"][0]["middlewares"] = json!({"response_headers": {"x-long": "Z~".repeat(400)}});
    gw.apply(config(cfg)).await.expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let limit = Duration::from_secs(5);

    // Room for the settings, and for a part of the answer's head.
    let mut t = quinn::TransportConfig::default();
    t.stream_receive_window(200u32.into())
        .keep_alive_interval(Some(Duration::from_millis(200)));
    let (mut c, quic) = h3_connection(udp, &[&cert], "h3.test", t).await;
    let req = Request::get("https://h3.test/a").body(());
    let mut stream = c.send_request(req.expect("request")).await.expect("send");
    stream.finish().await.expect("finish");
    let counted = eventually(limit, || {
        gw.metrics()
            .encode()
            .contains("gateway_client_limit_rejections_total{kind=\"slow_reader\"} 1")
    })
    .await;
    assert!(counted, "the head waits for ever");
    assert!(quic.close_reason().is_none(), "only the request ends");
    drop((c, stream));

    // No room for the gateway's own streams.
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_uni_streams(0u32.into())
        .keep_alive_interval(Some(Duration::from_millis(200)));
    let (_c, quic) = h3_connection(udp, &[&cert], "h3.test", t).await;
    tokio::time::timeout(limit, quic.closed())
        .await
        .expect("no settings: closed");
}

/// The write timeout and the idle timeout are for clients that take
/// nothing: neither cuts off an answer that is on its way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_http3_answers_arrive_whole() {
    let dir = TempDir::new("h3-whole");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let app = app().await;
    let run = async |limits: serde_json::Value| {
        let gw = Gateway::new(None);
        let mut cfg = doc(app, &cert, &other, true);
        cfg["limits"] = limits;
        gw.apply(config(cfg)).await.expect("apply");
        let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
        (gw, udp)
    };

    // The gateway has handed all of it on long before it has arrived.
    let (gw, udp) = run(json!({"idle_connection_timeout_ms": 600})).await;
    let line = narrow_line(udp, 300_000).await;
    let (mut c, quic) = h3_connection(line, &[&cert], "h3.test", Default::default()).await;
    assert_eq!(whole(&mut c, "/big", |_| Duration::ZERO).await, 1 << 20);
    let closed = tokio::time::timeout(Duration::from_secs(15), quic.closed()).await;
    assert!(closed.is_ok(), "idle in the end");
    drop(gw);

    // The same while the gateway stops: it waits for what is under way.
    let (gw, udp) = run(json!({})).await;
    let line = narrow_line(udp, 300_000).await;
    let (mut c, _quic) = h3_connection(line, &[&cert], "h3.test", Default::default()).await;
    let reading = tokio::spawn(async move { whole(&mut c, "/big", |_| Duration::ZERO).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let began = std::time::Instant::now();
    assert!(gw.drain(Duration::from_secs(20)).await, "drained in time");
    assert!(began.elapsed() > Duration::from_secs(1), "it waited");
    assert_eq!(reading.await.expect("reader"), 1 << 20);

    // Also when the client has no room even for being told to go: it reads
    // nothing for a while.
    let (gw, udp) = run(json!({})).await;
    let mut t = quinn::TransportConfig::default();
    t.receive_window((128u32 * 1024).into());
    let (mut c, _quic) = h3_connection(udp, &[&cert], "h3.test", t).await;
    let first = std::sync::atomic::AtomicBool::new(true);
    let late = move |_| match first.swap(false, std::sync::atomic::Ordering::SeqCst) {
        true => Duration::from_secs(3),
        false => Duration::ZERO,
    };
    let reading = tokio::spawn(async move { whole(&mut c, "/big", late).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(gw.drain(Duration::from_secs(20)).await, "drained in time");
    assert_eq!(reading.await.expect("reader"), 1 << 20);

    // A client gives room in steps of a part of its window, each of which
    // takes it longer to read than the write timeout.
    let (_gw, udp) = run(json!({"client_write_timeout_ms": 200})).await;
    let mut t = quinn::TransportConfig::default();
    t.stream_receive_window((512u32 * 1024).into());
    let (mut c, _quic) = h3_connection(udp, &[&cert], "h3.test", t).await;
    let at_200_kb = |n: usize| Duration::from_micros(n as u64 * 5);
    assert_eq!(whole(&mut c, "/big", at_200_kb).await, 1 << 20);
}

/// A gateway that stops says which requests it did not serve, and does not
/// wait for a connection without any.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_ends_idle_http3_connections_soon() {
    let dir = TempDir::new("h3-stop");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    gw.apply(config(doc(app().await, &cert, &other, true)))
        .await
        .expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    let (code, _, _) = h3_request(&mut c, "GET", "https://h3.test/a", None).await;
    assert_eq!(code, StatusCode::OK);
    // One whose last answer has long arrived does not hold it up.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let began = std::time::Instant::now();
    assert!(gw.drain(Duration::from_secs(20)).await);
    let took = began.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}");
}

/// The first request the gateway does not serve is named (RFC 9114 section
/// 5.2): the client may ask for that one and those after it elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_names_the_first_http3_request_not_served() {
    let dir = TempDir::new("h3-goaway");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    gw.apply(config(doc(app().await, &cert, &other, true)))
        .await
        .expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let (_endpoint, quic) = quic_connection(udp, &[&cert], "h3.test", Default::default()).await;
    // A control stream with empty settings, and GET / on stream 0.
    let mut control = quic.open_uni().await.expect("control stream");
    control.write_all(&[0, 4, 0]).await.expect("settings");
    let (mut ask, mut answer) = quic.open_bi().await.expect("request stream");
    let mut head = vec![0, 0, 0xd1, 0xd7, 0xc1, 0x50, 7];
    head.extend_from_slice(b"h3.test");
    ask.write_all(&[1, head.len() as u8]).await.expect("frame");
    ask.write_all(&head).await.expect("head");
    ask.finish().expect("end");
    assert!(!answer.read_to_end(4096).await.expect("answer").is_empty());

    let stop = tokio::spawn(async move { gw.drain(Duration::from_secs(20)).await });
    let mut named = None;
    while let Ok(mut stream) = quic.accept_uni().await {
        let mut of_type = [0u8; 1];
        stream.read_exact(&mut of_type).await.expect("stream type");
        if of_type != [0] {
            continue;
        }
        // Frames: a type, a length and as many bytes; all are short here.
        let mut start = [0u8; 2];
        while stream.read_exact(&mut start).await.is_ok() {
            // Types that mean nothing (RFC 9114 section 7.2.8) are longer.
            assert!(start[0] < 64 && start[1] < 64, "{start:?}");
            let mut rest = vec![0u8; usize::from(start[1])];
            stream.read_exact(&mut rest).await.expect("frame");
            if start[0] == 7 {
                named = Some(rest);
                break;
            }
        }
        break;
    }
    assert_eq!(named, Some(vec![4]), "stream 4 is the next after 0");
    assert!(stop.await.expect("stop"), "drained in time");
}

/// An upload is over when its declared length is there: the application
/// has its time for the answer, and nobody tells the client to stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http3_upload_is_over_with_its_last_byte() {
    let dir = TempDir::new("h3-upload");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    let mut cfg = doc(app().await, &cert, &other, true);
    cfg["limits"] = json!({"request_body_idle_timeout_ms": 500});
    gw.apply(config(cfg)).await.expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    let req = Request::post("https://h3.test/late")
        .header("content-length", 4)
        .body(())
        .expect("request");
    let mut stream = c.send_request(req).await.expect("send");
    stream
        .send_data(Bytes::from_static(b"four"))
        .await
        .expect("body");
    // The end of the stream comes later than the last byte.
    tokio::time::sleep(Duration::from_millis(300)).await;
    stream.finish().await.expect("not told to stop");
    let answer = stream.recv_response().await.expect("answer");
    assert_eq!(answer.status(), StatusCode::OK);
}

/// An application may answer before it has the whole upload (too large, not
/// signed in). The client is then told to stop with the code that says
/// nothing went wrong, so it keeps the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http3_upload_answered_early_is_stopped_without_an_error() {
    let dir = TempDir::new("h3-early");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    gw.apply(config(doc(app().await, &cert, &other, true)))
        .await
        .expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    let req = Request::post("https://h3.test/big")
        .header("content-length", 50_000_000)
        .body(())
        .expect("request");
    let mut stream = c.send_request(req).await.expect("send");
    let answer = stream.recv_response().await.expect("answer");
    assert_eq!(answer.status(), StatusCode::OK);
    let mut got = 0;
    while let Some(chunk) = stream.recv_data().await.expect("answer") {
        got += chunk.remaining();
    }
    assert_eq!(got, 1 << 20);
    // The client goes on a little later.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let mut end = None;
    for _ in 0..200 {
        if let Err(e) = stream.send_data(Bytes::from_static(&[b'x'; 1000])).await {
            end = Some(e);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let end = end.expect("told to stop");
    assert!(end.is_h3_no_error(), "{end}");
}

/// Being told to stop concerns that upload alone, wherever it was at that
/// moment, also in the middle of a frame: what else runs on the connection
/// goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http3_upload_answered_early_leaves_the_connection_alone() {
    let dir = TempDir::new("h3-early-many");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    let mut d = doc(app().await, &cert, &other, true);
    d["routes"] = json!([{"id": "no", "tenant": "t", "listeners": ["secure"], "hosts": ["h3.test"],
                          "action": {"type": "respond", "status": 403}}]);
    gw.apply(config(d)).await.expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    for round in 0..150 {
        let req = Request::post("https://h3.test/up")
            .header("content-length", 50_000_000)
            .body(())
            .expect("request");
        let mut stream = c
            .send_request(req)
            .await
            .unwrap_or_else(|e| panic!("round {round}: {e}"));
        // One frame, sent in more than one packet; or stopped before.
        match stream.send_data(Bytes::from(vec![b'x'; 5_000])).await {
            Err(e) if !e.is_h3_no_error() => panic!("round {round}: {e}"),
            _ => {}
        }
        let answer = stream
            .recv_response()
            .await
            .unwrap_or_else(|e| panic!("round {round}: {e}"));
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    }
}

/// The same for an upload without a length whose first piece comes late:
/// the gateway was already waiting for it as it answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http3_upload_without_a_length_is_stopped_without_an_error() {
    let dir = TempDir::new("h3-early-open");
    let cert = self_signed(dir.path(), "site", &["h3.test"]);
    let other = self_signed(dir.path(), "other", &["other.test"]);
    let gw = Gateway::new(None);
    let mut d = doc(app().await, &cert, &other, true);
    d["routes"] = json!([{"id": "no", "tenant": "t", "listeners": ["secure"], "hosts": ["h3.test"],
                          "action": {"type": "respond", "status": 403}}]);
    gw.apply(config(d)).await.expect("apply");
    let udp = gw.http3_addr("secure").await.expect("HTTP/3 runs");
    let mut c = h3_client(udp, &[&cert], "h3.test").await;
    for round in 0..5 {
        let req = Request::post("https://h3.test/up")
            .body(())
            .expect("request");
        let mut stream = c.send_request(req).await.expect("send");
        let answer = stream.recv_response().await.expect("answer");
        assert_eq!(answer.status(), StatusCode::FORBIDDEN);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut end = None;
        for _ in 0..200 {
            if let Err(e) = stream.send_data(Bytes::from_static(&[b'x'; 1000])).await {
                end = Some(e);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let end = end.expect("told to stop");
        assert!(end.is_h3_no_error(), "round {round}: {end}");
    }
}
