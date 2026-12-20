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
                    if req.uri().path() == "/big" {
                        let body = Bytes::from(vec![b'x'; 1 << 20]);
                        return Ok::<_, Infallible>(Response::new(Full::new(body)));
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
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic)));
    let conn = endpoint
        .connect(addr, sni)
        .expect("connect")
        .await
        .expect("QUIC handshake");
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .expect("h3 client");
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        drop(endpoint);
    });
    send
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
