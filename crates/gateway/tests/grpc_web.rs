//! gRPC-Web through real connections: a browser's calls reach a gRPC
//! server (HTTP/2 only, trailers) and its answers come back in a form a
//! script can read, message by message.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use common::*;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

/// What a server sends, as it is sent.
struct Sent(mpsc::Receiver<Frame<Bytes>>);

impl http_body::Body for Sent {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|f| f.map(Ok))
    }
}

fn message(data: &[u8]) -> Bytes {
    let len = u32::try_from(data.len()).expect("small").to_be_bytes();
    [&[0], &len[..], data].concat().into()
}

fn ending(status: &'static str) -> Frame<Bytes> {
    let mut t = HeaderMap::new();
    t.insert("grpc-status", HeaderValue::from_static(status));
    Frame::trailers(t)
}

/// A gRPC server: HTTP/2 only, and anything but gRPC is a 415.
/// `/s/Echo` sends the call's body back and what it was called with, its
/// headers at once; `/s/Read` answers when it has the whole body. `/s/Slow` a message now and one when it is told to, `/s/Refuse` ends in
/// the headers.
async fn server(go_on: std::sync::Arc<tokio::sync::Notify>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let go_on = go_on.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let go_on = go_on.clone();
                    async move {
                        let h = |n: &str| {
                            let v = req.headers().get(n);
                            v.and_then(|v| v.to_str().ok()).unwrap_or("-").to_owned()
                        };
                        let r = Response::builder();
                        let (tx, rx) = mpsc::channel(8);
                        if !h("content-type").starts_with("application/grpc")
                            || h("content-type").contains("web")
                            || h("te") != "trailers"
                        {
                            return Ok::<_, hyper::Error>(r.status(415).body(Sent(rx)).expect("r"));
                        }
                        let called = format!("{} {}", h("content-type"), h("authorization"));
                        let r = r.header("content-type", h("content-type"));
                        match req.uri().path() {
                            "/s/Refuse" => {
                                let r = r.header("grpc-status", "7").header("grpc-message", "no");
                                return Ok(r.body(Sent(rx)).expect("r"));
                            }
                            "/s/Slow" => tokio::spawn(async move {
                                let _ = tx.send(Frame::data(message(b"now"))).await;
                                go_on.notified().await;
                                let _ = tx.send(Frame::data(message(b"later"))).await;
                                let _ = tx.send(ending("0")).await;
                            }),
                            "/s/Read" => {
                                let whole = req.into_body().collect().await;
                                return whole.map(|_| r.body(Sent(rx)).expect("r"));
                            }
                            _ => tokio::spawn(async move {
                                let Ok(got) = req.into_body().collect().await else {
                                    return;
                                };
                                let _ = tx.send(Frame::data(got.to_bytes())).await;
                                let _ = tx.send(Frame::data(message(called.as_bytes()))).await;
                                let _ = tx.send(ending("0")).await;
                            }),
                        };
                        Ok(r.body(Sent(rx)).expect("r"))
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

async fn gateway(upstream: Value, route: Value) -> (std::sync::Arc<Gateway>, SocketAddr) {
    let mut r = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["g.test"],
                       "action": {"type": "forward", "upstream": "u"}});
    r.as_object_mut()
        .expect("object")
        .extend(route.as_object().expect("object").clone());
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [upstream],
        "routes": [r]
    })))
    .await
    .expect("apply");
    let at = gw.listener_addr("web").await.expect("addr");
    (gw, at)
}

/// A call as a browser makes it, over HTTP/1.1 or HTTP/2.
async fn call(
    at: SocketAddr,
    h2: bool,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Response<Incoming> {
    let r = try_call(at, h2, path, content_type, body).await;
    r.expect("answer")
}

async fn try_call(
    at: SocketAddr,
    h2: bool,
    path: &str,
    content_type: &str,
    body: Vec<u8>,
) -> hyper::Result<Response<Incoming>> {
    let tcp = tokio::net::TcpStream::connect(at).await.expect("connect");
    let req = Request::post(if h2 {
        format!("http://g.test{path}")
    } else {
        path.to_owned()
    })
    .header("host", "g.test")
    .header("content-type", content_type)
    .header("accept", content_type)
    .header("x-grpc-web", "1")
    .header("authorization", "Bearer me")
    .header("origin", "https://app.test")
    .body(Full::new(Bytes::from(body)))
    .expect("request");
    let io = TokioIo::new(tcp);
    if h2 {
        let (mut send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .expect("h2");
        tokio::spawn(conn);
        send.send_request(req).await
    } else {
        let (mut send, conn) = hyper::client::conn::http1::handshake(io).await.expect("h1");
        tokio::spawn(conn);
        send.send_request(req).await
    }
}

/// The messages in a gRPC-Web answer: flag and content.
fn messages(mut b: &[u8]) -> Vec<(u8, String)> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let len = u32::from_be_bytes(b[1..5].try_into().expect("four")) as usize;
        out.push((b[0], String::from_utf8_lossy(&b[5..5 + len]).into_owned()));
        b = &b[5 + len..];
    }
    out
}

/// Base64 whose pieces are padded on their own.
fn from_text(text: &[u8]) -> Vec<u8> {
    text.chunks(4)
        .flat_map(|c| STANDARD.decode(c).expect("base64"))
        .collect()
}

fn h2c(server: SocketAddr) -> Value {
    json!({"id": "u", "tenant": "t", "protocol": "h2c", "targets": [{"address": server.to_string()}]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browsers_call_reaches_a_grpc_server_and_comes_back() {
    let server = server(Default::default()).await;
    let (_gw, at) = gateway(h2c(server), json!({})).await;
    // Longer than one piece of a body, and no multiple of three.
    let long = vec![b'x'; 200_000];
    for h2 in [false, true] {
        for (text, ct, inner) in [
            (
                false,
                "application/grpc-web+proto",
                "application/grpc+proto",
            ),
            (false, "application/grpc-web", "application/grpc"),
            (true, "application/grpc-web-text", "application/grpc"),
        ] {
            let sent = [message(b"hello"), message(&long)].concat();
            let body = if text {
                STANDARD.encode(&sent).into_bytes()
            } else {
                sent
            };
            let r = call(at, h2, "/s/Echo", ct, body).await;
            assert_eq!(r.status(), StatusCode::OK, "{ct}");
            assert_eq!(r.headers()["content-type"], ct);
            let got = r.into_body().collect().await.expect("body");
            assert!(got.trailers().is_none());
            let mut got = got.to_bytes().to_vec();
            if text {
                got = from_text(&got);
            }
            let got = messages(&got);
            assert_eq!(got.len(), 4, "{ct}");
            assert_eq!(got[0], (0, "hello".into()));
            assert_eq!(got[1].1.len(), long.len());
            assert_eq!(got[2], (0, format!("{inner} Bearer me")));
            assert_eq!(got[3], (0x80, "grpc-status: 0\r\n".into()));
        }
        // A call refused before its first message ends the same way.
        let r = call(
            at,
            h2,
            "/s/Refuse",
            "application/grpc-web",
            message(b"").into(),
        )
        .await;
        assert!(!r.headers().contains_key("grpc-status"));
        let got = r.into_body().collect().await.expect("body").to_bytes();
        let end = "grpc-status: 7\r\ngrpc-message: no\r\n".into();
        assert_eq!(messages(&got), [(0x80, end)]);
    }
    // gRPC itself is passed on as before.
    let r = call(
        at,
        true,
        "/s/Echo",
        "application/grpc",
        message(b"a").into(),
    )
    .await;
    assert_eq!(
        r.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "no te: trailers"
    );
}

/// A server that streams is heard at once, not when it is done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_come_as_they_are_sent() {
    for (h2, ct) in [
        (false, "application/grpc-web"),
        (true, "application/grpc-web-text"),
        (false, "application/grpc-web-text"),
    ] {
        let go_on = std::sync::Arc::new(tokio::sync::Notify::new());
        let server = server(go_on.clone()).await;
        let (_gw, at) = gateway(h2c(server), json!({})).await;
        let mut r = call(at, h2, "/s/Slow", ct, Vec::new()).await;
        let read = |b: &[u8]| {
            messages(&if ct.contains("text") {
                from_text(b)
            } else {
                b.to_vec()
            })
        };
        let first = tokio::time::timeout(Duration::from_secs(5), r.body_mut().frame())
            .await
            .expect("the first message does not wait for the second")
            .expect("a frame")
            .expect("data");
        assert_eq!(read(first.data_ref().expect("data")), [(0, "now".into())]);
        go_on.notify_one();
        let rest = r.into_body().collect().await.expect("rest").to_bytes();
        let end = (0x80, "grpc-status: 0\r\n".into());
        assert_eq!(read(&rest), [(0, "later".into()), end]);
    }
}

/// The body limit counts what the server gets; base64 that is none is the
/// client's mistake; both without a call that looks whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_and_bad_text() {
    let server = server(Default::default()).await;
    let (_gw, at) = gateway(
        h2c(server),
        json!({"limits": {"max_request_body_bytes": 1000}}),
    )
    .await;
    let text = "application/grpc-web-text";
    for (len, want) in [(995, 200), (996, 413)] {
        let body = STANDARD.encode(message(&vec![b'x'; len])).into_bytes();
        let r = call(at, false, "/s/Read", text, body).await;
        assert_eq!(r.status(), want, "{len}");
    }
    for bad in ["AAA", "AAAA!", "A=AA", "<script>"] {
        for h2 in [false, true] {
            let r = call(at, h2, "/s/Read", text, bad.into()).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
            // A server that answers before it has the call may be the
            // first: then its answer breaks off.
            let Ok(r) = try_call(at, h2, "/s/Echo", text, bad.into()).await else {
                continue;
            };
            if r.status() == StatusCode::OK
                && let Ok(got) = r.into_body().collect().await
            {
                let got = messages(&from_text(&got.to_bytes()));
                assert!(got.iter().all(|(flag, _)| *flag != 0x80), "{bad}: {got:?}");
            }
        }
    }
}

/// gRPC needs HTTP/2: what goes to an HTTP/1.1 upstream (one that speaks
/// gRPC-Web itself, or a firewall on the way) goes as it came.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http1_upstream_gets_the_call_as_it_came() {
    let own = upstream("own").await;
    let u = json!({"id": "u", "tenant": "t", "targets": [{"address": own.addr.to_string()}]});
    let (_gw, at) = gateway(u, json!({})).await;
    let r = call(
        at,
        false,
        "/s/Echo",
        "application/grpc-web-text",
        b"AAAA".to_vec(),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let body = r.into_body().collect().await.expect("body").to_bytes();
    let body = String::from_utf8_lossy(&body).to_lowercase();
    assert!(body.starts_with("own"), "{body}");
}

/// Another website's script: its preflight, and an answer it may read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_websites_script_with_cors_rules() {
    let server = server(Default::default()).await;
    let cors = json!({"middlewares": {"cors": {
        "allow_origins": ["https://app.test"], "allow_methods": ["POST"],
        "allow_headers": ["content-type", "x-grpc-web", "authorization"]
    }}});
    let (_gw, at) = gateway(h2c(server), cors).await;
    let r = call(at, false, "/s/Refuse", "application/grpc-web", Vec::new()).await;
    assert_eq!(
        r.headers()["access-control-allow-origin"],
        "https://app.test"
    );
    let got = r.into_body().collect().await.expect("body").to_bytes();
    assert!(messages(&got)[0].1.starts_with("grpc-status: 7"));
}
