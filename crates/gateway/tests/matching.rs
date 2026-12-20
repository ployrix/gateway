//! Exact paths, the catch-all host `*`, method conditions, and h2c upstreams (gRPC-style
//! HTTP/2 with trailers).

mod common;

use bytes::Bytes;
use common::*;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A body made of the given frames.
struct Frames(VecDeque<Frame<Bytes>>);

impl http_body::Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

/// An HTTP/2-only (prior knowledge) backend that answers like a gRPC
/// server: the request's version, authority, host and `te` in the body,
/// then a `grpc-status` trailer.
async fn h2c_backend() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let h = |n: &str| {
                        req.headers()
                            .get(n)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-")
                            .to_owned()
                    };
                    let line = format!(
                        "{:?} authority={} host={} te={} path={}",
                        req.version(),
                        req.uri().authority().map_or("-", |a| a.as_str()),
                        h("host"),
                        h("te"),
                        req.uri().path(),
                    );
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static("0"));
                    let body = Frames(VecDeque::from([
                        Frame::data(Bytes::from(line)),
                        Frame::trailers(trailers),
                    ]));
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", "application/grpc")
                            .body(body)
                            .expect("response"),
                    )
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// One HTTP/2 prior-knowledge request to the gateway; returns status,
/// body and trailers.
async fn h2_request(
    gateway: SocketAddr,
    host: &str,
    path: &str,
) -> (StatusCode, String, Option<HeaderMap>) {
    let tcp = tokio::net::TcpStream::connect(gateway)
        .await
        .expect("connect");
    let (mut send, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(conn);
    let req = Request::post(format!("http://{host}{path}"))
        .header("te", "trailers")
        .header("content-type", "application/grpc")
        .body(Empty::new())
        .expect("request");
    let resp = send.send_request(req).await.expect("response");
    let status = resp.status();
    let collected = resp.into_body().collect().await.expect("body");
    let trailers = collected.trailers().cloned();
    (
        status,
        String::from_utf8_lossy(&collected.to_bytes()).into_owned(),
        trailers,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_style_requests_reach_h2c_upstreams_with_trailers() {
    let backend = h2c_backend().await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "g", "tenant": "t", "protocol": "h2c",
                       "targets": [{"address": backend.to_string()}]}],
        "routes": [{"id": "grpc", "tenant": "t", "listeners": ["web"], "hosts": ["grpc.test"],
                    "action": {"type": "forward", "upstream": "g"}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    let (status, body, trailers) = h2_request(addr, "grpc.test", "/pkg.Svc/Call").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body == "HTTP/2.0 authority=grpc.test host=- te=trailers path=/pkg.Svc/Call",
        "{body}"
    );
    assert_eq!(
        trailers
            .expect("trailers")
            .get("grpc-status")
            .map(|v| v.as_bytes()),
        Some(&b"0"[..])
    );
    // Later requests share the target's one HTTP/2 connection.
    for i in 0..5 {
        let (status, body, _) = h2_request(addr, "grpc.test", &format!("/pkg.Svc/M{i}")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.ends_with(&format!("path=/pkg.Svc/M{i}")), "{body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exact_paths_and_the_catch_all_host() {
    let a = upstream("exact").await;
    let b = upstream("prefix").await;
    let c = upstream("any").await;
    let d = upstream("named").await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "ua", "tenant": "t", "targets": [{"address": a.addr.to_string()}]},
            {"id": "ub", "tenant": "t", "targets": [{"address": b.addr.to_string()}]},
            {"id": "uc", "tenant": "o", "targets": [{"address": c.addr.to_string()}]},
            {"id": "ud", "tenant": "t", "targets": [{"address": d.addr.to_string()}]}
        ],
        "routes": [
            {"id": "exact", "tenant": "t", "listeners": ["web"], "hosts": ["*"],
             "path_prefix": "/api", "path_exact": true,
             "action": {"type": "forward", "upstream": "ua"}},
            {"id": "prefix", "tenant": "t", "listeners": ["web"], "hosts": ["*"],
             "path_prefix": "/api",
             "action": {"type": "forward", "upstream": "ub"}},
            {"id": "any", "tenant": "o", "listeners": ["web"], "hosts": ["*"],
             "action": {"type": "forward", "upstream": "uc"}},
            {"id": "named", "tenant": "t", "listeners": ["web"], "hosts": ["named.test"],
             "action": {"type": "forward", "upstream": "ud"}}
        ]
    })))
    .await
    .expect("apply");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    for (host, path, want) in [
        ("x.test", "/api", "exact"),
        ("x.test", "/api/", "prefix"),
        ("x.test", "/api/v1", "prefix"),
        ("x.test", "/apix", "any"),
        ("y.test", "/", "any"),
        // A named host takes everything on it; `*` only gets the rest.
        ("named.test", "/api", "named"),
    ] {
        let (code, body, _) = client.get(host, path).await;
        assert_eq!(code, StatusCode::OK, "{host}{path}");
        assert!(body.starts_with(want), "{host}{path}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_clients_without_a_host_header_still_name_the_host_upstream() {
    let up = upstream("plain").await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["site.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    // An HTTP/2 request carries the host in `:authority` only.
    let (status, body, _) = h2_request(
        gw.listener_addr("web").await.expect("addr"),
        "site.test",
        "/headers",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("\nhost: site.test\n") || body.starts_with("host: site.test\n"),
        "{body}"
    );
    assert!(body.contains("x-forwarded-host: site.test\n"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn respond_routes_answer_without_an_upstream_after_their_middlewares() {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [
            {"id": "down", "tenant": "t", "listeners": ["web"], "hosts": ["down.test"],
             "action": {"type": "respond", "status": 503}},
            {"id": "moved", "tenant": "t", "listeners": ["web"], "hosts": ["old.test"],
             "middlewares": {"redirect": {"to": "https://new.test"}},
             "action": {"type": "respond", "status": 500}}
        ]
    })))
    .await
    .expect("apply");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let (code, body, _) = client.get("down.test", "/x").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "503 Service Unavailable\n");
    // The redirect middleware answers first.
    let (code, _, headers) = client.get("old.test", "/a?b=1").await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(
        headers.get("location").and_then(|v| v.to_str().ok()),
        Some("https://new.test/a?b=1")
    );
}

/// A route with methods takes only those, before the route without; a
/// method no route lists falls through to it, and with no such route the
/// request gets 404, never another tenant's route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn method_conditions_pick_the_route() {
    let reads = upstream("reads").await;
    let writes = upstream("writes").await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "ur", "tenant": "t", "targets": [{"address": reads.addr.to_string()}]},
            {"id": "uw", "tenant": "t", "targets": [{"address": writes.addr.to_string()}]}
        ],
        "routes": [
            {"id": "reads", "tenant": "t", "listeners": ["web"], "hosts": ["app.test"],
             "path_prefix": "/api",
             "action": {"type": "forward", "upstream": "ur"}},
            {"id": "writes", "tenant": "t", "listeners": ["web"], "hosts": ["app.test"],
             "path_prefix": "/api", "methods": ["post", "DELETE"],
             "action": {"type": "forward", "upstream": "uw"}},
            {"id": "upload", "tenant": "t", "listeners": ["web"], "hosts": ["app.test"],
             "path_prefix": "/upload", "methods": ["PUT"],
             "action": {"type": "forward", "upstream": "uw"}}
        ]
    })))
    .await
    .expect("apply");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    for (method, path, want) in [
        (http::Method::GET, "/api/x", Some("reads")),
        (http::Method::HEAD, "/api/x", Some("reads")),
        (http::Method::POST, "/api/x", Some("writes")),
        (http::Method::DELETE, "/api/x", Some("writes")),
        (http::Method::PUT, "/upload/a", Some("writes")),
        (http::Method::GET, "/upload/a", None),
    ] {
        let (code, body, _) = client
            .send("app.test", method.clone(), path, Bytes::new(), &[])
            .await;
        match want {
            Some(w) => {
                assert_eq!(code, StatusCode::OK, "{method} {path}");
                if method != http::Method::HEAD {
                    assert!(body.contains(w), "{method} {path}: {body}");
                }
            }
            None => assert_eq!(code, StatusCode::NOT_FOUND, "{method} {path}: {body}"),
        }
    }
}
