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
use serde_json::{Value, json};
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

/// With `exclusive_hosts` a tenant's host name is its own on every listener,
/// also where it has no route and another's takes every host.
#[tokio::test]
async fn exclusive_hosts_belong_to_their_tenant_on_every_listener() {
    let named = upstream("named").await;
    let any = upstream("any").await;
    let gw = Gateway::new(None);
    let mut doc = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
                      {"name": "side", "address": "127.0.0.1:0", "protocol": "http"},
                      {"name": "plain", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "un", "tenant": "t", "targets": [{"address": named.addr.to_string()}]},
            {"id": "ua", "tenant": "o", "targets": [{"address": any.addr.to_string()}]}
        ],
        "routes": [
            {"id": "named", "tenant": "t", "listeners": ["web"],
             "hosts": ["named.test", "*.apps.test"], "path_prefix": "/api",
             "action": {"type": "forward", "upstream": "un"}},
            {"id": "any", "tenant": "o", "listeners": ["web", "side"], "hosts": ["*"],
             "action": {"type": "forward", "upstream": "ua"}},
            {"id": "https", "tenant": "o", "listeners": ["plain"], "hosts": ["*"],
             "action": {"type": "redirect_https"}}
        ]
    });
    for exclusive in [false, true] {
        doc["exclusive_hosts"] = json!(exclusive);
        gw.apply(config(doc.clone())).await.expect("apply");
        let of = async |l: &str| HttpClient::new(gw.listener_addr(l).await.expect("addr"));
        let (web, side, plain) = (of("web").await, of("side").await, of("plain").await);
        for host in ["named.test", "x.apps.test"] {
            let (code, body, _) = web.get(host, "/api").await;
            assert_eq!(code, StatusCode::OK, "{host}");
            assert!(body.starts_with("named"), "{host}: {body}");
            for (client, path) in [(&web, "/other"), (&side, "/api"), (&side, "/")] {
                let (code, body, _) = client.get(host, path).await;
                let want = [StatusCode::OK, StatusCode::NOT_FOUND][usize::from(exclusive)];
                assert_eq!(code, want, "{host}{path}: {body}");
                assert_eq!(body.starts_with("any"), !exclusive, "{host}{path}: {body}");
            }
            // Sending to HTTPS at the same name takes nothing from anybody.
            let (code, _, headers) = plain.get(host, "/x").await;
            assert!(code.is_redirection(), "{host}: {code}");
            assert_eq!(headers["location"], format!("https://{host}/x"));
        }
        for client in [&web, &side] {
            let (code, body, _) = client.get("free.test", "/api").await;
            assert_eq!(code, StatusCode::OK);
            assert!(body.starts_with("any"), "{body}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_expressions_take_the_paths_they_match() {
    let gw = Gateway::new(None);
    let answer = |id: &str, more: serde_json::Value, status: u16| {
        let mut r = json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": ["x.test"],
            "action": {"type": "respond", "status": status}});
        for (k, v) in more.as_object().into_iter().flatten() {
            r[k] = v.clone();
        }
        r
    };
    let doc = |routes: Vec<serde_json::Value>| {
        config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": routes
        }))
    };
    let mut routes = vec![
        answer("all", json!({}), 200),
        answer("scripts", json!({"path_regex": r"\.php$"}), 403),
        answer(
            "orders",
            json!({"path_prefix": "/users", "path_regex": "^/users/[0-9]+/orders$"}),
            201,
        ),
        answer("private", json!({"path_prefix": "/private"}), 401),
    ];
    gw.apply(doc(routes.clone())).await.expect("apply");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    for (path, want) in [
        ("/", 200),
        ("/x.php", 403),
        ("/x.php?a=b", 403),
        ("/?x.php", 200),
        // Other spellings of the same path.
        ("/a//x.php", 403),
        ("/x.php;a=b", 403),
        ("/x%2ephp", 400),
        ("/x.ph%70", 400),
        ("/a/../x.php", 400),
        ("/users/42/orders", 201),
        ("/users/42/orders?page=2", 201),
        ("/users/x/orders", 200),
        ("/users/42/orders/7", 200),
        // The longer plain path is closer.
        ("/private/x.php", 401),
    ] {
        let (code, _, _) = client.get("x.test", path).await;
        assert_eq!(code.as_u16(), want, "{path}");
    }
    // A priority puts the expression first.
    routes[1]["priority"] = json!(1);
    gw.apply(doc(routes.clone())).await.expect("apply");
    let (code, _, _) = client.get("x.test", "/private/x.php").await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    // One that cannot be used changes nothing.
    for bad in ["(", "(?=x)", r"(a{500}){500}"] {
        routes[1]["path_regex"] = json!(bad);
        assert!(gw.apply(doc(routes.clone())).await.is_err(), "{bad}");
    }
    let (code, _, _) = client.get("x.test", "/x.php").await;
    assert_eq!(code, StatusCode::FORBIDDEN);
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

/// `host` is what the application is asked for, whatever it speaks; the
/// visitor's stays in `X-Forwarded-Host`. `+` adds to what is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_rules_set_the_host_and_add_values() {
    let up = upstream("plain").await;
    let gw = Gateway::new(None);
    let rules = json!({
        "request_headers": {"Host": "app.internal:8080", "+X-Tag": "two", "X-One": "set", "+x-one": "added"},
        "response_headers": {"Content-Type": "text/x", "+Vary": "x-a", "+Content-Type": "text/y"}
    });
    let doc = |action: Value, rules: Value| {
        config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["site.test"],
                        "middlewares": rules, "action": action}]
        }))
    };
    gw.apply(doc(
        json!({"type": "forward", "upstream": "u"}),
        rules.clone(),
    ))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    let client = HttpClient::new(addr);
    let sent = [("x-tag", "one"), ("x-one", "visitor")];
    let (code, body, headers) = client
        .send(
            "site.test",
            http::Method::GET,
            "/headers",
            Bytes::new(),
            &sent,
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    let lines: Vec<&str> = body.lines().collect();
    let of = |name: &str| -> Vec<&str> {
        let all = lines.iter().filter_map(|l| l.split_once(": "));
        all.filter(|(n, _)| *n == name).map(|(_, v)| v).collect()
    };
    assert_eq!(of("host"), ["app.internal:8080"]);
    assert_eq!(of("x-forwarded-host"), ["site.test"]);
    assert_eq!(of("x-tag"), ["one", "two"]);
    assert_eq!(of("x-one"), ["set", "added"]);
    let kinds: Vec<_> = headers.get_all("content-type").iter().collect();
    assert_eq!(kinds, ["text/x", "text/y"]);
    assert_eq!(headers["vary"], "x-a");
    // Over HTTP/2 too.
    let backend = h2c_backend().await;
    let mut h2 = serde_json::to_value(doc(
        json!({"type": "forward", "upstream": "u"}),
        json!({"request_headers": {"Host": "app.internal:8080"}}),
    ))
    .expect("document");
    h2["upstreams"][0]["protocol"] = json!("h2c");
    h2["upstreams"][0]["targets"][0]["address"] = json!(backend.to_string());
    gw.apply(config(h2)).await.expect("apply");
    let (_, body, _) = h2_request(addr, "site.test", "/x").await;
    assert!(
        body.contains("authority=app.internal:8080 host=- "),
        "{body}"
    );
    // Every action's answers have them once.
    for action in [
        json!({"type": "respond", "status": 200}),
        json!({"type": "respond", "status": 200, "body": "x"}),
        json!({"type": "redirect", "to": "https://a.test/"}),
    ] {
        gw.apply(doc(action, rules.clone())).await.expect("apply");
        let (_, _, headers) = client.get("site.test", "/").await;
        assert_eq!(headers.get_all("vary").iter().count(), 1);
        assert_eq!(headers.get_all("content-type").iter().count(), 2);
    }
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
             "action": {"type": "respond", "status": 500}},
            {"id": "path", "tenant": "t", "listeners": ["web"], "hosts": ["*"], "path_prefix": "/old",
             "middlewares": {"redirect": {"to": "https://{host}:8443", "status": 308,
                 "path": {"type": "replace_prefix", "with": "/new"}}},
             "action": {"type": "respond", "status": 500}}
        ]
    })))
    .await
    .expect("apply");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    // To the host asked for, without its port, on another path.
    for (host, uri, want) in [
        (
            "Any.Test:80",
            "/old/a%20b?c=d",
            "https://any.test:8443/new/a%20b?c=d",
        ),
        ("[::1]", "/old", "https://[::1]:8443/new"),
        (
            "any.test",
            "/old//evil.test",
            "https://any.test:8443/new//evil.test",
        ),
    ] {
        let (code, _, headers) = client.get(host, uri).await;
        assert_eq!(code, StatusCode::PERMANENT_REDIRECT, "{host}");
        let to = headers.get("location").and_then(|v| v.to_str().ok());
        assert_eq!(to, Some(want));
    }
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

/// A header's value as an expression: any of its lines, as sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_expressions_take_the_requests_they_match() {
    let gw = Gateway::new(None);
    let answer = |id: &str, headers: serde_json::Value, status: u16| {
        json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": ["x.test"],
            "headers": headers, "action": {"type": "respond", "status": status}})
    };
    let doc = |routes: Vec<serde_json::Value>| {
        config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": routes
        }))
    };
    let mut routes = vec![
        answer("all", json!([]), 200),
        answer(
            "bots",
            json!([{"name": "User-Agent", "regex": "(?i)bot|crawl"}]),
            403,
        ),
        answer(
            "v2",
            json!([{"name": "X-Version", "regex": "^2(\\.[0-9]+)?$"}]),
            202,
        ),
        answer("v2-0", json!([{"name": "X-Version", "value": "2.0"}]), 201),
    ];
    gw.apply(doc(routes.clone())).await.expect("apply");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let long = format!("{}bot", "x".repeat(9_000));
    let sent: [(&[(&str, &str)], u16); 10] = [
        (&[], 200),
        (&[("user-agent", "Mozilla/5.0")], 200),
        (&[("user-agent", "GoogleBot/2.1")], 403),
        (&[("x-version", "2.17")], 202),
        (&[("x-version", "2.0")], 201),
        (&[("x-version", "2.x")], 200),
        (&[("x-version", "12")], 200),
        // Any line of the header.
        (&[("x-version", "1"), ("x-version", "2.1")], 202),
        // Longer than what an expression is asked about.
        (&[("user-agent", &long)], 200),
        (&[("x-other", "bot")], 200),
    ];
    for (headers, want) in sent {
        let (code, _, _) = client
            .send("x.test", http::Method::GET, "/", Bytes::new(), headers)
            .await;
        let shown: String = format!("{headers:?}").chars().take(80).collect();
        assert_eq!(code.as_u16(), want, "{shown}");
    }
    // One that cannot be used changes nothing.
    for bad in ["(", "(?=x)", "(a{500}){500}", ""] {
        routes[1]["headers"][0]["regex"] = json!(bad);
        assert!(gw.apply(doc(routes.clone())).await.is_err(), "{bad}");
    }
    let bot = [("user-agent", "bot")];
    let (code, _, _) = client
        .send("x.test", http::Method::GET, "/", Bytes::new(), &bot)
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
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

/// New expressions take long to build: whatever else the only thread of a
/// small server has to do goes on meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn building_expressions_keeps_nobody_waiting() {
    let gw = Gateway::new(None);
    let routes: Vec<_> = (0..40)
        .map(|i| {
            serde_json::json!({"id": format!("r{i}"), "tenant": "t", "listeners": ["web"],
                "hosts": [format!("h{i}.test")], "path_regex": format!("^/{i}a?{{200}}$"),
                "action": {"type": "respond", "status": 200}})
        })
        .collect();
    let cfg = serde_json::from_value(serde_json::json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": routes
    }))
    .expect("parses");
    let mut applied = tokio::spawn(async move { gw.apply(cfg).await });
    let began = std::time::Instant::now();
    let (mut turns, mut longest) = (0, std::time::Duration::ZERO);
    let done = tokio::spawn(async move {
        loop {
            let turn = std::time::Instant::now();
            tokio::select! {
                done = &mut applied => break (done, turns, longest),
                () = tokio::time::sleep(std::time::Duration::from_millis(1)) => {}
            }
            turns += 1;
            longest = longest.max(turn.elapsed());
        }
    });
    let (done, turns, longest) = done.await.expect("task");
    done.expect("task").expect("applied");
    let took = began.elapsed();
    assert!(
        turns > 5 && longest < took / 2,
        "{turns} turns in {took:?}, the longest {longest:?}"
    );
}
