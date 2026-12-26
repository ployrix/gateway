//! Data plane behaviour over real sockets.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn two_tenants(a: &Upstream, b: &Upstream) -> serde_json::Value {
    json!({
        "version": 1,
        "revision": "r1",
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "ua", "tenant": "org-a", "targets": [{"address": a.addr.to_string()}]},
            {"id": "ub", "tenant": "org-b", "targets": [{"address": b.addr.to_string()}]}
        ],
        "routes": [
            {"id": "ra", "tenant": "org-a", "listeners": ["web"], "hosts": ["a.example.com"],
             "action": {"type": "forward", "upstream": "ua"}},
            {"id": "ra-api", "tenant": "org-a", "listeners": ["web"], "hosts": ["a.example.com"],
             "path_prefix": "/api", "action": {"type": "forward", "upstream": "ub-of-a"}},
            {"id": "rb", "tenant": "org-b", "listeners": ["web"], "hosts": ["*.b.example.com"],
             "action": {"type": "forward", "upstream": "ub"}},
            {"id": "redir", "tenant": "org-a", "listeners": ["web"], "hosts": ["secure.example.com"],
             "action": {"type": "redirect_https"}}
        ]
    })
}

async fn start(cfg: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("web listener");
    (gw, HttpClient::new(addr))
}

fn with_api_upstream(mut cfg: serde_json::Value, api: &Upstream) -> serde_json::Value {
    cfg["upstreams"].as_array_mut().expect("array").push(json!(
        {"id": "ub-of-a", "tenant": "org-a", "targets": [{"address": api.addr.to_string()}]}
    ));
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routes_by_host_path_and_wildcard() {
    let (a, b, api) = (
        upstream("a").await,
        upstream("b").await,
        upstream("api").await,
    );
    let (_gw, c) = start(with_api_upstream(two_tenants(&a, &b), &api)).await;

    assert_eq!(c.get("a.example.com", "/").await.1, "a");
    assert_eq!(c.get("A.Example.COM:80", "/x").await.1, "a");
    assert_eq!(c.get("a.example.com", "/api").await.1, "api");
    assert_eq!(c.get("a.example.com", "/api/v1").await.1, "api");
    assert_eq!(c.get("a.example.com", "/apiv1").await.1, "a");
    assert_eq!(c.get("x.b.example.com", "/").await.1, "b");
    assert_eq!(c.get("b.example.com", "/").await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        c.get("y.x.b.example.com", "/").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.get("unknown.example.com", "/").await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_hosts_and_unsafe_paths_are_refused_before_routing() {
    let (a, b, api) = (
        upstream("a").await,
        upstream("b").await,
        upstream("api").await,
    );
    let (gw, _c) = start(with_api_upstream(two_tenants(&a, &b), &api)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let wait = Duration::from_millis(500);
    for (req, why) in [
        (
            "GET /a/../api HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            "dot segment",
        ),
        (
            "GET /a/%2e%2e/api HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            "encoded dot",
        ),
        (
            "GET /api%2fx HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            "encoded slash",
        ),
        (
            "GET / HTTP/1.1\r\nHost: a.example.com@evil\r\nConnection: close\r\n\r\n",
            "userinfo",
        ),
        (
            "GET http://x.b.example.com/ HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            "authority mismatch",
        ),
        (
            "GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: x.b.example.com\r\nConnection: close\r\n\r\n",
            "two hosts",
        ),
        ("GET / HTTP/1.1\r\nConnection: close\r\n\r\n", "no host"),
    ] {
        let out = raw(addr, req.as_bytes(), wait).await;
        assert!(out.starts_with("HTTP/1.1 400"), "{why}: {out}");
    }
    assert_eq!(
        a.hits.load(Ordering::SeqCst)
            + b.hits.load(Ordering::SeqCst)
            + api.hits.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_smuggling_with_conflicting_framing_does_not_reach_a_backend() {
    let (a, b, api) = (
        upstream("a").await,
        upstream("b").await,
        upstream("api").await,
    );
    let (gw, _c) = start(with_api_upstream(two_tenants(&a, &b), &api)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    // CL.TE: a front end that trusted Content-Length would forward the
    // smuggled request as body; one that trusted chunked would see two.
    let cl_te = b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 44\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a.example.com\r\n\r\n";
    let out = raw(addr, cl_te, Duration::from_millis(800)).await;
    let te_cl_dup = b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 4\r\nContent-Length: 40\r\n\r\nabcd";
    let out2 = raw(addr, te_cl_dup, Duration::from_millis(800)).await;
    let obfuscated =
        b"POST / HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n";
    let out3 = raw(addr, obfuscated, Duration::from_millis(800)).await;
    eprintln!(
        "CL.TE -> {:?}\nduplicate CL -> {:?}\nxchunked -> {:?}",
        first_line(&out),
        first_line(&out2),
        first_line(&out3)
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let paths = a.paths.lock().expect("lock").clone();
    assert!(
        !paths.iter().any(|p| p == "/smuggled"),
        "smuggled request reached the backend: {paths:?}\n{out}"
    );
    // hyper follows RFC 9112 6.3: chunked wins, Content-Length is dropped
    // and the connection is closed after the response, so the bytes after
    // the chunked body are never parsed as a second request.
    assert_eq!(
        out.matches("HTTP/1.1 ").count(),
        1,
        "CL.TE produced more than one response: {out}"
    );
    assert!(
        out2.starts_with("HTTP/1.1 400"),
        "duplicate Content-Length: {out2}"
    );
    assert!(out3.starts_with("HTTP/1.1 400"), "obfuscated TE: {out3}");
    assert_eq!(
        paths,
        vec!["/".to_string()],
        "only the CL.TE request itself may reach the backend"
    );
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirects_to_https() {
    let (a, b, api) = (
        upstream("a").await,
        upstream("b").await,
        upstream("api").await,
    );
    let (_gw, c) = start(with_api_upstream(two_tenants(&a, &b), &api)).await;
    let (code, _, h) = c.get("secure.example.com:80", "/p?q=1").await;
    assert_eq!(code, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(h["location"], "https://secure.example.com/p?q=1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirect_cannot_be_used_for_response_splitting() {
    let (a, b, api) = (
        upstream("a").await,
        upstream("b").await,
        upstream("api").await,
    );
    let (gw, _c) = start(with_api_upstream(two_tenants(&a, &b), &api)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let out = raw(
        addr,
        b"GET /p%0d%0aSet-Cookie:%20x=1?q=%0d%0a HTTP/1.1\r\nHost: secure.example.com\r\nConnection: close\r\n\r\n",
        Duration::from_millis(500),
    )
    .await;
    let head = out.split("\r\n\r\n").next().unwrap_or("");
    assert!(out.starts_with("HTTP/1.1 308"), "{out}");
    assert!(
        !head.to_ascii_lowercase().contains("\r\nset-cookie"),
        "{head}"
    );
    assert!(
        head.contains("location: https://secure.example.com/p%0d%0aSet-Cookie:%20x=1?q=%0d%0a"),
        "{head}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarding_headers_are_set_by_the_gateway_not_the_client() {
    let (a, b, api) = (
        upstream("a").await,
        upstream("b").await,
        upstream("api").await,
    );
    let (_gw, c) = start(with_api_upstream(two_tenants(&a, &b), &api)).await;
    let (_, body, _) = c
        .send(
            "a.example.com",
            Method::GET,
            "/headers",
            Bytes::new(),
            &[
                ("x-forwarded-for", "6.6.6.6"),
                ("x-real-ip", "6.6.6.6"),
                ("forwarded", "for=6.6.6.6"),
            ],
        )
        .await;
    assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
    assert!(body.contains("x-real-ip: 127.0.0.1\n"), "{body}");
    assert!(body.contains("x-forwarded-proto: http\n"), "{body}");
    assert!(body.contains("host: a.example.com\n"), "{body}");
    assert!(!body.contains("6.6.6.6"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn weighted_round_robin_spreads_by_weight() {
    let (one, two) = (upstream("one").await, upstream("two").await);
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [
            {"address": one.addr.to_string(), "weight": 3},
            {"address": two.addr.to_string(), "weight": 1}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    for _ in 0..40 {
        assert_eq!(c.get("h.test", "/").await.0, StatusCode::OK);
    }
    assert_eq!(
        (
            one.hits.load(Ordering::SeqCst),
            two.hits.load(Ordering::SeqCst)
        ),
        (30, 10)
    );
}

/// Answers are counted per target by status class (the gateway's own 502
/// for a target it cannot reach included) and keep counting when the
/// weights change: a canary release is judged from two readings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_are_counted_per_target_across_weight_changes() {
    let (one, two) = (upstream("one").await, upstream("two").await);
    // `/health` answers 500 from an unhealthy backend.
    two.healthy.store(false, Ordering::SeqCst);
    let closed = free_port();
    let cfg = |w1: u32, w2: u32| {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [
                {"id": "u", "tenant": "t", "balancing": "strict_round_robin", "targets": [
                    {"address": one.addr.to_string(), "weight": w1},
                    {"address": two.addr.to_string(), "weight": w2}]},
                {"id": "down", "tenant": "t", "targets": [{"address": closed.to_string()}]}],
            "routes": [
                {"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                 "action": {"type": "forward", "upstream": "u"}},
                {"id": "d", "tenant": "t", "listeners": ["web"], "hosts": ["d.test"],
                 "action": {"type": "forward", "upstream": "down"}}]
        })
    };
    let (gw, c) = start(cfg(3, 1)).await;
    for _ in 0..40 {
        c.get("h.test", "/health").await;
    }
    // The only target refused: counted as its failure; the retry finds none.
    assert_eq!(
        c.get("d.test", "/").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let counts = |id: &str| {
        let s = gw.upstream_status(id).expect("upstream");
        s.upstream
            .targets
            .iter()
            .map(|t| (t.address.tcp().expect("tcp target"), t.responses))
            .collect::<std::collections::HashMap<_, _>>()
    };
    let now = counts("u");
    assert_eq!(
        (now[&one.addr].success, now[&one.addr].server_error),
        (30, 0)
    );
    assert_eq!(
        (now[&two.addr].success, now[&two.addr].server_error),
        (0, 10)
    );
    assert_eq!(counts("down")[&closed].server_error, 1);

    gw.apply(config(cfg(1, 1))).await.expect("new weights");
    for _ in 0..10 {
        c.get("h.test", "/health").await;
    }
    let after = counts("u");
    assert_eq!(after[&one.addr].success, 35, "kept across the apply");
    assert_eq!(after[&two.addr].server_error, 15);
    let body = serde_json::to_value(gw.upstream_status("u").expect("u")).expect("json");
    assert!(body["targets"][0]["responses"]["5xx"].is_u64(), "{body}");
}

fn checked(one: &Upstream, two: &Upstream) -> serde_json::Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t",
            "targets": [{"address": one.addr.to_string()}, {"address": two.addr.to_string()}],
            "health_check": {"path": "/health", "interval_ms": 100, "timeout_ms": 80,
                             "healthy_threshold": 1, "unhealthy_threshold": 1}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unhealthy_targets_get_no_traffic_and_return_when_healthy() {
    let (one, two) = (upstream("one").await, upstream("two").await);
    two.healthy.store(false, Ordering::SeqCst);
    let (gw, c) = start(checked(&one, &two)).await;
    // `two` failed its first check during apply: no request may reach it.
    for _ in 0..30 {
        assert_eq!(c.get("h.test", "/").await.1, "one");
    }
    assert_eq!(two.hits.load(Ordering::SeqCst), 0);

    two.healthy.store(true, Ordering::SeqCst);
    let mut back = false;
    for _ in 0..150 {
        if gw.status().await.upstreams[0]
            .targets
            .iter()
            .all(|t| t.healthy)
        {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(back, "target never became healthy");
    // It is back, with a small part of the traffic at first.
    for _ in 0..200 {
        c.get("h.test", "/").await;
    }
    let hits = two.hits.load(Ordering::SeqCst);
    assert!((3..60).contains(&hits), "{hits} of 200");

    one.healthy.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let before = one.hits.load(Ordering::SeqCst);
    for _ in 0..20 {
        assert_eq!(c.get("h.test", "/").await.1, "two");
    }
    assert_eq!(one.hits.load(Ordering::SeqCst), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_targets_unhealthy_returns_503() {
    let (one, two) = (upstream("one").await, upstream("two").await);
    one.healthy.store(false, Ordering::SeqCst);
    two.healthy.store(false, Ordering::SeqCst);
    let (_gw, c) = start(checked(&one, &two)).await;
    assert_eq!(
        c.get("h.test", "/").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        one.hits.load(Ordering::SeqCst) + two.hits.load(Ordering::SeqCst),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_failure_fails_over_whatever_the_request() {
    let one = upstream("one").await;
    // A port with nothing listening.
    let dead = free_port();
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t",
            "targets": [{"address": dead.to_string()}, {"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    for _ in 0..10 {
        let (code, body, _) = c.get("h.test", "/").await;
        assert_eq!((code, body.as_str()), (StatusCode::OK, "one"));
    }

    // So does one with a body, whole: nothing of it had been sent. Asked of
    // the dead target first every time.
    let (gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "balancing": "strict_round_robin",
            "targets": [{"address": dead.to_string()}, {"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    let hits = one.hits.load(Ordering::SeqCst);
    let big = Bytes::from(vec![b'x'; 300_000]);
    for _ in 0..6 {
        let (code, body, _) = c
            .send("h.test", Method::POST, "/size", big.clone(), &[])
            .await;
        assert_eq!((code, body.as_str()), (StatusCode::OK, "300000"));
    }
    assert_eq!(
        one.hits.load(Ordering::SeqCst) - hits,
        6,
        "each arrived once"
    );
    drop(gw);

    // With no other target there is nobody to give it to.
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": dead.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    let (code, _, _) = c.send("h.test", Method::POST, "/", big, &[]).await;
    assert_eq!(code, StatusCode::BAD_GATEWAY);
}

/// An upstream that is only a list of targets: one that answers with errors
/// gets few requests, and its state says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_that_answers_with_errors_gets_little() {
    let (one, two) = (upstream("one").await, upstream("two").await);
    let (gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t",
            "targets": [{"address": one.addr.to_string()}, {"address": two.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    let ask = async |ms: u64| {
        let until = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < until {
            c.get("h.test", "/app").await;
        }
        (
            one.hits.swap(0, Ordering::SeqCst),
            two.hits.swap(0, Ordering::SeqCst),
        )
    };
    // (On a busy computer an answer may take long: until both had some that
    // did not.)
    let mut seen = Vec::new();
    while seen.len() < 60 {
        let (a, b) = ask(300).await;
        seen.push((a, b));
        if a.abs_diff(b) <= a / 5 {
            break;
        }
    }
    assert!(seen.len() < 60, "both are fine: {seen:?}");
    two.healthy.store(false, Ordering::SeqCst);
    ask(700).await;
    let (a, b) = ask(1_000).await;
    let up = gw.upstream_status("u").expect("status").upstream;
    assert!(b < a / 20, "{a} and {b}: {up:?}");
    assert!(up.targets[0].answers_in_ms.is_some_and(|ms| ms < 100));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn body_limit_is_enforced() {
    let one = upstream("one").await;
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}],
        "limits": {"max_request_body_bytes": 16}
    }))
    .await;
    let (code, _, _) = c
        .send(
            "h.test",
            Method::POST,
            "/",
            Bytes::from(vec![b'x'; 17]),
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
    let (code, body, _) = c
        .send(
            "h.test",
            Method::POST,
            "/",
            Bytes::from(vec![b'x'; 16]),
            &[],
        )
        .await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "one"));
}

/// `routes[].limits.max_request_body_bytes` counts instead of the limit of
/// the document, for more and for less, also where the length is not said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_has_a_body_limit_of_its_own() {
    let one = upstream("one").await;
    let route = |path: &str, max: Option<u64>| {
        json!({"id": format!("r{}", path.replace('/', "-")), "tenant": "t", "listeners": ["web"],
               "hosts": ["h.test"], "path_prefix": path, "limits": {"max_request_body_bytes": max},
               "action": {"type": "forward", "upstream": "u"}})
    };
    let (gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [route("/", None), route("/more", Some(64)), route("/less", Some(4)), route("/none", Some(0))],
        "limits": {"max_request_body_bytes": 16}
    }))
    .await;
    for (path, most) in [("/", 16), ("/more", 64), ("/less", 4), ("/none", 0)] {
        for (size, fits) in [(most, true), (most + 1, false)] {
            let body = Bytes::from(vec![b'x'; size]);
            let (code, _, _) = c.send("h.test", Method::POST, path, body, &[]).await;
            let wanted = if fits {
                StatusCode::OK
            } else {
                StatusCode::PAYLOAD_TOO_LARGE
            };
            assert_eq!(code, wanted, "{path} {size}");
            if size == 0 {
                continue;
            }
            let chunked = format!(
                "POST {path} HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{size:x}\r\n{}\r\n0\r\n\r\n",
                "x".repeat(size)
            );
            let addr = gw.listener_addr("web").await.expect("web listener");
            let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
            s.write_all(chunked.as_bytes()).await.expect("send");
            let mut answer = Vec::new();
            let _ = s.read_to_end(&mut answer).await;
            let answer = String::from_utf8_lossy(&answer);
            assert_eq!(answer.contains(" 200 "), fits, "{path} {size}: {answer}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_style_upgrade_is_tunnelled() {
    let one = upstream("one").await;
    let dir = TempDir::new("tunnel-log");
    let path = dir.path().join("access.log");
    let gw = Gateway::new(None);
    let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
    gw.set_access_log(log);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .expect("write");
    let mut buf = vec![0u8; 1024];
    let n = s.read(&mut buf).await.expect("read");
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    for msg in [&b"hello"[..], b"second frame", &[0u8, 255, 1, 2][..]] {
        s.write_all(msg).await.expect("write");
        let mut got = vec![0u8; msg.len()];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut got))
            .await
            .expect("echo in time")
            .expect("read");
        assert_eq!(got, msg);
    }
    // Its line is written when it is opened, and closing it adds none. (The
    // page about logs says so: some stay open for days.)
    let lines = || std::fs::read_to_string(&path).unwrap_or_default();
    for _ in 0..100 {
        if lines().ends_with('\n') {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let open = lines();
    let line: serde_json::Value = serde_json::from_str(&open).expect("one line");
    assert_eq!(line["DownstreamStatus"], 101);
    assert_eq!(line["DownstreamContentSize"], 0);
    drop(s);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(lines(), open);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_configurations_never_interrupt_traffic() {
    let (blue, green) = (upstream("blue").await, upstream("green").await);
    let cfg = |target: &Upstream, rev: &str| {
        json!({
            "version": 1, "revision": rev,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.addr.to_string()}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        })
    };
    let (gw, c) = start(cfg(&blue, "blue")).await;
    let ok = Arc::new(AtomicUsize::new(0));
    let bad = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut load = Vec::new();
    for _ in 0..8 {
        let (c, ok, bad, stop) = (c.clone(), ok.clone(), bad.clone(), stop.clone());
        load.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let (code, body, _) = c.get("h.test", "/").await;
                if code == StatusCode::OK && (body == "blue" || body == "green") {
                    ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    bad.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    let mut broken = cfg(&green, "broken");
    broken["routes"][0]["action"]["upstream"] = json!("missing");
    let mut generation = gw.status().await.generation;
    for i in 0..30 {
        let target = if i % 2 == 0 { &green } else { &blue };
        let applied = gw
            .apply(config(cfg(target, &format!("rev-{i}"))))
            .await
            .expect("valid apply");
        assert_eq!(applied.generation, generation + 1);
        generation = applied.generation;
        // A broken document is rejected and changes nothing.
        assert!(gw.apply(config(broken.clone())).await.is_err());
        assert_eq!(gw.status().await.generation, generation);
        assert_eq!(
            gw.status().await.revision.as_deref(),
            Some(format!("rev-{i}").as_str())
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.store(true, Ordering::Relaxed);
    for t in load {
        t.await.expect("load task");
    }
    assert_eq!(
        bad.load(Ordering::Relaxed),
        0,
        "requests failed during reloads"
    );
    assert!(
        ok.load(Ordering::Relaxed) > 100,
        "too little load: {}",
        ok.load(Ordering::Relaxed)
    );
    let st = gw.status().await;
    let rejected = st.last_rejected.expect("the last apply was the broken one");
    assert_eq!(rejected.revision.as_deref(), Some("broken"));
    assert!(
        rejected.errors[0]
            .message
            .contains("unknown upstream 'missing'"),
        "{:?}",
        rejected.errors
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blue_green_switch_sends_new_requests_to_green_only() {
    let (blue, green) = (upstream("blue").await, upstream("green").await);
    let cfg = |target: &Upstream| {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": target.addr.to_string()}],
                "health_check": {"path": "/health", "interval_ms": 200, "timeout_ms": 100}}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        })
    };
    let (gw, c) = start(cfg(&blue)).await;
    assert_eq!(c.get("h.test", "/").await.1, "blue");
    // Readiness switching: green is checked during apply, so the first
    // request after the swap already reaches it.
    gw.apply(config(cfg(&green))).await.expect("switch");
    for _ in 0..20 {
        let (code, body, _) = c.get("h.test", "/").await;
        assert_eq!((code, body.as_str()), (StatusCode::OK, "green"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn binding_a_busy_port_rejects_the_apply_and_keeps_serving() {
    let one = upstream("one").await;
    let busy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let busy_addr = busy.local_addr().expect("addr");
    let base = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    });
    let (gw, c) = start(base.clone()).await;
    let mut more = base;
    more["listeners"]
        .as_array_mut()
        .expect("array")
        .push(json!({"name": "extra", "address": busy_addr.to_string(), "protocol": "http"}));
    let err = gw.apply(config(more)).await.expect_err("busy port");
    assert!(err.to_string().contains("cannot bind"), "{err}");
    assert_eq!(c.get("h.test", "/").await.1, "one");
    assert_eq!(gw.status().await.generation, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn draining_finishes_in_flight_requests() {
    let one = upstream("one").await;
    let (gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let slow = tokio::spawn({
        let c = c.clone();
        async move { c.get("h.test", "/slow").await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(gw.drain(Duration::from_secs(5)).await, "drain timed out");
    let (code, body, _) = slow.await.expect("slow request");
    assert_eq!((code, body.as_str()), (StatusCode::OK, "one"));
    // The accept loop has stopped: new connections are refused or closed.
    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Ok(mut s) = tokio::net::TcpStream::connect(addr).await {
        let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n").await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_millis(300), s.read_to_end(&mut out)).await;
        assert!(!String::from_utf8_lossy(&out).contains("200 OK"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_header_gated_verify_route_reaches_the_new_target_before_the_switch() {
    // Ployrix's verified switch: before moving the public route, it probes
    // the new release through a loopback listener whose route only matches
    // with the verify header.
    let (blue, green) = (upstream("blue").await, upstream("green").await);
    let (gw, public) = start(json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
            {"name": "verify", "address": "127.0.0.1:0", "protocol": "http"}
        ],
        "upstreams": [
            {"id": "live", "tenant": "t", "targets": [{"address": blue.addr.to_string()}]},
            {"id": "next", "tenant": "t", "targets": [{"address": green.addr.to_string()}]}
        ],
        "routes": [
            {"id": "public", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "action": {"type": "forward", "upstream": "live"}},
            {"id": "verify", "tenant": "t", "listeners": ["verify"], "hosts": ["h.test"],
             "headers": [{"name": "X-Ployrix-Verify", "value": "d1"}],
             "action": {"type": "forward", "upstream": "next"}}
        ]
    }))
    .await;
    let verify = HttpClient::new(gw.listener_addr("verify").await.expect("verify"));
    let probe = |value: &'static str| {
        let verify = verify.clone();
        async move {
            let (code, body, _) = verify
                .send(
                    "h.test",
                    Method::GET,
                    "/",
                    Bytes::new(),
                    &[("x-ployrix-verify", value)],
                )
                .await;
            (code, body)
        }
    };
    assert_eq!(probe("d1").await, (StatusCode::OK, "green".into()));
    assert_eq!(probe("d2").await.0, StatusCode::NOT_FOUND);
    assert_eq!(verify.get("h.test", "/").await.0, StatusCode::NOT_FOUND);
    // The public listener never matches the verify route, header or not.
    let (_, body, _) = public
        .send(
            "h.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("x-ployrix-verify", "d1")],
        )
        .await;
    assert_eq!(body, "blue");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_rewrites_strip_replace_and_keep_the_query() {
    let app = upstream("app").await;
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [
            {"id": "strip", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "path_prefix": "/api",
             "action": {"type": "forward", "upstream": "u",
                        "rewrite": {"type": "replace_prefix", "with": "/"}}},
            {"id": "page", "tenant": "t", "listeners": ["web"], "hosts": ["s.test"],
             "action": {"type": "forward", "upstream": "u",
                        "rewrite": {"type": "replace", "path": "/suspended"}}},
            {"id": "folder", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "path_prefix": "/api/headers/", "path_exact": true,
             "middlewares": {"request_headers": {"X-Forwarded-Prefix": "/shop"}},
             "action": {"type": "forward", "upstream": "u",
                        "rewrite": {"type": "replace", "path": "/headers"}}},
            {"id": "parts", "tenant": "t", "listeners": ["web"], "hosts": ["r.test"],
             "action": {"type": "forward", "upstream": "u", "rewrite": {"type": "replace_regex",
                        "regex": "^/v([0-9]+)/(.*)$", "with": "/$2/of/$1"}}}
        ]
    }))
    .await;
    let (_, _, _) = c.get("h.test", "/api/headers?x=1").await;
    let last = |u: &Upstream| u.paths.lock().expect("lock").last().cloned();
    assert_eq!(last(&app).as_deref(), Some("/headers?x=1"));
    let (_, body, _) = c
        .send(
            "h.test",
            Method::GET,
            "/api/headers",
            Bytes::new(),
            &[("x-forwarded-prefix", "/spoofed")],
        )
        .await;
    assert!(body.contains("x-forwarded-prefix: /api"), "{body}");
    assert!(!body.contains("/spoofed"), "{body}");
    // An exact path may end with a slash, and a route may name the prefix.
    for (path, prefix) in [
        ("/api/headers/", "/shop"),
        ("/api/headers", "/api"),
        ("/api//headers/", "/shop"),
    ] {
        let spoofed = [("x-forwarded-prefix", "/spoofed")];
        let (_, body, _) = c
            .send("h.test", Method::GET, path, Bytes::new(), &spoofed)
            .await;
        let sent: Vec<_> = (body.lines())
            .filter(|l| l.starts_with("x-forwarded-prefix"))
            .collect();
        assert_eq!(sent, [format!("x-forwarded-prefix: {prefix}")], "{path}");
    }
    c.get("h.test", "/api/headers/x").await;
    assert_eq!(last(&app).as_deref(), Some("/headers/x"));
    c.get("s.test", "/wp-admin/x?q=2").await;
    assert_eq!(last(&app).as_deref(), Some("/suspended?q=2"));
    // An expression's parts, as they were sent; without a match nothing
    // changes, and the client cannot leave the paths of the application.
    for (sent, got) in [
        ("/v2/a%20b/c?x=/v9/", "/a%20b/c/of/2?x=/v9/"),
        ("/v2/", "/of/2"),
        ("/other/v2/x", "/other/v2/x"),
        ("/v2//evil.test/x", "/evil.test/x/of/2"),
    ] {
        let (code, _, _) = c.get("r.test", sent).await;
        assert_eq!(code, StatusCode::OK, "{sent}");
        assert_eq!(last(&app).as_deref(), Some(got), "{sent}");
    }
    let (code, _, _) = c.get("r.test", "/v2/%2e%2e/%2e%2e/x").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // A path that is long and takes long is refused, soon.
    let long = format!("/v2/{}", "a".repeat(60_000));
    let started = std::time::Instant::now();
    let (code, _, _) = c.get("r.test", &long).await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(code, StatusCode::URI_TOO_LONG);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn middlewares_run_in_order_and_shape_requests_and_responses() {
    let app = upstream("app").await;
    let hash = bcrypt::hash("s3cret", 4).expect("hash");
    let fwd = || json!({"type": "forward", "upstream": "u"});
    let route = |id: &str, host: &str, mw: serde_json::Value| {
        json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": [host],
               "middlewares": mw, "action": fwd()})
    };
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [
            route("deny", "deny.test", json!({"ip_allowlist": ["10.0.0.0/8"]})),
            route("allow", "allow.test", json!({"ip_allowlist": ["10.0.0.0/8", "127.0.0.1"]})),
            route("rate", "rate.test", json!({"rate_limit": {"average": 1, "burst": 2, "period_seconds": 3600}})),
            route("moved", "moved.test", json!({"redirect": {"to": "https://new.example", "permanent": true}})),
            route("kept", "kept.test", json!({"redirect": {"to": "https://new.example", "status": 307}})),
            route("kept-p", "kept-p.test", json!({"redirect": {"to": "http://new.example:8080", "status": 308}})),
            route("auth", "auth.test", json!({
                "basic_auth": [{"username": "ops", "hash": hash}],
                "request_headers": {"X-Added": "yes", "X-Remove-Me": ""},
                "response_headers": {"X-Frame-Options": "DENY", "x-upstream": ""}
            })),
            // The IP check runs before auth: no password prompt for outsiders.
            route("both", "both.test", json!({
                "ip_allowlist": ["10.0.0.0/8"],
                "basic_auth": [{"username": "ops", "hash": hash}]
            }))
        ]
    }))
    .await;

    assert_eq!(c.get("deny.test", "/").await.0, StatusCode::FORBIDDEN);
    assert_eq!(c.get("allow.test", "/").await.1, "app");
    assert_eq!(c.get("both.test", "/").await.0, StatusCode::FORBIDDEN);

    let codes: Vec<StatusCode> = futures_codes(&c, "rate.test", 3).await;
    assert_eq!(
        codes,
        [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );

    let (code, _, h) = c.get("moved.test", "/a/b?q=1").await;
    assert_eq!(code, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(h["location"], "https://new.example/a/b?q=1");
    let (code, _, h) = c.get("kept.test", "/x?y=%2F").await;
    assert_eq!(code, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(h["location"], "https://new.example/x?y=%2F");
    let (code, _, h) = c.get("kept-p.test", "/").await;
    assert_eq!(code, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(h["location"], "http://new.example:8080/");

    let (code, _, h) = c.get("auth.test", "/").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert!(
        h["www-authenticate"]
            .to_str()
            .expect("ascii")
            .starts_with("Basic ")
    );
    let wrong = [("authorization", "Basic b3BzOndyb25n")];
    assert_eq!(
        c.send("auth.test", Method::GET, "/", Bytes::new(), &wrong)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let good = [
        ("authorization", "Basic b3BzOnMzY3JldA=="),
        ("x-remove-me", "client value"),
    ];
    let (code, body, h) = c
        .send("auth.test", Method::GET, "/headers", Bytes::new(), &good)
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert!(body.contains("x-added: yes"), "{body}");
    assert!(!body.contains("x-remove-me"), "{body}");
    assert!(
        !body.contains("authorization"),
        "credentials stay at the gateway: {body}"
    );
    assert_eq!(h["x-frame-options"], "DENY");
    assert!(h.get("x-upstream").is_none(), "response header removed");
}

async fn futures_codes(c: &HttpClient, host: &str, n: usize) -> Vec<StatusCode> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(c.get(host, "/").await.0);
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_log_file_uses_traefik_field_names_and_follows_rotation() {
    let app = upstream("app").await;
    let dir = TempDir::new("access-log");
    let path = dir.path().join("access.log");
    let gw = Gateway::new(None);
    let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
    gw.set_access_log(log.clone());
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "svc", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [{"id": "ployrix-0123456789abcdef0123456789abcdef", "tenant": "t",
                    "listeners": ["web"], "hosts": ["log.test"],
                    "action": {"type": "forward", "upstream": "svc"}}]
    })))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("web"));
    let (code, body, _) = c
        .send(
            "log.test",
            Method::POST,
            "/a/b?token=secret",
            Bytes::from_static(b"12345"),
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(c.get("nowhere.test", "/").await.0, StatusCode::NOT_FOUND);

    let read = |p: &std::path::Path| -> Vec<serde_json::Value> {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("JSON line"))
            .collect()
    };
    let mut lines = Vec::new();
    for _ in 0..100 {
        lines = read(&path);
        if lines.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(lines.len(), 2, "{lines:?}");
    let l = &lines[0];
    assert_eq!(l["RequestMethod"], "POST");
    assert_eq!(l["RequestHost"], "log.test");
    assert_eq!(l["RequestPath"], "/a/b", "a query can hold a secret");
    assert_eq!(l["RequestProtocol"], "HTTP/1.1");
    assert_eq!(l["DownstreamStatus"], 200);
    assert_eq!(l["DownstreamContentSize"], body.len());
    assert_eq!(l["RequestContentSize"], 5);
    assert_eq!(l["ClientHost"], "127.0.0.1");
    assert_eq!(l["RouterName"], "ployrix-0123456789abcdef0123456789abcdef");
    assert_eq!(l["ServiceName"], "svc");
    assert_eq!(l["entryPointName"], "web");
    assert!(l["Duration"].as_u64().is_some_and(|d| d > 0));
    let start = l["StartUTC"].as_str().expect("time");
    assert!(start.len() == 30 && start.ends_with('Z'), "{start}");
    assert_eq!(lines[1]["DownstreamStatus"], 404);
    assert!(lines[1].get("RouterName").is_none());
    assert_eq!(log.dropped(), 0);
    // Lost lines are counted where operators look; there is a number before
    // there is a loss, so that an alert has something to compare with.
    let metrics = gw.metrics().encode();
    for reason in ["queue_full", "write_failed"] {
        let none =
            format!("gateway_log_lines_lost_total{{log=\"access\",reason=\"{reason}\"}} 0\n");
        assert!(metrics.contains(&none), "{metrics}");
    }

    // logrotate (create mode): the file is moved away and a new one starts.
    std::fs::rename(&path, dir.path().join("access.log.1")).expect("rotate");
    let mut rotated = false;
    for _ in 0..40 {
        assert_eq!(c.get("log.test", "/after").await.0, StatusCode::OK);
        if read(&path).iter().any(|l| l["RequestPath"] == "/after") {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(rotated, "the writer reopened the file after rotation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passive_health_ejects_a_target_that_stops_answering() {
    let one = upstream("one").await;
    let dead = free_port();
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t",
            "passive_health": {"max_failures": 1, "ejection_seconds": 60},
            "targets": [{"address": dead.to_string()}, {"address": one.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    // Requests with a body are never replayed, so without the breaker
    // every other one would fail. With it, at most the first one does.
    let mut failed = 0;
    for _ in 0..20 {
        let (code, _, _) = c
            .send(
                "h.test",
                Method::POST,
                "/",
                Bytes::from_static(b"data"),
                &[],
            )
            .await;
        if code != StatusCode::OK {
            failed += 1;
        }
    }
    assert!(failed <= 1, "{failed} requests failed after the ejection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consistent_hash_keeps_a_client_on_one_target() {
    let (one, two, three) = (
        upstream("one").await,
        upstream("two").await,
        upstream("three").await,
    );
    let (_gw, c) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "balancing": "consistent_hash",
            "targets": [{"address": one.addr.to_string()}, {"address": two.addr.to_string()},
                        {"address": three.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    }))
    .await;
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..30 {
        let (code, body, _) = c.get("h.test", "/").await;
        assert_eq!(code, StatusCode::OK);
        seen.insert(body);
    }
    assert_eq!(seen.len(), 1, "one client, one target: {seen:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_target_finishes_its_requests_after_a_reload() {
    let (one, two) = (upstream("one").await, upstream("two").await);
    let doc = |to: std::net::SocketAddr| {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "balancing": "least_connections",
                "targets": [{"address": to.to_string()}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        })
    };
    let (gw, c) = start(doc(one.addr)).await;
    let slow = tokio::spawn({
        let c = c.clone();
        async move { c.get("h.test", "/slow").await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Same listener entry: it keeps its socket across the reload.
    let next = doc(two.addr);
    gw.apply(config(next)).await.expect("reload");
    let (code, body, _) = c.get("h.test", "/").await;
    assert_eq!(
        (code, body.as_str()),
        (StatusCode::OK, "two"),
        "new requests go to two"
    );
    let (code, body, _) = slow.await.expect("slow request");
    assert_eq!(
        (code, body.as_str()),
        (StatusCode::OK, "one"),
        "the removed target finished"
    );
}

fn trusting(one: &Upstream, trusted: &[&str], proxy_protocol: bool) -> serde_json::Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                       "trusted_proxies": trusted, "proxy_protocol": proxy_protocol}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}]}],
        "routes": [
            {"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "action": {"type": "forward", "upstream": "u"}},
            {"id": "fenced", "tenant": "t", "listeners": ["web"], "hosts": ["fenced.test"],
             "middlewares": {"ip_allowlist": ["198.51.100.0/24"]},
             "action": {"type": "forward", "upstream": "u"}}
        ]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarding_headers_of_trusted_proxies_name_the_client() {
    let one = upstream("one").await;
    let xff = [
        ("x-forwarded-for", "6.6.6.6, 198.51.100.7"),
        ("x-forwarded-proto", "https"),
    ];

    // Untrusted: the headers are replaced and the allow list sees the peer.
    let (gw, c) = start(trusting(&one, &[], false)).await;
    let (_, body, _) = c
        .send("h.test", Method::GET, "/headers", Bytes::new(), &xff)
        .await;
    assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
    assert!(body.contains("x-forwarded-proto: http\n"), "{body}");
    let (code, _, _) = c
        .send("fenced.test", Method::GET, "/", Bytes::new(), &xff)
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    // Trusting the loopback peer: a reload, the same socket.
    let addr = gw.listener_addr("web").await.expect("addr");
    gw.apply(config(trusting(&one, &["127.0.0.1"], false)))
        .await
        .expect("trust change applies without rebinding");
    assert_eq!(gw.listener_addr("web").await, Some(addr));
    // Trust is decided per connection: open a new one.
    let c = HttpClient::new(addr);
    let (_, body, _) = c
        .send("h.test", Method::GET, "/headers", Bytes::new(), &xff)
        .await;
    assert!(
        body.contains("x-forwarded-for: 6.6.6.6, 198.51.100.7, 127.0.0.1\n"),
        "{body}"
    );
    assert!(body.contains("x-real-ip: 198.51.100.7\n"), "{body}");
    assert!(body.contains("x-forwarded-proto: https\n"), "{body}");
    let (code, _, _) = c
        .send("fenced.test", Method::GET, "/", Bytes::new(), &xff)
        .await;
    assert_eq!(code, StatusCode::OK, "the allow list sees the real client");
    // A client-written prefix header never passes, trusted or not.
    let (_, body, _) = c
        .send(
            "h.test",
            Method::GET,
            "/headers",
            Bytes::new(),
            &[("x-forwarded-prefix", "/evil")],
        )
        .await;
    assert!(!body.contains("x-forwarded-prefix"), "{body}");

    // Removing the trust applies to the open (pooled) connection too.
    gw.apply(config(trusting(&one, &[], false)))
        .await
        .expect("apply");
    let (_, body, _) = c
        .send("h.test", Method::GET, "/headers", Bytes::new(), &xff)
        .await;
    assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
    let (code, _, _) = c
        .send("fenced.test", Method::GET, "/", Bytes::new(), &xff)
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
}

/// HEAD on a `respond` route announces the length the GET answer has, on
/// HTTP/1 and HTTP/2; a 204 or 304 announces none, even when a stored
/// document gives it a body.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_on_a_respond_route_announces_the_get_length() {
    let doc = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [
            {"id": "text", "tenant": "t", "listeners": ["web"], "hosts": ["text.test"],
             "action": {"type": "respond", "status": 200, "body": "hello there\n"}},
            {"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.test"],
             "action": {"type": "respond", "status": 200}},
            {"id": "nm", "tenant": "t", "listeners": ["web"], "hosts": ["nm.test"],
             "action": {"type": "respond", "status": 304, "body": "stale"}},
            {"id": "nc", "tenant": "t", "listeners": ["web"], "hosts": ["nc.test"],
             "action": {"type": "respond", "status": 204, "body": "stale"}}
        ]
    });
    let bytes = serde_json::to_vec(&doc).expect("json");
    let (config, left_out) =
        ployrix_gateway_config::GatewayConfig::from_stored_json(&bytes).expect("stored loads");
    let gw = Gateway::new(None);
    gw.apply_stored(ployrix_gateway::control::StoredConfig { config, left_out })
        .await
        .expect("applies");
    let addr = gw.listener_addr("web").await.expect("addr");
    let ask = |method: &str, host: &str| {
        format!("{method} / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
    };
    let length = |out: &str| -> Option<String> {
        out.split("\r\n\r\n")
            .next()?
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))
            .map(str::to_owned)
    };
    for host in ["text.test", "plain.test"] {
        let get = raw(addr, ask("GET", host).as_bytes(), Duration::from_secs(2)).await;
        let head = raw(addr, ask("HEAD", host).as_bytes(), Duration::from_secs(2)).await;
        assert!(
            get.starts_with("HTTP/1.1 200") && head.starts_with("HTTP/1.1 200"),
            "{get}{head}"
        );
        assert!(length(&get).is_some(), "{get}");
        assert_eq!(length(&head), length(&get), "{host}: {head}");
        assert!(head.ends_with("\r\n\r\n"), "no body: {head}");
    }
    for (host, code) in [("nm.test", "304"), ("nc.test", "204")] {
        for method in ["GET", "HEAD"] {
            let out = raw(addr, ask(method, host).as_bytes(), Duration::from_secs(2)).await;
            assert!(out.starts_with(&format!("HTTP/1.1 {code}")), "{out}");
            assert_eq!(length(&out), None, "{method} {host}: {out}");
            assert!(!out.contains("stale"), "{out}");
        }
    }

    // HTTP/2 (prior knowledge on the plain listener).
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let (mut send, conn) =
        hyper::client::conn::http2::handshake::<_, _, http_body_util::Empty<Bytes>>(
            hyper_util::rt::TokioExecutor::new(),
            hyper_util::rt::TokioIo::new(tcp),
        )
        .await
        .expect("h2 handshake");
    tokio::spawn(conn);
    let mut h2 = |method: Method, host: &str| {
        let req = http::Request::builder()
            .method(method)
            .uri(format!("http://{host}/"))
            .body(http_body_util::Empty::new())
            .expect("request");
        let sent = send.send_request(req);
        async move {
            let resp = sent.await.expect("response");
            let status = resp.status();
            let len = resp.headers().get("content-length").cloned();
            let body = http_body_util::BodyExt::collect(resp.into_body())
                .await
                .expect("body")
                .to_bytes();
            (status, len, body)
        }
    };
    let (_, get_len, get_body) = h2(Method::GET, "text.test").await;
    assert_eq!(get_body, "hello there\n");
    let (code, head_len, head_body) = h2(Method::HEAD, "text.test").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(head_len.as_ref().map(|v| v.as_bytes()), Some(&b"12"[..]));
    assert_eq!(head_len, get_len);
    assert!(head_body.is_empty());
    for host in ["nm.test", "nc.test"] {
        let (_, len, body) = h2(Method::GET, host).await;
        assert_eq!(len, None, "{host}");
        assert!(body.is_empty(), "{host}");
    }
}

/// A `respond` route's answers carry its `response_headers` (set and
/// removed) and its security headers, with and without a body, and an
/// error status keeps them on its error page too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn respond_routes_get_their_response_headers() {
    let mw = json!({"response_headers": {"X-Served-By": "edge", "Cache-Control": "public, max-age=60"},
                    "security_headers": {"profile": "standard"}});
    let (_gw, client) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [
            {"id": "text", "tenant": "t", "listeners": ["web"], "hosts": ["text.test"],
             "middlewares": mw, "action": {"type": "respond", "status": 200, "body": "hi\n"}},
            {"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.test"],
             "middlewares": mw, "action": {"type": "respond", "status": 200}},
            {"id": "down", "tenant": "t", "listeners": ["web"], "hosts": ["down.test"],
             "middlewares": mw, "action": {"type": "respond", "status": 503}},
            {"id": "bare", "tenant": "t", "listeners": ["web"], "hosts": ["bare.test"],
             "middlewares": {"response_headers": {"X-Content-Type-Options": ""}},
             "action": {"type": "respond", "status": 200, "body": "hi\n"}}
        ]
    }))
    .await;
    for host in ["text.test", "plain.test"] {
        let (code, _, h) = client.get(host, "/").await;
        assert_eq!(code, StatusCode::OK, "{host}");
        assert_eq!(h["x-served-by"], "edge", "{host}");
        assert_eq!(h["cache-control"], "public, max-age=60", "{host}");
        assert_eq!(h["x-frame-options"], "SAMEORIGIN", "{host}");
    }
    let (code, _, h) = client.get("down.test", "/").await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h["x-served-by"], "edge");
    assert_eq!(h["x-frame-options"], "SAMEORIGIN");
    // An error page is never cached, whatever the route asks.
    assert_eq!(h["cache-control"], "no-store");
    let (code, body, h) = client.get("bare.test", "/").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "hi\n"));
    assert!(h.get("x-content-type-options").is_none(), "{h:?}");
}

/// A `redirect` route sends its fixed URL as `Location` with its status,
/// whatever the request's path, host header or query asks; with
/// `keep_query` the request's query is appended, after the URL's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_route_sends_its_fixed_url() {
    let (_gw, client) = start(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [
            {"id": "get", "tenant": "t", "listeners": ["web"], "hosts": ["get.test"],
             "path_prefix": "/gateway", "path_exact": true,
             "middlewares": {"response_headers": {"X-Served-By": "edge"}},
             "action": {"type": "redirect", "to": "https://github.com/o/r/raw/main/install.sh"}},
            {"id": "keep", "tenant": "t", "listeners": ["web"], "hosts": ["keep.test"],
             "action": {"type": "redirect", "to": "https://example.com/s?x=1",
                        "status": 308, "keep_query": true}},
            {"id": "keep-bare", "tenant": "t", "listeners": ["web"], "hosts": ["bare.test"],
             "action": {"type": "redirect", "to": "http://example.com", "status": 301,
                        "keep_query": true}}
        ]
    }))
    .await;
    let install = "https://github.com/o/r/raw/main/install.sh";
    for path in ["/gateway", "/gateway?to=https://evil.test/"] {
        let (code, body, h) = client.get("get.test", path).await;
        assert_eq!(code, StatusCode::FOUND, "{path}");
        assert_eq!(h["location"], install, "{path}");
        assert_eq!(h["x-served-by"], "edge");
        assert!(body.is_empty(), "{body}");
    }
    // Another path of the host is not this route.
    let (code, _, h) = client.get("get.test", "/gateway/x").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(h.get("location").is_none());
    let (code, _, h) = client
        .send("get.test", Method::HEAD, "/gateway", Bytes::new(), &[])
        .await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(h["location"], install);

    let (code, _, h) = client.get("keep.test", "/any/path?a=1&b=%2F").await;
    assert_eq!(code, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(h["location"], "https://example.com/s?x=1&a=1&b=%2F");
    let (_, _, h) = client.get("keep.test", "/").await;
    assert_eq!(h["location"], "https://example.com/s?x=1");
    let (code, _, h) = client.get("bare.test", "/p?q=2").await;
    assert_eq!(code, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(h["location"], "http://example.com?q=2");
}

/// A stored document whose listener trusts every peer as a proxy without
/// `trust_all_peers` (refused for new writes) is served trusting none:
/// a client cannot name an address its allow list accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_document_that_trusts_every_peer_is_served_trusting_none() {
    let one = upstream("one").await;
    let mut doc = trusting(&one, &["0.0.0.0/1", "128.0.0.0/1"], true);
    doc["routes"][1]["middlewares"] = json!({"ip_allowlist": ["10.0.0.0/8"]});
    let bytes = serde_json::to_vec(&doc).expect("json");
    let state = TempDir::new("stored-trust");
    std::fs::write(state.path().join("last-known-good.json"), &bytes).expect("write");

    // As a new write it is refused.
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    assert!(gw.apply(config(doc.clone())).await.is_err());

    let stored = gw.read_lkg().expect("a stored document").expect("it loads");
    gw.apply_stored(stored).await.expect("applies");
    let addr = gw.listener_addr("web").await.expect("addr");
    let c = HttpClient::new(addr);
    let (code, _, _) = c
        .send(
            "fenced.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("x-forwarded-for", "10.1.2.3")],
        )
        .await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "the peer's own address is judged"
    );
    let (_, body, _) = c
        .send(
            "h.test",
            Method::GET,
            "/headers",
            Bytes::new(),
            &[("x-forwarded-for", "10.1.2.3")],
        )
        .await;
    assert!(body.contains("x-forwarded-for: 127.0.0.1\n"), "{body}");
    // A PROXY header is not believed either: the connection fails.
    let out = raw(
        addr,
        b"PROXY TCP4 10.1.2.3 10.0.0.1 51234 80\r\nGET / HTTP/1.1\r\nHost: fenced.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(!out.starts_with("HTTP/1.1 200"), "{out}");

    // Reported, and the stored document is not rewritten.
    let status = serde_json::to_value(gw.status().await).expect("json");
    assert_eq!(status["left_out_total"], 2, "{status}");
    assert_eq!(
        status["left_out"][0]["path"], "listeners[0].trusted_proxies",
        "{status}"
    );
    assert_eq!(
        std::fs::read(state.path().join("last-known-good.json")).expect("read"),
        bytes
    );
}

/// On a listener served trusting no proxy because its stored
/// `trusted_proxies` trusted every peer, the peer may be a balancer that
/// relays every client: a route whose allow list includes the peer refuses
/// every request there, and serves on a listener that has no such state.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_allow_list_refuses_on_a_listener_whose_client_addresses_are_unknown() {
    let doc = json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http",
             "trusted_proxies": ["0.0.0.0/1", "128.0.0.0/1"]},
            {"name": "side", "address": "127.0.0.1:0", "protocol": "http"}
        ],
        "routes": [
            {"id": "fenced", "tenant": "t", "listeners": ["web", "side"], "hosts": ["fenced.test"],
             "middlewares": {"ip_allowlist": ["127.0.0.0/8"]},
             "action": {"type": "respond", "status": 200, "body": "in"}},
            {"id": "open", "tenant": "t", "listeners": ["web"], "hosts": ["open.test"],
             "action": {"type": "respond", "status": 200, "body": "open"}}
        ]
    });
    let bytes = serde_json::to_vec(&doc).expect("json");
    let (config, left_out) =
        ployrix_gateway_config::GatewayConfig::from_stored_json(&bytes).expect("stored loads");
    assert!(
        left_out[0]
            .what
            .contains("address rules on this listener refuse every request"),
        "{left_out:?}"
    );
    let gw = Gateway::new(None);
    gw.apply_stored(ployrix_gateway::control::StoredConfig { config, left_out })
        .await
        .expect("applies");
    let web = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let side = HttpClient::new(gw.listener_addr("side").await.expect("addr"));
    // The relaying peer (127.0.0.1) is inside the allowed range.
    let (code, _, _) = web
        .send(
            "fenced.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("x-forwarded-for", "198.51.100.7")],
        )
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (code, body, _) = web.get("open.test", "/").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "open"));
    let (code, body, _) = side.get("fenced.test", "/").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "in"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_names_the_client_for_trusted_peers_only() {
    let one = upstream("one").await;
    let (gw, _) = start(trusting(&one, &["127.0.0.1"], true)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let req = |pre: &str, host: &str, path: &str| {
        format!("{pre}GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
    };
    let v1 = "PROXY TCP4 198.51.100.7 10.0.0.1 51234 80\r\n";
    let out = raw(
        addr,
        req(v1, "h.test", "/headers").as_bytes(),
        Duration::from_secs(2),
    )
    .await;
    assert!(out.contains("x-real-ip: 198.51.100.7\n"), "{out}");
    let out = raw(
        addr,
        req(v1, "fenced.test", "/").as_bytes(),
        Duration::from_secs(2),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    // No header from a trusted peer: a plain connection.
    let out = raw(
        addr,
        req("", "h.test", "/").as_bytes(),
        Duration::from_secs(2),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    // A broken header closes the connection without a response.
    let out = raw(
        addr,
        req("PROXY TCP4 nonsense\r\n", "h.test", "/").as_bytes(),
        Duration::from_secs(2),
    )
    .await;
    assert!(out.is_empty(), "{out}");

    // From an untrusted peer the header is not read: the request is bad.
    gw.apply(config(trusting(&one, &["10.0.0.0/8"], true)))
        .await
        .expect("apply");
    let out = raw(
        addr,
        req(v1, "h.test", "/").as_bytes(),
        Duration::from_secs(2),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
}

fn limited(
    one: &Upstream,
    limits: serde_json::Value,
    response_header_ms: u64,
) -> serde_json::Value {
    json!({
        "version": 1,
        "limits": limits,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": one.addr.to_string()}],
                       "passive_health": {"max_failures": 1, "ejection_seconds": 60},
                       "timeouts": {"response_header_ms": response_header_ms}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

/// Sends a request head with `Content-Length: total` and then `parts`,
/// pausing `gap` before each; returns the response.
async fn upload(
    addr: std::net::SocketAddr,
    total: usize,
    parts: &[&[u8]],
    gap: Duration,
) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: h.test\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.expect("head");
    for p in parts {
        tokio::time::sleep(gap).await;
        if s.write_all(p).await.is_err() {
            break;
        }
    }
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_body_gets_408_and_never_blames_the_target() {
    let one = upstream("one").await;
    let (gw, c) = start(limited(
        &one,
        json!({"request_body_idle_timeout_ms": 300}),
        200,
    ))
    .await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let started = std::time::Instant::now();
    let out = upload(addr, 100, &[b"0123456789"], Duration::from_millis(10)).await;
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    assert!(started.elapsed() < Duration::from_secs(3));
    // One failure would eject the only target: it is still in service.
    let (code, _, _) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
    assert_eq!(code, StatusCode::OK);

    // An upload slower than the response timeout but within the body
    // limits completes: the timeout starts when the body is sent.
    let out = upload(
        addr,
        9,
        &[b"abc", b"def", b"ghi"],
        Duration::from_millis(150),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_client_request_and_connection_limits() {
    use tokio::io::AsyncReadExt;
    let one = upstream("one").await;
    // Connections uncounted at first: the client's pooled connections
    // must not hold slots when the connection limit is applied below.
    let (gw, c) = start(limited(
        &one,
        json!({"max_requests_per_client": 1, "max_connections_per_client": 0}),
        5_000,
    ))
    .await;
    let slow = {
        let c = c.clone();
        tokio::spawn(async move {
            c.send("h.test", Method::GET, "/slow", Bytes::new(), &[])
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    let (code, _, _) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(slow.await.expect("join").0, StatusCode::OK);
    let (code, _, _) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
    assert_eq!(
        code,
        StatusCode::OK,
        "the slot is released with the response"
    );

    gw.apply(config(limited(
        &one,
        json!({"max_connections_per_client": 1}),
        5_000,
    )))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    let held = tokio::net::TcpStream::connect(addr).await.expect("first");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = tokio::net::TcpStream::connect(addr).await.expect("second");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), second.read(&mut buf))
        .await
        .expect("closed promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "the second connection is closed");
    drop(held);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let out = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(
        gw.metrics()
            .encode()
            .contains("client_limit_rejections_total{kind=\"connections\"} 1")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_upstream_takes_traffic_while_no_target_is_available() {
    let waf = upstream("waf").await;
    let app = upstream("app").await;
    // The WAF's health listener is another socket; it starts unhealthy.
    let hc = upstream("hc").await;
    hc.healthy.store(false, Ordering::SeqCst);
    let doc = |fallback: bool| {
        let mut u = json!({"id": "w", "tenant": "t", "targets": [{"address": waf.addr.to_string()}],
            "health_check": {"path": "/health", "port": hc.addr.port(), "interval_ms": 200,
                             "timeout_ms": 200, "healthy_threshold": 1, "unhealthy_threshold": 1}});
        if fallback {
            u["fallback"] = json!("a");
        }
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [u, {"id": "a", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "w"}}]
        })
    };
    let (gw, c) = start(doc(true)).await;
    let settle = async |want: StatusCode, from: &str, why: &str| {
        let mut last = (StatusCode::OK, String::new());
        for _ in 0..200 {
            let (code, body, _) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
            if code == want && body.starts_with(from) {
                return;
            }
            last = (code, body);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{why}: {last:?}");
    };
    settle(StatusCode::OK, "app", "the fallback serves").await;
    hc.healthy.store(true, Ordering::SeqCst);
    let why = "the health port decides, then the WAF serves";
    settle(StatusCode::OK, "waf", why).await;
    hc.healthy.store(false, Ordering::SeqCst);
    gw.apply(config(doc(false))).await.expect("apply");
    let why = "fail closed without a fallback";
    settle(StatusCode::SERVICE_UNAVAILABLE, "", why).await;
}

async fn open_tunnel(addr: std::net::SocketAddr) -> tokio::net::TcpStream {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
    )
    .await
    .expect("write");
    let mut buf = vec![0u8; 1024];
    let n = s.read(&mut buf).await.expect("read");
    assert!(buf[..n].starts_with(b"HTTP/1.1 101"));
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgraded_tunnels_keep_their_per_client_slots() {
    let one = upstream("one").await;
    // Connections uncounted at first: the client's pooled connections
    // must not hold slots when the connection limit is applied below.
    let (gw, c) = start(limited(
        &one,
        json!({"max_requests_per_client": 1, "max_connections_per_client": 0}),
        5_000,
    ))
    .await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let tunnel = open_tunnel(addr).await;
    let (code, _, _) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
    assert_eq!(
        code,
        StatusCode::TOO_MANY_REQUESTS,
        "the tunnel is a request in flight"
    );
    drop(tunnel);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (code, _, _) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
    assert_eq!(code, StatusCode::OK);

    gw.apply(config(limited(
        &one,
        json!({"max_connections_per_client": 1}),
        5_000,
    )))
    .await
    .expect("apply");
    let tunnel = open_tunnel(addr).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let out = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(
        out.is_empty(),
        "the tunnel holds the connection slot: {out}"
    );
    drop(tunnel);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_have_a_total_deadline() {
    let one = upstream("one").await;
    let (gw, _) = start(limited(
        &one,
        json!({"request_body_timeout_ms": 1000, "request_body_idle_timeout_ms": 5000}),
        5_000,
    ))
    .await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let started = std::time::Instant::now();
    let parts: Vec<&[u8]> = vec![b"x"; 20];
    let out = upload(addr, 20, &parts, Duration::from_millis(200)).await;
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_never_reads_the_body_times_out_and_is_blamed() {
    // Accepts connections and never reads from them.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let dead = l.local_addr().expect("addr");
    let held = Arc::new(std::sync::Mutex::new(Vec::new()));
    let h = held.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            h.lock().expect("lock").push(s);
        }
    });
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "limits": {"request_body_idle_timeout_ms": 500},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": dead.to_string()}],
                       "passive_health": {"max_failures": 1, "ejection_seconds": 60},
                       "timeouts": {"response_header_ms": 60000}}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    let total = 16 * 1024 * 1024;
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
    );
    let (mut rd, mut wr) = s.split();
    let started = std::time::Instant::now();
    let writer = async {
        let _ = wr.write_all(head.as_bytes()).await;
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..(total / chunk.len()) {
            if wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
    };
    // Until the response head: the gateway may keep reading (discarding)
    // the rest of the body before it closes.
    let reader = async {
        let mut out = Vec::new();
        let mut buf = [0u8; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while !out.windows(4).any(|w| w == b"\r\n\r\n") {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await;
        String::from_utf8_lossy(&out).into_owned()
    };
    let out = tokio::select! {
        out = reader => out,
        _ = async { writer.await; std::future::pending::<()>().await } => unreachable!(),
    };
    assert!(out.starts_with("HTTP/1.1 504"), "{out}");
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
    drop(s);
    let out = raw(
        addr,
        b"GET / HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(2),
    )
    .await;
    assert!(
        out.starts_with("HTTP/1.1 503"),
        "the stalled target was ejected: {out}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_query_parameter_picks_the_route() {
    let (old, new) = (upstream("old").await, upstream("new").await);
    let route = |id: &str, query: serde_json::Value| {
        json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": ["h.test"], "query": query,
               "middlewares": {"cache": {"default_ttl_seconds": 60}},
               "action": {"type": "forward", "upstream": id}})
    };
    let (_gw, c) = start(json!({
        "version": 1,
        "cache": {},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "old", "tenant": "t", "targets": [{"address": old.addr.to_string()}]},
                      {"id": "new", "tenant": "t", "targets": [{"address": new.addr.to_string()}]}],
        "routes": [route("old", json!([])), route("new", json!([{"name": "v", "value": "2"}]))]
    }))
    .await;
    // Twice: what one route stored is never the other's answer.
    for _ in 0..2 {
        for (path, want) in [
            ("/", "old"),
            ("/?v=2", "new"),
            ("/?a=1&%76=2", "new"),
            ("/?v=20", "old"),
        ] {
            let (code, body, _) = c.get("h.test", path).await;
            assert_eq!((code, body.as_str()), (StatusCode::OK, want), "{path}");
        }
    }
}

/// `hash_by`: requests that belong together reach one target, from any
/// client and over either HTTP/1.1 loop; the rest are spread.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_with_the_same_key_reach_the_same_target() {
    let all = [
        upstream("one").await,
        upstream("two").await,
        upstream("three").await,
        upstream("four").await,
    ];
    let targets: Vec<_> = all
        .iter()
        .map(|u| json!({"address": u.addr.to_string()}))
        .collect();
    let gw = Gateway::new(None);
    for own in [true, false] {
        gw.set_http1_fast(own);
        for by in [
            json!({"header": "x-user"}),
            json!({"cookie": "sid"}),
            json!({"query": "id"}),
            json!("path"),
        ] {
            gw.apply(config(json!({
                "version": 1,
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": targets,
                               "balancing": "consistent_hash", "hash_by": by}],
                "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                            "action": {"type": "forward", "upstream": "u"}}]
            })))
            .await
            .expect("valid configuration");
            let addr = gw.listener_addr("web").await.expect("listener");
            let c = HttpClient::new(addr);
            let mut seen = std::collections::HashSet::new();
            for key in 0..64 {
                let mut of_key = std::collections::HashSet::new();
                for n in 0..3 {
                    let (path, headers) = match &by {
                        b if b == &json!("path") => (format!("/k{key}?n={n}"), vec![]),
                        b if b.get("query").is_some() => (format!("/{n}?id=k{key}"), vec![]),
                        b if b.get("cookie").is_some() => (
                            format!("/{n}"),
                            vec![("cookie", format!("n={n}; sid=k{key}"))],
                        ),
                        _ => (format!("/{n}"), vec![("x-user", format!("k{key}"))]),
                    };
                    let headers: Vec<_> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
                    let (code, body, _) = c
                        .send("h.test", Method::GET, &path, Bytes::new(), &headers)
                        .await;
                    assert_eq!(code, StatusCode::OK);
                    of_key.insert(body);
                }
                assert_eq!(
                    of_key.len(),
                    1,
                    "own loop {own}, {by}, key {key}: {of_key:?}"
                );
                seen.extend(of_key);
            }
            assert_eq!(seen.len(), 4, "own loop {own}, {by}: {seen:?}");
        }
    }
}

/// An error page sent with 200, an empty answer or an unexpected status is
/// not a healthy target's, when the check says what is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_can_say_what_a_healthy_answer_is() {
    async fn answering(head: &'static str, body: Vec<u8>) -> std::net::SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("address");
        let body = Arc::new(body);
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            format!("HTTP/1.1 {head}\r\nConnection: close\r\n\r\n").as_bytes(),
                        )
                        .await;
                    // In two pieces, the text on both sides of the seam.
                    let (a, b) = body.split_at(body.len() / 2);
                    let _ = s.write_all(a).await;
                    let _ = s.flush().await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = s.write_all(b).await;
                });
            }
        });
        addr
    }
    let far = [vec![b'.'; 70 * 1024], b"ready".to_vec()].concat();
    for (head, body, expect, why) in [
        ("200 OK", b"ready".to_vec(), json!({}), None),
        ("302 Found", vec![], json!({}), None),
        (
            "302 Found",
            vec![],
            json!({"expect_status": 200}),
            Some("answered 302"),
        ),
        (
            "401 Unauthorized",
            vec![],
            json!({"expect_status": "2xx, 401"}),
            None,
        ),
        (
            "503 Service Unavailable",
            vec![],
            json!({}),
            Some("answered 503"),
        ),
        (
            "200 OK",
            b"{\"db\": \"ready\"}".to_vec(),
            json!({"expect_body": "ready"}),
            None,
        ),
        (
            "200 OK",
            b"<h1>Database error</h1>".to_vec(),
            json!({"expect_body": "ready"}),
            Some("answered 200 without the text in expect_body"),
        ),
        (
            "200 OK",
            vec![],
            json!({"expect_status": 200, "expect_body": "ready"}),
            Some("answered 200 without the text in expect_body"),
        ),
        // Only so much of it is read.
        (
            "200 OK",
            far,
            json!({"expect_body": "ready"}),
            Some("answered 200 without the text in expect_body"),
        ),
    ] {
        let addr = answering(head, body).await;
        let mut check = json!({"path": "/health", "interval_ms": 60_000, "timeout_ms": 2_000});
        for (k, v) in expect.as_object().expect("an object") {
            check[k] = v.clone();
        }
        let (gw, _c) = start(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}],
                           "health_check": check}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "forward", "upstream": "u"}}]
        }))
        .await;
        let status = gw.status().await;
        let t = &status.upstreams[0].targets[0];
        assert_eq!(
            t.healthy,
            why.is_none(),
            "{head} {expect}: {:?}",
            t.check_error
        );
        assert_eq!(t.check_error.as_deref(), why, "{head} {expect}");
    }
}
