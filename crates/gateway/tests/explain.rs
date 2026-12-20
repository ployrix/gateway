//! Route Inspector (`POST /explain`): the answer comes from the running
//! routers, and is the route real traffic gets.

mod common;

use bytes::Bytes;
use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use ployrix_gateway::explain::{Question, explain};
use serde_json::{Value, json};

const ROUTES: [&str; 6] = ["site", "api", "api-write", "beta", "tenants", "fallback"];

/// One upstream per route, named after it (the test backend answers with
/// its name), so real traffic shows which route took a request.
async fn upstreams() -> Vec<Upstream> {
    let mut v = Vec::new();
    for r in ROUTES {
        v.push(upstream(r).await);
    }
    v
}

fn doc(ups: &[Upstream]) -> Value {
    let fwd = |id: &str| json!({"type": "forward", "upstream": id});
    let upstreams: Vec<Value> = ROUTES
        .iter()
        .zip(ups)
        .map(|(id, u)| json!({"id": id, "tenant": "t", "targets": [{"address": u.addr.to_string()}]}))
        .collect();
    json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
            {"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"}
        ],
        "upstreams": upstreams,
        "tcp_routes": [{"id": "pass", "tenant": "t", "listeners": ["raw"], "upstream": "site"}],
        "routes": [
            {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"], "action": fwd("site")},
            {"id": "api", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"], "path_prefix": "/api", "action": fwd("api")},
            {"id": "api-write", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"], "path_prefix": "/api",
             "methods": ["POST"], "action": fwd("api-write")},
            {"id": "beta", "tenant": "t", "listeners": ["web"], "hosts": ["shop.test"],
             "headers": [{"name": "x-beta", "value": "1"}], "priority": 10, "action": fwd("beta")},
            {"id": "tenants", "tenant": "t", "listeners": ["web"], "hosts": ["*.shop.test"], "action": fwd("tenants")},
            {"id": "fallback", "tenant": "t", "listeners": ["web"], "hosts": ["*"], "action": fwd("fallback")}
        ]
    })
}

fn ask(host: &str, method: &str, path: &str, headers: &[(&str, &str)]) -> Question {
    serde_json::from_value(json!({
        "host": host, "method": method, "path": path,
        "headers": headers.iter().map(|(k, v)| ((*k).to_owned(), json!(v))).collect::<serde_json::Map<_, _>>()
    }))
    .expect("question")
}

fn route_on(v: &Value, listener: &str) -> Value {
    v["listeners"]
        .as_array()
        .expect("listeners")
        .iter()
        .find(|l| l["listener"] == listener)
        .map(|l| l["route"].clone())
        .expect("listener")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_inspector_answers_like_the_router_does() {
    let ups = upstreams().await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(&ups))).await.expect("apply");
    let snap = gw.snapshot();
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let cases = [
        (ask("shop.test", "GET", "/", &[]), json!("site")),
        (
            ask("SHOP.test:8080", "GET", "/cart?x=1", &[]),
            json!("site"),
        ),
        (ask("shop.test", "GET", "/api/v1", &[]), json!("api")),
        (ask("shop.test", "POST", "/api/v1", &[]), json!("api-write")),
        (
            ask("shop.test", "GET", "/", &[("x-beta", "1")]),
            json!("beta"),
        ),
        (ask("eu.shop.test", "GET", "/", &[]), json!("tenants")),
        (ask("a.eu.shop.test", "GET", "/", &[]), json!("fallback")),
        (ask("other.test", "GET", "/", &[]), json!("fallback")),
    ];
    for (q, want) in &cases {
        let v = explain(&snap, q).expect("explain");
        assert_eq!(route_on(&v, "web"), *want, "{q:?} -> {v}");
        assert_eq!(v["generation"], snap.generation);
        // The same request through the listener reaches that route's upstream.
        let headers: Vec<(&str, &str)> = q
            .headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let method = http::Method::from_bytes(q.method.as_bytes()).expect("method");
        let (code, body, _) = c
            .send(&q.host, method, &q.path, Bytes::new(), &headers)
            .await;
        assert_eq!(code, StatusCode::OK, "{q:?}");
        assert_eq!(
            body.trim(),
            want.as_str().expect("id"),
            "{q:?}: traffic went elsewhere"
        );
    }
    // TCP listeners are named, not matched by HTTP requests.
    let v = explain(&snap, &cases[0].0).expect("explain");
    let raw = v["listeners"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["listener"] == "raw")
        .cloned()
        .unwrap();
    assert_eq!(raw["protocol"], "tcp");
    // ACME HTTP-01 is answered before routing on plain HTTP.
    let v = explain(
        &snap,
        &ask("shop.test", "GET", "/.well-known/acme-challenge/x", &[]),
    )
    .expect("explain");
    assert_eq!(v["listeners"][1]["acme_challenge"], true, "{v}");

    // Bad questions are refused, not guessed at.
    for (q, why) in [
        (ask("shop.test", "GET", "no-slash", &[]), "path"),
        (ask("bad host!", "GET", "/", &[]), "host"),
        (ask("shop.test", "G E T", "/", &[]), "method"),
        (
            ask("shop.test", "GET", "/", &[("bad name", "1")]),
            "headers",
        ),
    ] {
        let e = explain(&snap, &q).expect_err("refused");
        assert!(e.contains(why), "{e}");
    }
    let mut only = ask("shop.test", "GET", "/", &[]);
    only.listener = Some("nope".into());
    assert!(explain(&snap, &only).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_explain_endpoint_needs_the_admin_token() {
    use ployrix_gateway::admin::{self, AdminToken};
    let ups = upstreams().await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(&ups))).await.expect("apply");
    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("token")),
    ));
    let a = HttpClient::new(addr);
    let body = Bytes::from(json!({"host": "shop.test", "path": "/api"}).to_string());
    let (code, _, _) = a
        .send("admin", http::Method::POST, "/explain", body.clone(), &[])
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let auth = format!("Bearer {secret}");
    let (code, out, _) = a
        .send(
            "admin",
            http::Method::POST,
            "/explain",
            body,
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{out}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(route_on(&v, "web"), json!("api"));
    let (code, _, _) = a
        .send(
            "admin",
            http::Method::GET,
            "/explain",
            Bytes::new(),
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
}
