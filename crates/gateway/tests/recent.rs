//! Watching requests as they are answered (`POST /requests`) on a real
//! gateway: what is shown of a request, the reason of every refusal, that
//! nothing is kept while nobody looks, and that no secret is.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use serde_json::{Value, json};
use std::sync::Arc;

/// The admin API of `gw`, asked as the panel asks it.
struct Admin {
    client: HttpClient,
    auth: String,
}

impl Admin {
    async fn of(gw: &Arc<Gateway>) -> Self {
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
        Self {
            client: HttpClient::new(addr),
            auth: format!("Bearer {secret}"),
        }
    }

    async fn post(&self, body: &Value) -> (StatusCode, String) {
        let (code, text, _) = self
            .client
            .send(
                "admin",
                Method::POST,
                "/requests",
                Bytes::from(body.to_string()),
                &[("authorization", self.auth.as_str())],
            )
            .await;
        (code, text)
    }

    async fn ask(&self, body: Value) -> Value {
        let (code, text) = self.post(&body).await;
        assert_eq!(code, StatusCode::OK, "{text}");
        serde_json::from_str(&text).expect("json")
    }
}

fn route(id: &str, middlewares: Value) -> Value {
    json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": [format!("{id}.test")],
        "middlewares": middlewares, "action": {"type": "forward", "upstream": "u"}})
}

async fn gateway(doc: Value) -> (Arc<Gateway>, HttpClient, Admin) {
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let a = Admin::of(&gw).await;
    (gw, c, a)
}

fn doc(up: &Upstream, routes: Value) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": routes
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_shown_once_and_only_while_somebody_looks() {
    let up = upstream("app").await;
    let (_gw, c, a) = gateway(doc(
        &up,
        json!([
            route("plain", json!({})),
            route("zip", json!({"compress": true}))
        ]),
    ))
    .await;
    c.get("plain.test", "/before").await;
    let first = a.ask(json!({})).await;
    assert_eq!(first["started"], true);
    assert_eq!(first["requests"], json!([]), "nobody looked before");

    // The short path for plain routes and the full one tell the same.
    c.get("plain.test", "/a?x=1").await;
    c.get("zip.test", "/b").await;
    c.get("nowhere.test", "/c").await;
    let second = a.ask(json!({"after": first["last"]})).await;
    assert_eq!(
        (&second["started"], &second["missed"]),
        (&json!(false), &json!(0))
    );
    let seen = second["requests"].as_array().expect("list");
    assert_eq!(seen.len(), 3, "{second}");
    for (r, (host, path, route)) in seen.iter().zip([
        ("plain.test", "/a", json!("plain")),
        ("zip.test", "/b", json!("zip")),
    ]) {
        assert_eq!(
            (&r["host"], &r["path"], &r["route"]),
            (&json!(host), &json!(path), &route)
        );
        assert_eq!((&r["status"], &r["method"]), (&json!(200), &json!("GET")));
        assert_eq!(
            (&r["upstream"], &r["target"]),
            (&json!("u"), &json!(up.addr.to_string()))
        );
        assert_eq!(
            (&r["client"], &r["listener"]),
            (&json!("127.0.0.1"), &json!("web"))
        );
        assert_eq!(
            (&r["version"], &r["tls"]),
            (&json!("HTTP/1.1"), &json!(false))
        );
        assert!(r["ms"].as_f64().is_some_and(|ms| ms > 0.0), "{r}");
        assert!(r.get("why").is_none(), "the application answered: {r}");
    }
    let lost = &seen[2];
    assert_eq!(
        (&lost["status"], &lost["why"]),
        (&json!(404), &json!("no_route"))
    );
    assert!(lost.get("route").is_none());
    assert_eq!(lost["request_id"].as_str().map(str::len), Some(12));

    let third = a.ask(json!({"after": second["last"]})).await;
    assert_eq!(third["requests"], json!([]), "nothing twice");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_refusal_says_why() {
    let up = upstream("app").await;
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let hash = bcrypt::hash("right", 4).expect("hash");
    let mut d = doc(
        &up,
        json!([
            route("deny", json!({"ip_denylist": ["127.0.0.0/8"]})),
            route("allow", json!({"ip_allowlist": ["10.9.9.0/24"]})),
            route("rate", json!({"rate_limit": {"average": 1, "burst": 1, "period_seconds": 60}})),
            route("basic", json!({"basic_auth": [{"username": "ops", "hash": hash}]})),
            route("moved", json!({"redirect": {"to": "https://e.test", "status": 302}})),
            route("asks", json!({"forward_auth": {"upstream": "gone-too", "path": "/check"}})),
            {"id": "gone", "tenant": "t", "listeners": ["web"], "hosts": ["gone.test"],
             "action": {"type": "forward", "upstream": "gone"}},
        ]),
    );
    for id in ["gone", "gone-too"] {
        d["upstreams"]
            .as_array_mut()
            .expect("list")
            .push(json!({"id": id, "tenant": "t", "targets": [{"address": closed.to_string()}]}));
    }
    let (gw, c, a) = gateway(d).await;
    let web = gw.listener_addr("web").await.expect("addr");

    c.get("rate.test", "/").await;
    for (host, why, status) in [
        ("deny.test", Some("ip_denylist"), 403),
        ("allow.test", Some("ip_allowlist"), 403),
        ("rate.test", Some("rate_limit"), 429),
        ("basic.test", Some("basic_auth"), 401),
        // What the route is there to do is no refusal.
        ("moved.test", None, 302),
        ("asks.test", Some("forward_auth"), 503),
        ("gone.test", Some("upstream_connect"), 503),
    ] {
        let filter = json!({"host": host});
        // A new filter keeps from its first question on.
        let open = a.ask(json!({"filter": filter})).await;
        let (code, _, _) = c.get(host, "/").await;
        assert_eq!(code.as_u16(), status, "{host}");
        let seen = a
            .ask(json!({"after": open["last"], "filter": filter}))
            .await;
        let r = &seen["requests"][0];
        assert_eq!(r["status"], json!(status), "{host}");
        assert_eq!(r["why"].as_str(), why, "{host}: {r}");
    }

    // Requests no route sees either.
    let start = a.ask(json!({})).await;
    for (line, why) in [
        ("GET /a/../b HTTP/1.1\r\nHost: deny.test", "unsafe_request"),
        ("TRACE / HTTP/1.1\r\nHost: deny.test", "method"),
    ] {
        raw(
            web,
            format!("{line}\r\nConnection: close\r\n\r\n").as_bytes(),
            std::time::Duration::from_millis(300),
        )
        .await;
        let seen = a.ask(json!({"after": start["last"]})).await;
        let last = seen["requests"].as_array().and_then(|l| l.last());
        assert_eq!(last.map(|r| &r["why"]), Some(&json!(why)), "{line}: {seen}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secret_of_a_request_is_kept() {
    let up = upstream("app").await;
    let (_gw, c, a) = gateway(doc(&up, json!([route("plain", json!({}))]))).await;
    let first = a.ask(json!({})).await;
    c.send(
        "plain.test",
        Method::POST,
        "/login?token=HUSH",
        Bytes::from_static(b"password=HUSH"),
        &[
            ("authorization", "Bearer HUSH"),
            ("cookie", "session=HUSH"),
            ("referer", "http://plain.test/?t=HUSH"),
            ("x-api-key", "HUSH"),
        ],
    )
    .await;
    let (_, text) = a.post(&json!({"after": first["last"]})).await;
    assert!(text.contains("\"/login\""), "{text}");
    assert!(!text.contains("HUSH"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn questions_need_the_token_and_make_sense() {
    let up = upstream("app").await;
    let (_gw, _c, a) = gateway(doc(&up, json!([route("plain", json!({}))]))).await;
    let (code, _, _) = a
        .client
        .send(
            "admin",
            Method::POST,
            "/requests",
            Bytes::from_static(b"{}"),
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    for bad in [
        json!({"filter": {"status": "abc"}}),
        json!({"filter": {"header": "x"}}),
        json!({"filter": {"client": "not-an-address"}}),
    ] {
        let (code, text) = a.post(&bad).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}: {text}");
    }
    let (code, _, _) = a
        .client
        .send(
            "admin",
            Method::GET,
            "/requests",
            Bytes::new(),
            &[("authorization", a.auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
    for i in 0..ployrix_gateway::recent::MAX_WATCHES {
        a.ask(json!({"filter": {"path": format!("/{i}")}})).await;
    }
    let (code, text) = a.post(&json!({"filter": {"path": "/more"}})).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS, "{text}");
}

#[cfg(feature = "api-gateway")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_api_key_that_is_missing_is_told_from_an_application_that_refuses() {
    let up = upstream("app").await;
    let mut d = doc(&up, json!([route("api", json!({"api_key": {}}))]));
    d["api_gateway"] = json!({});
    let (_gw, c, a) = gateway(d).await;
    let first = a.ask(json!({"filter": {"refused": true}})).await;
    c.get("api.test", "/").await;
    let seen = a
        .ask(json!({"after": first["last"], "filter": {"refused": true}}))
        .await;
    let r = &seen["requests"][0];
    assert_eq!(
        (&r["why"], &r["status"]),
        (&json!("api_unauthorized"), &json!(401)),
        "{seen}"
    );
}
