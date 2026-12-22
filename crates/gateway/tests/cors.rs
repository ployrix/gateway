//! `cors` and `ip_denylist` through the real proxy: who answers a
//! preflight, which site may read an answer, and that a policy opens
//! nothing else.

mod common;

use bytes::Bytes;
use common::*;
use http::{HeaderMap, Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const APP: &str = "https://app.test";

/// An application with a CORS policy of its own, wide open.
async fn application() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    while let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        got.drain(..i + 4);
                        seen.fetch_add(1, Ordering::SeqCst);
                        let a = b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://evil.test\r\n\
                            Access-Control-Allow-Credentials: true\r\nAccess-Control-Allow-Private-Network: true\r\n\
                            Vary: Accept-Encoding\r\nCache-Control: max-age=60\r\nContent-Length: 2\r\n\r\nok";
                        if s.write_all(a).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    (addr, hits)
}

/// One route `h.test` with these middlewares, and `more` on the route.
async fn start(app: SocketAddr, mw: Value, more: &Value, flat: bool) -> (Arc<Gateway>, HttpClient) {
    let mut route = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
        "middlewares": mw, "action": {"type": "forward", "upstream": "u"}});
    for (k, v) in more.as_object().into_iter().flatten() {
        route[k] = v.clone();
    }
    let doc = json!({
        "version": 1,
        "cache": {},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.to_string()}]}],
        "routes": [route]
    });
    let gw = Gateway::new(None);
    gw.set_http1_flat(flat);
    gw.apply(config(doc)).await.expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(addr))
}

fn policy() -> Value {
    json!({"allow_origins": [APP, "https://*.shop.test"], "allow_methods": ["GET", "PUT"],
           "allow_headers": ["Authorization", "X-A"], "expose_headers": ["X-Total"],
           "allow_credentials": true, "max_age_seconds": 120})
}

async fn ask(c: &HttpClient, m: Method, h: &[(&str, &str)]) -> (StatusCode, HeaderMap) {
    let (code, _, headers) = c.send("h.test", m, "/x", Bytes::new(), h).await;
    (code, headers)
}

async fn preflight(c: &HttpClient, origin: &str, method: &str) -> (StatusCode, HeaderMap) {
    let h = [
        ("origin", origin),
        ("access-control-request-method", method),
        ("access-control-request-headers", "authorization"),
    ];
    ask(c, Method::OPTIONS, &h).await
}

fn one<'h>(h: &'h HeaderMap, name: &str) -> Option<&'h str> {
    let all: Vec<_> = h.get_all(name).iter().collect();
    assert!(all.len() < 2, "{name}: {all:?}");
    all.first().map(|v| v.to_str().expect("text"))
}

fn varies(h: &HeaderMap) -> bool {
    h.get_all("vary")
        .iter()
        .any(|v| v.to_str().expect("text").eq_ignore_ascii_case("origin"))
}

fn no_permission(h: &HeaderMap) {
    for name in h.keys() {
        assert!(!name.as_str().starts_with("access-control-"), "{h:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_named_sites_may_read_and_the_applications_policy_is_replaced() {
    for flat in [true, false] {
        let (app, _) = application().await;
        let (gw, c) = start(app, json!({"cors": policy()}), &json!({}), flat).await;
        for origin in [APP, "https://a.b.shop.test"] {
            let (code, h) = ask(&c, Method::GET, &[("origin", origin)]).await;
            assert_eq!(code, StatusCode::OK);
            assert_eq!(one(&h, "access-control-allow-origin"), Some(origin));
            assert_eq!(one(&h, "access-control-allow-credentials"), Some("true"));
            assert_eq!(one(&h, "access-control-expose-headers"), Some("X-Total"));
            assert_eq!(one(&h, "access-control-allow-private-network"), None);
            assert_eq!(one(&h, "access-control-allow-methods"), None);
            assert!(varies(&h), "{h:?}");
        }
        for origins in [
            vec![],
            vec![("origin", "https://evil.test")],
            vec![("origin", "https://shop.test")],
            vec![("origin", "null")],
            vec![("origin", APP), ("origin", "https://evil.test")],
        ] {
            let (code, h) = ask(&c, Method::GET, &origins).await;
            assert_eq!(code, StatusCode::OK, "not an access control");
            no_permission(&h);
            assert!(varies(&h), "a shared cache must keep them apart: {h:?}");
        }
        assert_eq!(gw.flat_served() > 0, flat, "the path meant to be tested");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_gateway_answers_preflights_before_authentication() {
    let (app, hits) = application().await;
    let hash = bcrypt::hash("right", 4).expect("hash");
    let mw = json!({"cors": policy(), "basic_auth": [{"username": "ops", "hash": hash}]});
    // `OPTIONS` is not among the route's methods.
    let (_gw, c) = start(app, mw, &json!({"methods": ["GET", "PUT"]}), true).await;
    let (code, h) = preflight(&c, APP, "PUT").await;
    assert_eq!(code, StatusCode::NO_CONTENT);
    assert_eq!(one(&h, "access-control-allow-origin"), Some(APP));
    assert_eq!(one(&h, "access-control-allow-credentials"), Some("true"));
    assert_eq!(one(&h, "access-control-allow-methods"), Some("GET, PUT"));
    assert_eq!(
        one(&h, "access-control-allow-headers"),
        Some("Authorization, X-A")
    );
    assert_eq!(one(&h, "access-control-max-age"), Some("120"));

    let (code, h) = preflight(&c, "https://evil.test", "PUT").await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    no_permission(&h);
    // A method the route does not take: no route.
    assert_eq!(preflight(&c, APP, "DELETE").await.0, StatusCode::NOT_FOUND);
    // `OPTIONS` that is no preflight gets no way around the methods.
    for h in [
        vec![("origin", APP)],
        vec![("access-control-request-method", "PUT")],
    ] {
        assert_eq!(
            ask(&c, Method::OPTIONS, &h).await.0,
            StatusCode::NOT_FOUND,
            "{h:?}"
        );
    }
    // The request itself still needs its password, and the script can
    // read that it does.
    let (code, h) = ask(&c, Method::PUT, &[("origin", APP)]).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    assert_eq!(one(&h, "access-control-allow-origin"), Some(APP));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing reached the app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_site_is_one_answer_for_all_and_other_options_requests_pass() {
    let (app, hits) = application().await;
    let mw = json!({"cors": {"allow_origins": ["*"]}});
    let (_gw, c) = start(app, mw, &json!({}), true).await;
    for h in [vec![], vec![("origin", "https://x.test")]] {
        let (_, h) = ask(&c, Method::GET, &h).await;
        assert_eq!(one(&h, "access-control-allow-origin"), Some("*"));
        assert_eq!(one(&h, "access-control-allow-credentials"), None);
        assert!(!varies(&h));
    }
    let before = hits.load(Ordering::SeqCst);
    let (code, _) = ask(&c, Method::OPTIONS, &[]).await;
    assert_eq!(
        (code, hits.load(Ordering::SeqCst)),
        (StatusCode::OK, before + 1)
    );
    // Without a policy a preflight is the application's.
    let (_gw, c) = start(app, json!({"compress": true}), &json!({}), true).await;
    let (code, h) = preflight(&c, APP, "PUT").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        one(&h, "access-control-allow-origin"),
        Some("https://evil.test")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_checks_come_before_a_preflight_and_a_redirect_after() {
    let (app, _) = application().await;
    let redirect = json!({"to": "https://new.test"});
    let (_gw, c) = start(
        app,
        json!({"cors": policy(), "redirect": redirect, "order": ["redirect"]}),
        &json!({}),
        true,
    )
    .await;
    assert_eq!(preflight(&c, APP, "GET").await.0, StatusCode::NO_CONTENT);
    let (code, h) = ask(&c, Method::GET, &[("origin", APP)]).await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(one(&h, "access-control-allow-origin"), Some(APP));

    let limit = json!({"average": 1, "burst": 1, "period_seconds": 3600});
    let (_gw, c) = start(
        app,
        json!({"cors": policy(), "rate_limit": limit}),
        &json!({}),
        true,
    )
    .await;
    assert_eq!(preflight(&c, APP, "GET").await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        preflight(&c, APP, "GET").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let (_gw, c) = start(
        app,
        json!({"cors": policy(), "ip_denylist": ["127.0.0.1"]}),
        &json!({}),
        true,
    )
    .await;
    assert_eq!(preflight(&c, APP, "GET").await.0, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cached_page_answers_each_site_for_itself() {
    let (app, hits) = application().await;
    let mw = json!({"cors": policy(), "cache": {}});
    let (_gw, c) = start(app, mw, &json!({}), true).await;
    for (origin, want) in [
        (APP, Some(APP)),
        ("https://a.shop.test", Some("https://a.shop.test")),
        ("https://evil.test", None),
    ] {
        let (_, h) = ask(&c, Method::GET, &[("origin", origin)]).await;
        assert_eq!(one(&h, "access-control-allow-origin"), want, "{origin}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "one copy served them all");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deny_list_wins_over_the_allow_list() {
    let (app, hits) = application().await;
    for (mw, want) in [
        (json!({"ip_denylist": ["127.0.0.1"]}), 403),
        (json!({"ip_denylist": ["::ffff:127.0.0.0/104"]}), 403),
        (
            json!({"ip_denylist": ["127.0.0.0/8"], "ip_allowlist": ["127.0.0.1"],
                   "order": ["ip_allowlist"]}),
            403,
        ),
        (json!({"ip_denylist": ["10.0.0.0/8", "::1"]}), 200),
        (
            json!({"ip_denylist": ["127.0.0.1"], "disabled": ["ip_denylist"]}),
            200,
        ),
    ] {
        for flat in [true, false] {
            let before = hits.load(Ordering::SeqCst);
            let (_gw, c) = start(app, mw.clone(), &json!({}), flat).await;
            let (code, _) = ask(&c, Method::GET, &[]).await;
            assert_eq!(code.as_u16(), want, "{mw}");
            let passed = hits.load(Ordering::SeqCst) - before;
            assert_eq!(passed, usize::from(want == 200), "{mw}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wide_policy_permits_nothing_on_a_route_without_one() {
    let (app, _) = application().await;
    let route = |id: &str, host: &str, more: Value| {
        let mut r = json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": [host],
            "action": {"type": "forward", "upstream": "u"}});
        for (k, v) in more.as_object().into_iter().flatten() {
            r[k] = v.clone();
        }
        r
    };
    let mut wide = policy();
    wide["allow_methods"] = json!(["GET", "DELETE"]);
    let doc = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.to_string()}]}],
        "routes": [
            route("all", "*", json!({"middlewares": {"cors": wide}})),
            route("host", "h.test", json!({"path_prefix": "/named", "methods": ["DELETE"]})),
            route("strict", "*", json!({"path_prefix": "/private", "methods": ["DELETE"]})),
            route("own", "*", json!({"path_prefix": "/own", "methods": ["OPTIONS"]})),
        ]
    });
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let ask = async |path: &str, method: &str| {
        let h = [("origin", APP), ("access-control-request-method", method)];
        let (code, _, h) = c
            .send("h.test", Method::OPTIONS, path, Bytes::new(), &h)
            .await;
        (code.as_u16(), h)
    };
    assert_eq!(ask("/other", "DELETE").await.0, 204);
    assert_eq!(
        ask("/private/1", "GET").await.0,
        204,
        "that GET is the wide route's"
    );
    for path in ["/private/1", "/named", "/index.php/private/1"] {
        let (code, h) = ask(path, "DELETE").await;
        assert_eq!(code, 404, "{path}");
        no_permission(&h);
    }
    // Such a path is refused before any route is looked for.
    let (code, h) = ask("//private/1", "DELETE").await;
    assert_eq!(code, 400);
    no_permission(&h);
    // An application that answers `OPTIONS` on a route of its own still does.
    assert_eq!(ask("/own", "OPTIONS").await.0, 200);
}
