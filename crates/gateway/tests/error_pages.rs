//! Error pages through the gateway: the built-in page per client, a
//! route's own pages, `intercept_upstream`, the cache, and the boundary
//! between routes.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const HTML: (&str, &str) = ("accept", "text/html,application/xhtml+xml,*/*;q=0.8");

/// An application that answers `/s/<code>` with that status, an app body,
/// a cookie and an internal header; anything else 200.
async fn app() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            let h = h.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    h.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let code = req
                            .uri()
                            .path()
                            .strip_prefix("/s/")
                            .and_then(|c| c.parse::<u16>().ok())
                            .unwrap_or(200);
                        let r = Response::builder()
                            .status(code)
                            .header("set-cookie", "session=app-secret")
                            .header("x-app-internal", "10.1.2.3:9000")
                            .header("retry-after", "7")
                            .header("cache-control", "max-age=60")
                            .body(Full::new(Bytes::from(format!("app body {code}"))))
                            .expect("resp");
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, hits)
}

/// A port nothing listens on (bound, then released).
fn closed_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr")
}

fn doc(app: SocketAddr, extra: serde_json::Value) -> serde_json::Value {
    let mut d = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "app", "tenant": "a", "targets": [{"address": app.to_string()}]},
            {"id": "down", "tenant": "a", "targets": [{"address": closed_port().to_string()}]},
            {"id": "down-b", "tenant": "b", "targets": [{"address": closed_port().to_string()}]}
        ],
        "routes": [
            {"id": "pages", "tenant": "a", "listeners": ["web"], "hosts": ["pages.test"],
             "middlewares": {"errors": {
                 "pages": {"503": "<p>exact {{status}} {{host}} {{request_id}}</p>",
                           "5xx": "<p>class {{status}} {{reason}}</p>",
                           "404": "<p>tenant a 404</p>"}}},
             "action": {"type": "forward", "upstream": "down"}},
            {"id": "pages-503", "tenant": "a", "listeners": ["web"], "hosts": ["pages.test"],
             "path_prefix": "/503",
             "middlewares": {"errors": {"pages": {"5xx": "<p>class {{status}} {{reason}}</p>"}}},
             "action": {"type": "respond", "status": 503}},
            {"id": "pages-403", "tenant": "a", "listeners": ["web"], "hosts": ["pages.test"],
             "path_prefix": "/403",
             "middlewares": {"errors": {"pages": {"5xx": "<p>class</p>"}}},
             "action": {"type": "respond", "status": 403}},
            {"id": "plain-b", "tenant": "b", "listeners": ["web"], "hosts": ["b.test"],
             "action": {"type": "forward", "upstream": "down-b"}},
            {"id": "icpt", "tenant": "a", "listeners": ["web"], "hosts": ["icpt.test"],
             "middlewares": {"errors": {"status": ["500-599", "404"], "intercept_upstream": true,
                                         "pages": {"5xx": "<p>custom {{status}}</p>"}},
                             "response_headers": {"x-route": "kept"}},
             "action": {"type": "forward", "upstream": "app"}},
            {"id": "no-icpt", "tenant": "a", "listeners": ["web"], "hosts": ["no-icpt.test"],
             "middlewares": {"errors": {"status": ["500-599"],
                                         "pages": {"5xx": "<p>custom {{status}}</p>"}}},
             "action": {"type": "forward", "upstream": "app"}}
        ]
    });
    if let serde_json::Value::Object(m) = extra {
        for (k, v) in m {
            d[k] = v;
        }
    }
    d
}

async fn start(d: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(d)).await.expect("apply");
    let a = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(a))
}

async fn get(
    c: &HttpClient,
    host: &str,
    path: &str,
    h: &[(&str, &str)],
) -> (StatusCode, String, http::HeaderMap) {
    c.send(host, Method::GET, path, Bytes::new(), h).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_built_in_page_follows_accept_and_head() {
    let (a, _) = app().await;
    let (_gw, c) = start(doc(a, json!({}))).await;

    let (code, body, h) = get(&c, "nobody.test", "/", &[HTML]).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert!(
        h["content-security-policy"]
            .to_str()
            .expect("csp")
            .starts_with("default-src 'none'")
    );
    assert!(body.contains("No site is configured at this address"));
    assert!(body.contains("nobody.test"));
    assert!(body.contains("https://ployrix.com"));

    let (_, body, h) = get(&c, "nobody.test", "/", &[("accept", "application/json")]).await;
    assert_eq!(h["content-type"], "application/json");
    let v: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["status"], 404);
    assert_eq!(v["error"], "Not Found");
    assert_eq!(v["request_id"].as_str().map(str::len), Some(12));

    let (_, body, _) = get(&c, "nobody.test", "/", &[]).await;
    assert_eq!(body, "404 Not Found\n");

    let (code, body, h) = c
        .send("b.test", Method::HEAD, "/", Bytes::new(), &[HTML])
        .await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert_eq!(body, "");

    // Nothing about the upstream reaches the client.
    let (code, body, _) = get(&c, "b.test", "/", &[HTML]).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("The site is unavailable"));
    assert!(!body.contains("127.0.0.1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn branding_off_drops_the_footer() {
    let (a, _) = app().await;
    let (_gw, c) = start(doc(a, json!({"error_pages": {"branding": false}}))).await;
    let (_, body, _) = get(&c, "nobody.test", "/", &[HTML]).await;
    assert!(body.contains("No site here"));
    assert!(!body.contains("ployrix.com"));
    assert!(!body.contains("Ployrix"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_routes_pages_go_exact_then_class_then_built_in_and_stay_on_the_route() {
    let (a, _) = app().await;
    let (_gw, c) = start(doc(a, json!({}))).await;

    // One target that refuses connections: no target left, 503.
    let (code, body, h) = get(&c, "pages.test", "/", &[HTML]).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.starts_with("<p>exact 503 pages.test "), "{body}");
    assert_eq!(h["cache-control"], "no-store");
    // The route's page is the route owner's content, not ours.
    assert!(!h.contains_key("content-security-policy"));

    let (code, body, _) = get(&c, "pages.test", "/503", &[HTML]).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "<p>class 503 Service Unavailable</p>");

    let (code, body, _) = get(&c, "pages.test", "/403", &[HTML]).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(body.contains("Access denied"), "built-in: {body}");

    // JSON clients get the built-in answer, even with a route page.
    let (_, body, _) = get(&c, "pages.test", "/", &[("accept", "application/json")]).await;
    assert!(body.starts_with("{\"status\":503"));

    // Another tenant's route and the no-route 404 never use tenant a's pages.
    let (_, body, _) = get(&c, "b.test", "/", &[HTML]).await;
    assert!(!body.contains("exact") && body.contains("Ployrix Gateway"));
    let (_, body, _) = get(&c, "pages-not-here.test", "/", &[HTML]).await;
    assert!(!body.contains("tenant a 404") && body.contains("No site here"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_markup_stays_inert() {
    let (a, _) = app().await;
    let (_gw, c) = start(doc(a, json!({}))).await;
    // The host parser refuses it (400); the page shows no host, no markup.
    let (code, body, _) = get(&c, "<script>alert(1)</script>", "/", &[HTML]).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(!body.contains("<script>"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intercept_replaces_listed_upstream_errors_without_their_headers() {
    let (a, hits) = app().await;
    let (_gw, c) = start(doc(a, json!({}))).await;

    let (code, body, h) = get(&c, "icpt.test", "/s/500", &[HTML]).await;
    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, "<p>custom 500</p>");
    assert!(!h.contains_key("set-cookie"));
    assert!(!h.contains_key("x-app-internal"));
    assert_eq!(h["retry-after"], "7");
    assert_eq!(h["x-route"], "kept");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["content-length"], "17");

    // Listed but without a page of its own: the built-in page.
    let (code, body, h) = get(&c, "icpt.test", "/s/404", &[HTML]).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(body.contains("Page not found"));
    assert!(!h.contains_key("set-cookie"));

    // A plain-text client gets the text line, not the app's body.
    let (_, body, _) = get(&c, "icpt.test", "/s/502", &[]).await;
    assert_eq!(body, "502 Bad Gateway\n");

    // Not listed: passed through.
    let (code, body, h) = get(&c, "icpt.test", "/s/403", &[HTML]).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert_eq!(body, "app body 403");
    assert!(h.contains_key("set-cookie"));

    // HEAD is never intercepted.
    let (code, _, h) = c
        .send("icpt.test", Method::HEAD, "/s/500", Bytes::new(), &[HTML])
        .await;
    assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(h.contains_key("set-cookie"));

    // Without intercept_upstream the app's errors pass.
    let (_, body, h) = get(&c, "no-icpt.test", "/s/500", &[HTML]).await;
    assert_eq!(body, "app body 500");
    assert!(h.contains_key("set-cookie"));

    // The dropped bodies left no broken connection behind.
    let before = hits.load(Ordering::SeqCst);
    for _ in 0..5 {
        assert_eq!(get(&c, "icpt.test", "/ok", &[]).await.1, "app body 200");
    }
    assert_eq!(hits.load(Ordering::SeqCst), before + 5);
}

#[cfg(feature = "cache")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cache_never_stores_an_error_page() {
    let (a, hits) = app().await;
    let mut d = doc(
        a,
        json!({"cache": {"memory_bytes": 4_194_304, "max_object_bytes": 65_536}}),
    );
    for r in d["routes"].as_array_mut().expect("routes") {
        if r["id"] == "icpt" {
            r["middlewares"]["cache"] = json!({"default_ttl_seconds": 60});
        }
    }
    let (_gw, c) = start(d).await;
    for _ in 0..3 {
        let (code, body, h) = get(&c, "icpt.test", "/s/404", &[HTML]).await;
        assert_eq!(code, StatusCode::NOT_FOUND, "the status stays");
        assert!(body.contains("Page not found"));
        assert_eq!(h["cache-control"], "no-store");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        3,
        "every request went upstream"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dir_pages_are_read_at_apply_and_links_refuse_the_document() {
    let (a, _) = app().await;
    let dir = TempDir::new("errpages");
    std::fs::write(dir.path().join("503.html"), "<p>from file {{status}}</p>").expect("write");
    let with_dir = |d: &std::path::Path| {
        let mut doc = doc(a, json!({}));
        doc["routes"][3]["middlewares"] = json!({"errors": {"dir": d.to_string_lossy()}});
        doc
    };
    let (gw, c) = start(with_dir(dir.path())).await;
    let (_, body, _) = get(&c, "b.test", "/", &[HTML]).await;
    assert_eq!(body, "<p>from file 503</p>");
    // Read once: a change on disk waits for the next apply.
    std::fs::write(dir.path().join("503.html"), "<p>changed</p>").expect("write");
    assert_eq!(
        get(&c, "b.test", "/", &[HTML]).await.1,
        "<p>from file 503</p>"
    );

    let outside = TempDir::new("errpages-out");
    std::fs::write(outside.path().join("x"), "secret").expect("write");
    std::fs::remove_file(dir.path().join("503.html")).expect("rm");
    std::os::unix::fs::symlink(outside.path().join("x"), dir.path().join("503.html"))
        .expect("link");
    let e = gw
        .apply(config(with_dir(dir.path())))
        .await
        .expect_err("a linked page is refused");
    let msg = e.to_string();
    assert!(msg.contains("routes[3].middlewares.errors.dir"), "{msg}");
    assert!(msg.contains("route 'plain-b'"), "{msg}");
    // The previous document (and its page) stays live.
    assert_eq!(
        get(&c, "b.test", "/", &[HTML]).await.1,
        "<p>from file 503</p>"
    );
}
