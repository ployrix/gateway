//! Browser cache policies (`middlewares.browser_cache`) through the
//! gateway, against a real upstream, the gateway's own files and its
//! response cache: what gets a lifetime, what is never touched, and that a
//! route without a policy answers exactly as before.

mod common;

use bytes::Bytes;
use common::*;
use http::{HeaderMap, Method, Request, Response, StatusCode};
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

const LAST_MODIFIED: &str = "Sun, 13 Dec 2026 10:00:00 GMT";
const MONTH: &str = "public, max-age=2592000";
const YEAR: &str = "public, max-age=31536000, immutable";

/// An upstream that answers like a web server with assets: validators on
/// every asset, a 304 when the client's ETag matches, and a few responses
/// with their own policy or someone's data.
async fn origin(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                continue;
            };
            let hits = hits.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| answer(req, hits.clone()));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

async fn answer(
    req: Request<Incoming>,
    hits: Arc<AtomicUsize>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    hits.fetch_add(1, Ordering::SeqCst);
    let path = req.uri().path();
    let etag = format!("\"{}\"", path.len());
    let mut b = Response::builder();
    let (ct, extra): (&str, &[(&str, &str)]) = match path {
        "/" | "/page" => ("text/html; charset=utf-8", &[]),
        "/api/me.json" => ("application/json", &[]),
        // Someone's page at an asset-looking path (cache deception).
        "/profile/x.css" => ("text/html; charset=utf-8", &[]),
        // Someone's picture at a path without an extension.
        "/me/avatar" => ("image/png", &[]),
        "/nostore.css" => ("text/css", &[("cache-control", "no-store")]),
        "/private.css" => ("text/css", &[("cache-control", "private, max-age=60")]),
        "/nocache.css" => ("text/css", &[("cache-control", "no-cache")]),
        "/zero.css" => ("text/css", &[("cache-control", "max-age=0")]),
        "/shared.css" => ("text/css", &[("cache-control", "s-maxage=30")]),
        "/expires.css" => ("text/css", &[("expires", "Thu, 01 Jan 1970 00:00:00 GMT")]),
        "/cookie.css" => ("text/css", &[("set-cookie", "sid=secret; HttpOnly")]),
        "/vary.css" => ("text/css", &[("vary", "Cookie")]),
        "/cached.css" => ("text/css", &[("x-cacheable", "1")]),
        p if p.ends_with(".css") => ("text/css", &[]),
        p if p.ends_with(".js") => ("text/javascript", &[]),
        p if p.ends_with(".woff2") => ("font/woff2", &[]),
        p if p.ends_with(".png") => ("image/png", &[]),
        _ => ("application/octet-stream", &[]),
    };
    let matches = req
        .headers()
        .get("if-none-match")
        .is_some_and(|v| v.as_bytes() == etag.as_bytes());
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    b = b
        .header("etag", &etag)
        .header("last-modified", LAST_MODIFIED);
    if matches {
        return Ok(b
            .status(StatusCode::NOT_MODIFIED)
            .body(Full::new(Bytes::new()))
            .expect("304"));
    }
    Ok(b.header("content-type", ct)
        .body(Full::new(Bytes::from_static(b"asset body")))
        .expect("200"))
}

fn doc(up: SocketAddr, policy: Option<serde_json::Value>) -> serde_json::Value {
    let mut route = json!({"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                           "action": {"type": "forward", "upstream": "u"}});
    if let Some(p) = policy {
        route["middlewares"] = json!({"browser_cache": p});
    }
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}],
        "routes": [route]
    })
}

async fn start(cfg: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("web listener");
    (gw, HttpClient::new(addr))
}

fn cc(h: &HeaderMap) -> Option<&str> {
    h.get("cache-control").map(|v| v.to_str().expect("ascii"))
}

/// The headers that do not change from one response to the next.
fn stable(h: &HeaderMap) -> Vec<(String, String)> {
    let mut v: Vec<_> = h
        .iter()
        .filter(|(k, _)| *k != "date")
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").to_owned()))
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_assets_get_a_lifetime_and_keep_their_validators() {
    let up = origin(Arc::default()).await;
    let (_gw, c) = start(doc(
        up,
        Some(json!({"preset": "static", "debug_header": true})),
    ))
    .await;
    let (code, body, h) = c.get("a.test", "/assets/site.css").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "asset body"));
    assert_eq!(cc(&h), Some(MONTH));
    assert_eq!(h["etag"], "\"16\"");
    assert_eq!(h["last-modified"], LAST_MODIFIED);
    assert_eq!(h["x-ployrix-browser-cache"], "ttl");
    // Expires agrees with max-age, counted from the response's Date.
    let date = httpdate::parse_http_date(h["date"].to_str().unwrap()).unwrap();
    let expires = httpdate::parse_http_date(h["expires"].to_str().unwrap()).unwrap();
    assert_eq!(
        expires.duration_since(date).unwrap(),
        std::time::Duration::from_secs(2_592_000)
    );
    for (path, want) in [
        ("/assets/app.3f2a9c1b.js", YEAR),
        ("/assets/index-BxY7k2Qa.js", YEAR),
        ("/fonts/inter.woff2", MONTH),
        ("/img/logo.png", MONTH),
    ] {
        let (_, _, h) = c.get("a.test", path).await;
        assert_eq!(cc(&h), Some(want), "{path}");
    }
    // HEAD answers like GET.
    let (_, _, h) = c
        .send(
            "a.test",
            Method::HEAD,
            "/assets/site.css",
            Bytes::new(),
            &[],
        )
        .await;
    assert_eq!(cc(&h), Some(MONTH));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_policies_and_personal_responses_are_untouched() {
    let up = origin(Arc::default()).await;
    let (_gw, plain) = start(doc(up, None)).await;
    for mode in ["keep", "override"] {
        let (_gw, c) = start(doc(up, Some(json!({"preset": "static", "mode": mode})))).await;
        // Kept in both modes: restrictive policies, personal responses,
        // HTML, APIs and asset paths answered with something else.
        let mut always = vec![
            "/nostore.css",
            "/private.css",
            "/cookie.css",
            "/vary.css",
            "/",
            "/page",
            "/api/me.json",
            "/profile/x.css",
            "/me/avatar",
        ];
        if mode == "keep" {
            always.extend(["/nocache.css", "/zero.css", "/shared.css", "/expires.css"]);
        }
        for path in always {
            let (_, _, with) = c.get("a.test", path).await;
            let (_, _, without) = plain.get("a.test", path).await;
            assert_eq!(stable(&with), stable(&without), "{mode} {path}");
        }
        let (_, _, h) = c.get("a.test", "/cookie.css").await;
        assert!(!cc(&h).is_some_and(|v| v.contains("public")), "{mode}");
        if mode == "override" {
            for path in ["/nocache.css", "/zero.css", "/shared.css", "/expires.css"] {
                let (_, _, h) = c.get("a.test", path).await;
                assert_eq!(cc(&h), Some(MONTH), "{path}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_make_the_lifetime_private() {
    let up = origin(Arc::default()).await;
    let (_gw, c) = start(doc(
        up,
        Some(json!({"preset": "static", "private_cookies": ["session"]})),
    ))
    .await;
    for headers in [
        &[("authorization", "Bearer t")][..],
        &[("cookie", "theme=dark; session_id=1")][..],
    ] {
        let (_, _, h) = c
            .send("a.test", Method::GET, "/s.css", Bytes::new(), headers)
            .await;
        assert_eq!(cc(&h), Some("private, max-age=2592000"), "{headers:?}");
    }
    let (_, _, h) = c
        .send(
            "a.test",
            Method::GET,
            "/s.css",
            Bytes::new(),
            &[("cookie", "theme=dark")],
        )
        .await;
    assert_eq!(cc(&h), Some(MONTH));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_304_passes_through_untouched() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = origin(hits.clone()).await;
    let (_gw, plain) = start(doc(up, None)).await;
    let (_gw, c) = start(doc(up, Some(json!({"preset": "static"})))).await;
    let ask = [("if-none-match", "\"6\"")];
    let (code, _, with) = c
        .send("a.test", Method::GET, "/s.css", Bytes::new(), &ask)
        .await;
    let (code2, _, without) = plain
        .send("a.test", Method::GET, "/s.css", Bytes::new(), &ask)
        .await;
    assert_eq!(
        (code, code2),
        (StatusCode::NOT_MODIFIED, StatusCode::NOT_MODIFIED)
    );
    assert_eq!(stable(&with), stable(&without));
    assert_eq!(with["etag"], "\"6\"");
    assert!(cc(&with).is_none() && !with.contains_key("expires"));
    assert_eq!(hits.load(Ordering::SeqCst), 2, "the upstream answered both");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_policy_responses_are_as_before_and_a_reload_switches_it() {
    let up = origin(Arc::default()).await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(up, None))).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let (_, _, h) = c.get("a.test", "/s.css").await;
    assert_eq!(
        stable(&h),
        [
            ("content-length", "10"),
            ("content-type", "text/css"),
            ("etag", "\"6\""),
            ("last-modified", LAST_MODIFIED),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
    // Hot reload through the ordinary apply path.
    gw.apply(config(doc(up, Some(json!({"preset": "static"})))))
        .await
        .expect("apply");
    let (_, _, h) = c.get("a.test", "/s.css").await;
    assert_eq!(cc(&h), Some(MONTH));
    gw.apply(config(doc(up, None))).await.expect("apply");
    let (_, _, h) = c.get("a.test", "/s.css").await;
    assert!(cc(&h).is_none() && !h.contains_key("expires"));
}

/// The documents Docker labels produce (`ployrix.gateway.optimize=wordpress`
/// with `ployrix.gateway.cache.ttl=7d`) behave as documented.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wordpress_preset_as_labels_set_it() {
    let up = origin(Arc::default()).await;
    let (_gw, c) = start(doc(
        up,
        Some(json!({"preset": "wordpress", "ttl_seconds": 604_800})),
    ))
    .await;
    for (path, want) in [
        (
            "/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2",
            Some(YEAR),
        ),
        ("/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", Some(YEAR)),
        (
            "/wp-content/uploads/2026/12/photo.png",
            Some("public, max-age=604800"),
        ),
        ("/wp-content/themes/t/style.css?ver=1&preview=true", None),
        ("/wp-admin/load-styles.css?ver=1", None),
        ("/theme.css?ver=1", None),
        ("/", None),
    ] {
        let (_, _, h) = c.get("a.test", path).await;
        assert_eq!(cc(&h), want, "{path}");
    }
}

#[cfg(feature = "hosting")]
mod files {
    use super::*;
    use std::path::PathBuf;

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "pgw-bc-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(p.join("wp-includes/css")).expect("mkdir");
            std::fs::create_dir_all(p.join("css")).expect("mkdir");
            std::fs::write(p.join("css/app.css"), b"body{}").expect("write");
            std::fs::write(p.join("wp-includes/css/s.css"), b"body{}").expect("write");
            std::fs::write(p.join("index.html"), b"<p>home</p>").expect("write");
            Self(p.canonicalize().expect("canonical"))
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn files_doc(action: serde_json::Value, policy: serde_json::Value) -> serde_json::Value {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [{"id": "s", "tenant": "t", "listeners": ["web"], "hosts": ["f.test"],
                        "action": action, "middlewares": {"browser_cache": policy}}]
        })
    }

    /// The gateway's own files: the 200 gets the policy, and so do the 304s
    /// it answers to `If-None-Match` and `If-Modified-Since`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_gateways_own_files_and_their_304s() {
        let d = Dir::new();
        let (_gw, c) = start(files_doc(
            json!({"type": "static", "root": d.0}),
            json!({"preset": "static"}),
        ))
        .await;
        let (code, _, h) = c.get("f.test", "/css/app.css").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(cc(&h), Some(MONTH));
        let etag = h["etag"].to_str().unwrap().to_owned();
        let modified = h["last-modified"].to_str().unwrap().to_owned();
        for ask in [
            [("if-none-match", etag.as_str())],
            [("if-modified-since", modified.as_str())],
        ] {
            let (code, body, h) = c
                .send("f.test", Method::GET, "/css/app.css", Bytes::new(), &ask)
                .await;
            assert_eq!(
                (code, body.as_str()),
                (StatusCode::NOT_MODIFIED, ""),
                "{ask:?}"
            );
            assert_eq!(cc(&h), Some(MONTH), "{ask:?}");
            assert!(h.contains_key("expires"));
            assert_eq!(h["etag"], etag.as_str());
        }
        // A stale validator gets the file.
        let (code, _, _) = c
            .send(
                "f.test",
                Method::GET,
                "/css/app.css",
                Bytes::new(),
                &[("if-none-match", "\"other\"")],
            )
            .await;
        assert_eq!(code, StatusCode::OK);
        // HTML is never touched.
        let (_, _, h) = c.get("f.test", "/").await;
        assert!(cc(&h).is_none() && !h.contains_key("expires"));
    }

    /// The site's own `cache_control` is the response's policy: kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sites_own_cache_control_wins() {
        let d = Dir::new();
        let (_gw, c) = start(files_doc(
            json!({"type": "static", "root": d.0, "cache_control": "no-cache"}),
            json!({"preset": "static"}),
        ))
        .await;
        let (_, _, h) = c.get("f.test", "/css/app.css").await;
        assert_eq!(cc(&h), Some("no-cache"));
    }

    /// A PHP site's files (WordPress): versioned by `?ver=`, no FPM needed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wordpress_files_on_a_php_route() {
        let d = Dir::new();
        let (_gw, c) = start(files_doc(
            json!({"type": "php", "root": d.0, "fpm": "127.0.0.1:9",
                   "front_controller": "/index.php"}),
            json!({"preset": "wordpress"}),
        ))
        .await;
        let (_, _, h) = c.get("f.test", "/wp-includes/css/s.css?ver=6.4.2").await;
        assert_eq!(cc(&h), Some(YEAR));
        let (_, _, h) = c.get("f.test", "/wp-includes/css/s.css").await;
        assert_eq!(cc(&h), Some(MONTH));
        let etag = h["etag"].to_str().unwrap().to_owned();
        let (code, _, h) = c
            .send(
                "f.test",
                Method::GET,
                "/wp-includes/css/s.css?ver=6.4.2",
                Bytes::new(),
                &[("if-none-match", etag.as_str())],
            )
            .await;
        assert_eq!(code, StatusCode::NOT_MODIFIED);
        assert_eq!(cc(&h), Some(YEAR));
        // Outside the WordPress asset folders: untouched.
        let (_, _, h) = c.get("f.test", "/css/app.css").await;
        assert!(cc(&h).is_none());
    }
}

/// The response cache in front: hits get the policy (not stored with it),
/// and the cache's own 304s too.
#[cfg(feature = "cache")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hits_from_the_response_cache() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = origin(hits.clone()).await;
    let mut d = doc(up, None);
    d["cache"] = json!({"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024});
    d["routes"][0]["middlewares"] = json!({
        "cache": {"default_ttl_seconds": 60},
        "browser_cache": {"preset": "static"}
    });
    let (_gw, c) = start(d).await;
    let (_, _, miss) = c.get("a.test", "/cached.css").await;
    assert_eq!(miss["x-cache"], "MISS");
    assert_eq!(cc(&miss), Some(MONTH));
    let (_, _, hit) = c.get("a.test", "/cached.css").await;
    assert_eq!(hit["x-cache"], "HIT");
    assert_eq!(cc(&hit), Some(MONTH));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    for ask in [
        [("if-none-match", "\"11\"")],
        [("if-modified-since", LAST_MODIFIED)],
    ] {
        let (code, _, h) = c
            .send("a.test", Method::GET, "/cached.css", Bytes::new(), &ask)
            .await;
        assert_eq!(code, StatusCode::NOT_MODIFIED, "{ask:?}");
        assert_eq!(h["x-cache"], "HIT");
        assert_eq!(cc(&h), Some(MONTH), "{ask:?}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "answered from the cache");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_policies_are_refused_with_the_field() {
    let up = origin(Arc::default()).await;
    let gw = Gateway::new(None);
    for (policy, field) in [
        (
            json!({"ttl_seconds": 31_536_001}),
            "browser_cache.ttl_seconds",
        ),
        (
            json!({"versioned_ttl_seconds": 0}),
            "browser_cache.versioned_ttl_seconds",
        ),
        (json!({"paths": ["wp-content"]}), "browser_cache.paths[0]"),
        (
            json!({"version_query": ["v=1"]}),
            "browser_cache.version_query[0]",
        ),
        (
            json!({"classes": ["css", "css"]}),
            "browser_cache.classes[1]",
        ),
        (
            json!({"class_ttl_seconds": {"font": 40_000_000}}),
            "browser_cache.class_ttl_seconds.font",
        ),
    ] {
        let err = gw
            .apply(config(doc(up, Some(policy.clone()))))
            .await
            .expect_err("refused");
        assert!(format!("{err:?}").contains(field), "{policy}: {err:?}");
    }
    let mut d = doc(up, Some(json!({})));
    d["routes"][0]["action"] = json!({"type": "respond", "status": 503});
    let err = gw.apply(config(d)).await.expect_err("refused");
    assert!(
        format!("{err:?}").contains("only forward, static and php"),
        "{err:?}"
    );
    // An unknown field is a schema error.
    let bad: Result<ployrix_gateway::config::GatewayConfig, _> =
        serde_json::from_value(doc(up, Some(json!({"tll_seconds": 1}))));
    assert!(bad.is_err());
}
