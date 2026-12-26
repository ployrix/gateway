//! The response cache through the gateway: hits, misses, bypass rules,
//! variants, stale-while-revalidate, stale-if-error, revalidation with
//! 304, coalescing, purging and route separation.

#![cfg(feature = "cache")]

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
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn big() -> Bytes {
    Bytes::from("<p>hello cache</p>\n".repeat(200))
}

fn filter(
    host: Option<&str>,
    prefix: Option<&str>,
    urls: &[&str],
    tags: &[&str],
) -> ployrix_gateway::cache::PurgeFilter {
    let own = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    ployrix_gateway::cache::PurgeFilter::new(host, prefix, &own(urls), &own(tags))
}

#[derive(Default)]
struct Origin {
    hits: Mutex<HashMap<String, usize>>,
    failing: AtomicBool,
    conditionals: Mutex<Vec<String>>,
    /// Every unknown path is cacheable (`max-age=60`).
    cacheable: AtomicBool,
    /// The query strings the upstream received.
    queries: Mutex<Vec<String>>,
    /// An upstream request carried `Accept-Encoding`.
    saw_encoding: AtomicBool,
    /// The lists of codings the pages that go by them were asked with.
    asked_codings: Mutex<Vec<String>>,
    /// Answer like a logged-in WordPress: the page echoes the request's
    /// cookies, is `no-store` and asks for the private tier.
    private_mode: AtomicBool,
    /// A request carried a cookie or an `Authorization` header.
    saw_credentials: AtomicBool,
    /// Requests under `/conc` being answered now, and the most at once.
    inflight: AtomicUsize,
    max_inflight: AtomicUsize,
    /// The `Host` values the upstream was asked with.
    hosts: Mutex<std::collections::BTreeSet<String>>,
    /// Every response asks for this purge (`SELF`: of the page's own URL).
    purge_every: Mutex<Option<String>>,
    /// The headers of the requests that named themselves the gateway's.
    own_requests: Mutex<Vec<std::collections::BTreeMap<String, String>>>,
}

impl Origin {
    fn hits(&self, path: &str) -> usize {
        self.hits
            .lock()
            .expect("lock")
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

async fn answer(
    o: Arc<Origin>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_owned();
    let n = {
        let mut h = o.hits.lock().expect("lock");
        let n = h.entry(path.clone()).or_default();
        *n += 1;
        *n
    };
    if let Some(q) = req.uri().query() {
        o.queries.lock().expect("lock").push(q.to_owned());
    }
    if req.headers().contains_key("accept-encoding") {
        o.saw_encoding.store(true, Ordering::SeqCst);
    }
    if req.headers().contains_key("cookie") || req.headers().contains_key("authorization") {
        o.saw_credentials.store(true, Ordering::SeqCst);
    }
    if let Some(h) = req.headers().get("host").and_then(|v| v.to_str().ok()) {
        o.hosts.lock().expect("lock").insert(h.to_owned());
    }
    if req.headers().contains_key("x-ployrix-cache-warm") {
        let seen = req
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("?").to_owned()))
            .chain(std::iter::once(("path".to_owned(), path.clone())))
            .collect();
        o.own_requests.lock().expect("lock").push(seen);
    }
    // Pages that take a while, and count how many are in flight.
    if path.starts_with("/conc") {
        let now = o.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        o.max_inflight.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        o.inflight.fetch_sub(1, Ordering::SeqCst);
    }
    // Pages whose refresh (the second request) never ends.
    if path.starts_with("/hang") && n >= 2 {
        tokio::time::sleep(Duration::from_secs(3_600)).await;
    }
    let xml = |body: String| {
        Response::builder()
            .header("content-type", "application/xml")
            .body(Full::new(Bytes::from(body)))
            .expect("resp")
    };
    let urlset = |locs: &[&str]| {
        let l: String = locs
            .iter()
            .map(|u| format!("<url><loc>{u}</loc></url>"))
            .collect();
        format!("<?xml version=\"1.0\"?><urlset>{l}</urlset>")
    };
    match path.as_str() {
        "/idx.xml" => {
            return Ok(xml("<sitemapindex>\
                <sitemap><loc>https://h.test/sm1.xml</loc></sitemap>\
                <sitemap><loc>http://h.test/sm2.xml</loc></sitemap>\
                <sitemap><loc>https://evil.test/sm3.xml</loc></sitemap>\
                </sitemapindex>"
                .to_owned()));
        }
        "/sm1.xml" => {
            return Ok(xml(urlset(&[
                "https://h.test/s1",
                "https://evil.test/x",
                "https://h.test/s2?x=1",
            ])));
        }
        "/sm2.xml" => return Ok(xml(urlset(&["http://h.test/s3"]))),
        "/sm.xml" => {
            return Ok(xml(urlset(&[
                "https://h.test/m1",
                "https://h.test/m2",
                "https://h.test/m3",
                "https://h.test/m4",
                "https://h.test/m5",
            ])));
        }
        "/ent.xml" => {
            return Ok(xml(
                "<?xml version=\"1.0\"?><!DOCTYPE urlset [<!ENTITY h \"https://h.test/boom\">]>\
                 <urlset><url><loc>&h;</loc></url><url><loc>https://h.test/ok</loc></url>\
                 <url><loc>https://h.test/a&amp;b</loc></url></urlset>"
                    .to_owned(),
            ));
        }
        "/unsafe.xml" => {
            return Ok(xml(urlset(&[
                "https://h.test/a/../etc",
                "https://h.test/%2e%2e/etc",
                "https://h.test/a%2fb",
                "https://h.test/a%5cb",
                "https://h.test/a%00b",
                "https://h.test/a//b",
                "https://h.test/safe",
            ])));
        }
        // A urlset that mentions an index in a comment and a CDATA.
        "/decoy.xml" => {
            return Ok(xml(
                "<?xml version=\"1.0\"?><!-- <sitemapindex> --><urlset>\
                 <url><loc>https://h.test/d1</loc></url></urlset>"
                    .to_owned(),
            ));
        }
        "/huge.xml" => {
            let mut b = String::from("<urlset>");
            while b.len() < 3 * 1024 * 1024 {
                b.push_str("<url><loc>https://h.test/huge-page</loc></url>");
            }
            return Ok(xml(b));
        }
        _ => {}
    }
    let purge = req
        .headers()
        .get("x-purge")
        .and_then(|v| v.to_str().ok())
        .map(|v| match v {
            "OVERSIZE" => "x".repeat(9_000),
            "MANY" => (0..300)
                .map(|i| format!("t{i}"))
                .collect::<Vec<_>>()
                .join(","),
            v => v.to_owned(),
        });
    let tag = req
        .headers()
        .get("x-backend")
        .map_or("", |v| v.to_str().unwrap_or(""));
    let every = o.purge_every.lock().expect("lock").clone();
    let purge = match every.as_deref() {
        Some("SELF") => Some(path.clone()),
        Some(v) => Some(v.to_owned()),
        None => purge,
    };
    let mut b = Response::builder();
    if let Some(p) = &purge {
        b = b.header("x-ployrix-cache-purge", p.as_str());
    }
    let body = format!("{path} v{n}{tag}");
    if let Some(inm) = req.headers().get("if-none-match") {
        o.conditionals
            .lock()
            .expect("lock")
            .push(inm.to_str().unwrap_or("").to_owned());
    }
    if o.private_mode.load(Ordering::SeqCst) {
        let cookie = req
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_owned();
        if path == "/shared" {
            b = b.header("cache-control", "max-age=60");
        } else if path == "/sharedhdr" {
            // Shareable by its own headers, yet asking for the private tier.
            b = b
                .header("cache-control", "max-age=60")
                .header("x-ployrix-cache-control", "private, max-age=60");
        } else {
            b = b.header("cache-control", "no-store, max-age=0");
            if path.contains("short") {
                b = b.header("x-ployrix-cache-control", "private, max-age=1");
            } else if !path.contains("nohdr") {
                b = b.header("x-ployrix-cache-control", "private, max-age=60");
            }
        }
        if path.contains("setcookie") {
            b = b.header("set-cookie", "s=1");
        }
        if path.contains("tagged") {
            b = b.header("x-cache-tags", "post-9");
        }
        if path.contains("slow") {
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        if path.contains("etag") {
            b = b.header("etag", "\"p1\"");
        }
        let pad = if path.contains("/big") { 6_000 } else { 0 };
        let pad = if path.contains("/huge") { 20_000 } else { pad };
        return Ok(b
            .body(Full::new(Bytes::from(format!(
                "{path} [{cookie}] v{n}{}",
                "x".repeat(pad)
            ))))
            .expect("resp"));
    }
    match path.as_str() {
        "/fresh" => {
            b = b
                .header("cache-control", "public, max-age=60")
                .header("etag", "\"f\"")
        }
        "/swr" => b = b.header("cache-control", "max-age=1, stale-while-revalidate=30"),
        // The background refresh (the second request) is slow.
        "/swrslow" => {
            if n >= 2 {
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
            b = b.header("cache-control", "max-age=1, stale-while-revalidate=30");
        }
        // The revalidation is slow.
        "/revslow" => {
            if req
                .headers()
                .get("if-none-match")
                .is_some_and(|v| v == "\"r1\"")
            {
                tokio::time::sleep(Duration::from_millis(500)).await;
                return Ok(Response::builder()
                    .status(304)
                    .header("cache-control", "max-age=60")
                    .header("etag", "\"r1\"")
                    .body(Full::new(Bytes::new()))
                    .expect("resp"));
            }
            b = b
                .header("cache-control", "max-age=1")
                .header("etag", "\"r1\"");
        }
        // Reflects the query into the page.
        "/landing" => {
            return Ok(b
                .header("cache-control", "max-age=60")
                .body(Full::new(Bytes::from(format!(
                    "landing q={}",
                    req.uri().query().unwrap_or("")
                ))))
                .expect("resp"));
        }
        "/sie" => {
            if o.failing.load(Ordering::SeqCst) {
                return Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from_static(b"down")))
                    .expect("resp"));
            }
            b = b.header("cache-control", "max-age=1, stale-if-error=60");
        }
        "/revalidate" => {
            if req
                .headers()
                .get("if-none-match")
                .is_some_and(|v| v == "\"r1\"")
            {
                return Ok(Response::builder()
                    .status(304)
                    .header("cache-control", "max-age=60")
                    .header("etag", "\"r1\"")
                    .body(Full::new(Bytes::new()))
                    .expect("resp"));
            }
            b = b
                .header("cache-control", "max-age=1")
                .header("etag", "\"r1\"");
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            b = b.header("cache-control", "max-age=60");
        }
        "/private" => b = b.header("cache-control", "private, max-age=60"),
        "/cookie" => {
            b = b
                .header("cache-control", "max-age=60")
                .header("set-cookie", "s=1")
        }
        "/vary" => {
            let lang = req
                .headers()
                .get("accept-language")
                .map_or("none", |v| v.to_str().unwrap_or(""));
            return Ok(Response::builder()
                .header("cache-control", "max-age=60")
                .header("vary", "Accept-Language")
                .body(Full::new(Bytes::from(format!("{lang} v{n}"))))
                .expect("resp"));
        }
        // Compresses by itself, as the client's list allows.
        "/coded" | "/coded-short" => {
            let sent = req.headers().get("accept-encoding");
            let list = sent.map_or("", |v| v.to_str().unwrap_or(""));
            let has = |name: &str| list.split(',').any(|c| c.trim() == name);
            o.asked_codings.lock().expect("lock").push(list.to_owned());
            let age = if path == "/coded" { 60 } else { 1 };
            b = b
                .header(
                    "cache-control",
                    format!("max-age={age}, stale-while-revalidate=60"),
                )
                .header("vary", "accept-encoding")
                .header("x-ployrix-cache-tags", "coded");
            let codings = ["zstd", "br", "gzip", "deflate"];
            if let Some(c) = codings.into_iter().find(|c| has(c)) {
                b = b.header("content-encoding", c);
            }
        }
        "/aliased" => {
            b = b
                .header("cache-control", "max-age=60")
                .header("x-ployrix-cache-tags", "alias-tag")
        }
        "/nostore" => b = b.header("cache-control", "no-store"),
        "/big" => {
            return Ok(Response::builder()
                .header("cache-control", "max-age=60")
                .header("content-type", "text/html")
                .header("etag", "\"b1\"")
                .header("vary", "Accept-Encoding")
                .body(Full::new(big()))
                .expect("resp"));
        }
        "/gz" => {
            return Ok(Response::builder()
                .header("cache-control", "max-age=60")
                .header("content-type", "text/html")
                .header("content-encoding", "gzip")
                .body(Full::new(Bytes::from_static(b"not really gzip")))
                .expect("resp"));
        }
        // Gone from the second request on.
        "/vanish" => {
            if n >= 2 {
                return Ok(Response::builder()
                    .status(404)
                    .body(Full::new(Bytes::from_static(b"gone")))
                    .expect("resp"));
            }
            b = b.header("cache-control", "max-age=60")
        }
        // By language; its 304 does not say so again.
        "/revary" => {
            let sent = |n| req.headers().get(n).and_then(|v| v.to_str().ok());
            let lang = sent("x-lang").unwrap_or("-").to_owned();
            let etag = format!("\"{lang}\"");
            b = b.header("etag", &etag);
            if sent("if-none-match") == Some(etag.as_str()) {
                b = b.status(304).header("cache-control", "max-age=60");
                return Ok(b.body(Full::new(Bytes::new())).expect("resp"));
            }
            b = b
                .header("cache-control", "max-age=1")
                .header("vary", "X-Lang")
                .header("content-security-policy", "app");
            return Ok(b.body(Full::new(Bytes::from(lang))).expect("resp"));
        }
        // Answers 304 from the second request on, whatever was asked.
        "/odd304" => {
            if n >= 2 {
                return Ok(Response::builder()
                    .status(304)
                    .header("cache-control", "max-age=60")
                    .body(Full::new(Bytes::new()))
                    .expect("resp"));
            }
            b = b.header("cache-control", "max-age=60")
        }
        // Down when `failing` is set.
        "/flaky" => {
            if o.failing.load(Ordering::SeqCst) {
                return Ok(Response::builder()
                    .status(500)
                    .body(Full::new(Bytes::from_static(b"down")))
                    .expect("resp"));
            }
            b = b.header("cache-control", "max-age=60")
        }
        "/tagged" => {
            b = b
                .header("cache-control", "max-age=60")
                .header("x-cache-tags", "post-1, home")
        }
        "/usertag" => {
            b = b
                .header("cache-control", "max-age=60")
                .header("x-cache-tags", "user-7")
        }
        // Slow, and tagged, so that a refresh is still running when a
        // visitor comes.
        "/slowtag" => {
            tokio::time::sleep(Duration::from_millis(500)).await;
            b = b
                .header("cache-control", "max-age=60")
                .header("x-cache-tags", "post-2")
        }
        p if p.starts_with("/conc") => b = b.header("cache-control", "max-age=60"),
        _ if o.cacheable.load(Ordering::SeqCst) => {
            b = b.header("cache-control", "public, max-age=60")
        }
        _ => {}
    }
    Ok(b.body(Full::new(Bytes::from(body))).expect("resp"))
}

async fn origin() -> (SocketAddr, Arc<Origin>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let o = Arc::new(Origin::default());
    let oc = o.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let o = oc.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |r| answer(o.clone(), r));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, o)
}

fn cfg(addr: SocketAddr, policy: serde_json::Value) -> serde_json::Value {
    json!({
        "version": 1,
        "cache": {"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]}],
        "routes": [
            {"id": "pub", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "middlewares": {"cache": policy.clone()},
             "action": {"type": "forward", "upstream": "u"}},
            {"id": "verify", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
             "headers": [{"name": "x-verify", "value": "1"}],
             "middlewares": {"cache": policy, "request_headers": {"x-backend": "-verify"}},
             "action": {"type": "forward", "upstream": "u"}}
        ]
    })
}

async fn start(addr: SocketAddr, policy: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg(addr, policy))).await.expect("apply");
    let a = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(a))
}

async fn get(c: &HttpClient, path: &str, headers: &[(&str, &str)]) -> (StatusCode, String, String) {
    let (code, body, h) = c
        .send("h.test", Method::GET, path, Bytes::new(), headers)
        .await;
    let x = h
        .get("x-cache")
        .map_or("-".into(), |v| v.to_str().unwrap_or("").to_owned());
    (code, body, x)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hits_misses_and_what_is_never_stored() {
    let (addr, o) = origin().await;
    let (_gw, c) = start(addr, json!({})).await;
    assert_eq!(
        get(&c, "/fresh", &[]).await,
        (StatusCode::OK, "/fresh v1".into(), "MISS".into())
    );
    assert_eq!(
        get(&c, "/fresh", &[]).await,
        (StatusCode::OK, "/fresh v1".into(), "HIT".into())
    );
    let (_, _, h) = c
        .send("h.test", Method::GET, "/fresh", Bytes::new(), &[])
        .await;
    assert!(h.contains_key("age"));
    let (code, _, _) = c
        .send(
            "h.test",
            Method::GET,
            "/fresh",
            Bytes::new(),
            &[("if-none-match", "\"f\"")],
        )
        .await;
    assert_eq!(code, StatusCode::NOT_MODIFIED);
    let (code, body, h) = c
        .send("h.test", Method::HEAD, "/fresh", Bytes::new(), &[])
        .await;
    assert_eq!(
        (code, body.as_str(), h["x-cache"].to_str().ok()),
        (StatusCode::OK, "", Some("HIT"))
    );
    assert_eq!(o.hits("/fresh"), 1);

    // Requests that bypass, responses that are not stored.
    assert_eq!(get(&c, "/fresh", &[("cookie", "sid=1")]).await.2, "BYPASS");
    assert_eq!(
        get(&c, "/fresh", &[("authorization", "Bearer x")]).await.2,
        "BYPASS"
    );
    assert_eq!(o.hits("/fresh"), 3);
    for p in ["/private", "/cookie", "/none"] {
        get(&c, p, &[]).await;
        assert_eq!(get(&c, p, &[]).await.2, "MISS", "{p}");
        assert_eq!(o.hits(p), 2, "{p}");
    }

    // Variants by Vary.
    assert_eq!(
        get(&c, "/vary", &[("accept-language", "en")]).await.1,
        "en v1"
    );
    assert_eq!(
        get(&c, "/vary", &[("accept-language", "de")]).await.1,
        "de v2"
    );
    assert_eq!(
        get(&c, "/vary", &[("accept-language", "en")]).await,
        (StatusCode::OK, "en v1".into(), "HIT".into())
    );
    assert_eq!(o.hits("/vary"), 2);

    // A header-gated route (a deployment's verify route) has its own entries.
    let (_, body, x) = get(&c, "/fresh", &[("x-verify", "1")]).await;
    assert_eq!((body.as_str(), x.as_str()), ("/fresh v4-verify", "MISS"));
    assert_eq!(get(&c, "/fresh", &[]).await.1, "/fresh v1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_while_revalidate_refreshes_in_the_background() {
    let (addr, o) = origin().await;
    let (_gw, c) = start(addr, json!({})).await;
    assert_eq!(get(&c, "/swr", &[]).await.1, "/swr v1");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let started = std::time::Instant::now();
    assert_eq!(
        get(&c, "/swr", &[]).await,
        (StatusCode::OK, "/swr v1".into(), "STALE".into())
    );
    assert!(started.elapsed() < Duration::from_millis(300));
    for _ in 0..50 {
        if o.hits("/swr") == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        get(&c, "/swr", &[]).await,
        (StatusCode::OK, "/swr v2".into(), "HIT".into())
    );
    assert_eq!(o.hits("/swr"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_if_error_and_revalidation() {
    let (addr, o) = origin().await;
    let (_gw, c) = start(addr, json!({})).await;
    assert_eq!(get(&c, "/sie", &[]).await.1, "/sie v1");
    o.failing.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(
        get(&c, "/sie", &[]).await,
        (StatusCode::OK, "/sie v1".into(), "STALE".into())
    );
    o.failing.store(false, Ordering::SeqCst);
    assert_eq!(
        get(&c, "/sie", &[]).await,
        (StatusCode::OK, "/sie v3".into(), "MISS".into())
    );

    assert_eq!(get(&c, "/revalidate", &[]).await.1, "/revalidate v1");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(
        get(&c, "/revalidate", &[]).await,
        (
            StatusCode::OK,
            "/revalidate v1".into(),
            "REVALIDATED".into()
        )
    );
    assert_eq!(o.conditionals.lock().expect("lock").as_slice(), ["\"r1\""]);
    // The 304 renewed the entry for 60 s.
    assert_eq!(get(&c, "/revalidate", &[]).await.2, "HIT");
    assert_eq!(o.hits("/revalidate"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn added_headers_do_not_push_out_the_pages_own_when_it_is_renewed() {
    let (addr, _) = origin().await;
    let mut doc = cfg(addr, json!({}));
    doc["routes"][0]["middlewares"]["response_headers"] =
        json!({"+Vary": "X-Other", "+Content-Security-Policy": "own", "X-Set": "1"});
    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let ask = async |lang: &str| {
        let sent = [("x-lang", lang)];
        let (code, body, h) = c
            .send("h.test", Method::GET, "/revary", Bytes::new(), &sent)
            .await;
        let all = |n: &str| {
            let v = h.get_all(n).iter().filter_map(|v| v.to_str().ok());
            v.collect::<Vec<_>>().join(", ")
        };
        let (vary, csp) = (all("vary"), all("content-security-policy"));
        (code, body, all("x-cache"), vary, csp, all("x-set"))
    };
    let page = |lang: &str, x: &str| {
        let of = |s: &str| s.to_owned();
        let own = (of("X-Lang, X-Other"), of("app, own"));
        (StatusCode::OK, of(lang), of(x), own.0, own.1, of("1"))
    };
    assert_eq!(ask("de").await, page("de", "MISS"));
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(ask("de").await, page("de", "REVALIDATED"));
    assert_eq!(ask("de").await, page("de", "HIT"));
    assert_eq!(ask("tr").await, page("tr", "MISS"), "not the page in de");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_misses_make_one_upstream_request() {
    let (addr, o) = origin().await;
    let (gw, _) = start(addr, json!({})).await;
    let a = gw.listener_addr("web").await.expect("addr");
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            tokio::spawn(async move {
                let c = HttpClient::new(a);
                get(&c, "/slow", &[]).await
            })
        })
        .collect();
    for t in tasks {
        let (code, body, _) = t.await.expect("task");
        assert_eq!((code, body.as_str()), (StatusCode::OK, "/slow v1"));
    }
    assert_eq!(o.hits("/slow"), 1);
}

/// An upstream whose answers are `len` bytes, the second half of each after
/// `pause`, and may be cached; with the number of requests it got.
async fn halves(len: usize, pause: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("address");
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {
                    count.fetch_add(1, Ordering::SeqCst);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {len}\r\n\r\n"
                    );
                    let half = vec![b'x'; len / 2];
                    if s.write_all(head.as_bytes()).await.is_err()
                        || s.write_all(&half).await.is_err()
                    {
                        return;
                    }
                    tokio::time::sleep(pause).await;
                    if s.write_all(&half).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, hits)
}

/// Those who ask for a page that another request is fetching do not wait
/// for that one's client: one that reads slowly, or not at all, costs one
/// more upstream request. A slow upstream is waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_waits_for_the_client_that_asked_first() {
    use tokio::io::AsyncWriteExt;
    const LEN: usize = 12 * 1024 * 1024;
    for own in [true, false] {
        for (len, pause, most) in [
            (LEN, Duration::ZERO, 3),
            (4096, Duration::from_millis(700), 1),
        ] {
            let (origin, hits) = halves(len, pause).await;
            let gw = Gateway::new(None);
            gw.set_http1_fast(own);
            gw.apply(config(json!({
                "version": 1,
                "cache": {"memory_bytes": 512 * 1024 * 1024, "max_object_bytes": 64 * 1024 * 1024},
                "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
                "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": origin.to_string()}]}],
                "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                            "action": {"type": "forward", "upstream": "u"},
                            "middlewares": {"cache": {}}}]
            })))
            .await
            .expect("valid configuration");
            let addr = gw.listener_addr("web").await.expect("listener");
            // Asks, and reads nothing.
            let mut first = tokio::net::TcpStream::connect(addr).await.expect("connect");
            first
                .write_all(b"GET /page HTTP/1.1\r\nHost: h.test\r\n\r\n")
                .await
                .expect("request");
            tokio::time::sleep(Duration::from_millis(100)).await;
            let started = std::time::Instant::now();
            let mut all = tokio::task::JoinSet::new();
            for _ in 0..12 {
                all.spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
                    let ask = b"GET /page HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n";
                    s.write_all(ask).await.expect("request");
                    let mut got = Vec::new();
                    s.read_to_end(&mut got).await.expect("answer");
                    got.len()
                });
            }
            while let Some(got) = all.join_next().await {
                assert!(
                    got.expect("task") > len,
                    "own loop {own}, {len} bytes: whole"
                );
            }
            let (took, hits) = (started.elapsed(), hits.load(Ordering::SeqCst));
            assert!(
                took < Duration::from_secs(5),
                "own loop {own}, {len}: {took:?}"
            );
            assert!(
                hits <= most,
                "own loop {own}, {len} bytes: {hits} upstream requests"
            );
        }
    }
}

/// A page that is asked for all the time and takes its visitors long to
/// load is stored like any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_page_with_slow_readers_is_stored() {
    let body = 12 << 20;
    let (origin, asked) = halves(body, Duration::ZERO).await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "cache": {"memory_bytes": 512 * 1024 * 1024, "max_object_bytes": 64 * 1024 * 1024},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": origin.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": {"type": "forward", "upstream": "u"},
                    "middlewares": {"cache": {}}}]
    })))
    .await
    .expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    let mut all = tokio::task::JoinSet::new();
    // One more every 300 ms; each takes about 1.5 s.
    for _ in 0..14 {
        all.spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let socket = tokio::net::TcpSocket::new_v4().expect("socket");
            socket.set_recv_buffer_size(64 * 1024).expect("buffer");
            let mut s = socket.connect(addr).await.expect("connect");
            let ask = b"GET /page HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n";
            s.write_all(ask).await.expect("request");
            let (mut got, mut buf) = (Vec::new(), vec![0u8; 64 * 1024]);
            loop {
                let n = s.read(&mut buf).await.expect("answer");
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                tokio::time::sleep(Duration::from_micros(n as u64 / 8)).await;
            }
            let head = String::from_utf8_lossy(&got[..got.len().min(1_000)]).to_lowercase();
            (got.len() >= body, head.contains("x-cache: hit"))
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let mut hits = 0;
    while let Some(one) = all.join_next().await {
        let (whole, hit) = one.expect("client");
        assert!(whole);
        hits += usize::from(hit);
    }
    let asked = asked.load(std::sync::atomic::Ordering::SeqCst);
    assert!(hits >= 4, "{hits} hits, {asked} requests upstream");
}

/// An upstream whose answers say `head` (a status line and headers), take
/// `took` to arrive and are numbered; with the number of requests it got.
async fn slow_pages(
    head: Arc<std::sync::Mutex<&'static str>>,
    took: Duration,
) -> (SocketAddr, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("address");
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (count, head) = (count.clone(), head.clone());
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while s.read(&mut buf).await.is_ok_and(|n| n > 0) {
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                    let head = *head.lock().expect("head");
                    let start = format!("HTTP/1.1 {head}\r\nContent-Length: 4\r\n\r\nno");
                    let _ = s.write_all(start.as_bytes()).await;
                    tokio::time::sleep(took).await;
                    let _ = s.write_all(format!("{n:02}").as_bytes()).await;
                }
            });
        }
    });
    (addr, asked)
}

/// A page that takes longer to arrive than it is fresh is still one request
/// for all who came meanwhile; one that has to be revalidated is one more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_waited_for_a_page_gets_it_even_if_it_is_stale_by_then() {
    for (head, page) in [
        ("200 OK\r\nCache-Control: s-maxage=1", "no01"),
        (
            "200 OK\r\nCache-Control: s-maxage=1, Must-Revalidate",
            "no02",
        ),
    ] {
        let said = Arc::new(std::sync::Mutex::new(head));
        let (origin, asked) = slow_pages(said, Duration::from_millis(1_500)).await;
        let (_gw, c) = start(origin, json!({"stale_while_revalidate_seconds": 0})).await;
        let first = tokio::spawn({
            let c = c.clone();
            async move { get(&c, "/page", &[]).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut all = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let c = c.clone();
            all.spawn(async move { get(&c, "/page", &[]).await });
        }
        while let Some(one) = all.join_next().await {
            let (code, body, _) = one.expect("client");
            assert_eq!((code, body.as_str()), (StatusCode::OK, page), "{head}");
        }
        assert_eq!(first.await.expect("first").1, "no01");
        let asked = asked.load(Ordering::SeqCst);
        assert_eq!(asked, if page == "no01" { 1 } else { 2 }, "{head}");
    }
}

/// Who waited gets the answer it waited for, and not an old page from the
/// disk that is only kept to be revalidated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_waited_does_not_get_an_old_page_from_the_disk() {
    let said = Arc::new(std::sync::Mutex::new("200 OK\r\nCache-Control: s-maxage=1"));
    let (origin, _) = slow_pages(said.clone(), Duration::from_millis(300)).await;
    let dir = std::env::temp_dir().join(format!("ployrix-gw-waited-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut doc = cfg(origin, json!({"stale_while_revalidate_seconds": 0}));
    doc["cache"]["disk"] = json!({"path": dir, "max_bytes": 16 * 1024 * 1024});
    let run = async || {
        let gw = Gateway::new(None);
        gw.apply(config(doc.clone())).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        (gw, c)
    };
    let pages: Vec<_> = (0..8).map(|n| format!("/{n}")).collect();
    let (gw, c) = run().await;
    for page in &pages {
        assert_eq!(get(&c, page, &[]).await.2, "MISS");
    }
    // The writes are asynchronous.
    tokio::time::sleep(Duration::from_millis(500)).await;
    gw.drain(Duration::from_secs(1)).await;
    drop(gw);
    tokio::time::sleep(Duration::from_millis(1_000)).await;

    // The application now says something that is not stored.
    *said.lock().expect("head") = "200 OK\r\nSet-Cookie: a=b\r\nCache-Control: no-store";
    let (_gw, c) = run().await;
    let mut all = tokio::task::JoinSet::new();
    for page in &pages {
        for _ in 0..12 {
            let (c, page) = (c.clone(), page.clone());
            all.spawn(async move { get(&c, &page, &[]).await });
        }
    }
    while let Some(one) = all.join_next().await {
        let (code, body, x) = one.expect("client");
        assert_eq!(code, StatusCode::OK);
        let n: usize = body.trim_start_matches("no").parse().expect("a number");
        assert!(n > pages.len(), "an old page: {body}, {x}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purging_by_tag_host_and_tenant() {
    let (addr, o) = origin().await;
    let (gw, c) = start(addr, json!({})).await;
    get(&c, "/tagged", &[]).await;
    get(&c, "/fresh", &[]).await;
    let (_, _, h) = c
        .send("h.test", Method::GET, "/tagged", Bytes::new(), &[])
        .await;
    assert!(!h.contains_key("x-cache-tags"), "tags stay internal");
    assert_eq!(
        gw.purge_cache("other", &filter(None, None, &[], &["home"])),
        0
    );
    assert_eq!(gw.purge_cache("t", &filter(None, None, &[], &["home"])), 1);
    assert_eq!(get(&c, "/tagged", &[]).await.2, "MISS");
    assert_eq!(get(&c, "/fresh", &[]).await.2, "HIT");
    assert_eq!(
        gw.purge_cache("t", &filter(Some("h.test"), Some("/fr"), &[], &[])),
        1
    );
    assert_eq!(get(&c, "/fresh", &[]).await.2, "MISS");
    assert_eq!(o.hits("/fresh"), 2);
}

/// A purge while a response is being fetched wins: the response (which
/// may be the content the purge was for) is served but not stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_purge_during_a_fetch_drops_the_fill() {
    let (addr, o) = origin().await;
    let (gw, c) = start(addr, json!({})).await;
    let slow = {
        let c = c.clone();
        tokio::spawn(async move { get(&c, "/slow", &[]).await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    gw.purge_cache("t", &filter(None, None, &[], &[]));
    let (code, body, x) = slow.await.expect("task");
    assert_eq!(
        (code, body.as_str(), x.as_str()),
        (StatusCode::OK, "/slow v1", "MISS")
    );
    assert_eq!(get(&c, "/slow", &[]).await.2, "MISS", "not stored");
    assert_eq!(o.hits("/slow"), 2);
    assert_eq!(get(&c, "/slow", &[]).await.2, "HIT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wordpress_preset_bypasses_logged_in_users() {
    let (addr, o) = origin().await;
    let (_gw, c) = start(addr, json!({"preset": "woocommerce"})).await;
    get(&c, "/fresh", &[("cookie", "_ga=1")]).await;
    assert_eq!(get(&c, "/fresh", &[("cookie", "_ga=2")]).await.2, "HIT");
    assert_eq!(
        get(&c, "/fresh", &[("cookie", "wordpress_logged_in_x=1")])
            .await
            .2,
        "BYPASS"
    );
    assert_eq!(get(&c, "/cart/", &[]).await.2, "BYPASS");
    assert_eq!(o.hits("/fresh"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cache_settings_are_validated() {
    let (addr, _) = origin().await;
    let gw = Gateway::new(None);
    let mut no_global = cfg(addr, json!({}));
    no_global.as_object_mut().expect("object").remove("cache");
    assert!(gw.apply(config(no_global)).await.is_err());
    let bad = cfg(
        addr,
        json!({"default_ttl_seconds": 100, "max_ttl_seconds": 10}),
    );
    assert!(gw.apply(config(bad)).await.is_err());
    let bad = cfg(addr, json!({"bypass_cookies": ["a=b"]}));
    assert!(gw.apply(config(bad)).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_disk_tier_answers_after_a_restart() {
    let (addr, o) = origin().await;
    let dir = std::env::temp_dir().join(format!("ployrix-gw-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut doc = cfg(addr, json!({}));
    doc["cache"]["disk"] = json!({"path": dir, "max_bytes": 16 * 1024 * 1024});

    async fn disk_bytes(gw: &Gateway) -> u64 {
        gw.status()
            .await
            .cache
            .and_then(|c| c.disk_bytes)
            .unwrap_or(0)
    }
    async fn until_on_disk(gw: &Gateway) {
        for _ in 0..100 {
            if disk_bytes(gw).await > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("nothing reached the disk tier");
    }

    {
        let gw = Gateway::new(None);
        gw.apply(config(doc.clone())).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        assert_eq!(get(&c, "/fresh", &[]).await.2, "MISS");
        get(&c, "/tagged", &[]).await;
        until_on_disk(&gw).await;
        gw.drain(Duration::from_secs(1)).await;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dir).expect("dir").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    let gw = Gateway::new(None);
    gw.apply(config(doc)).await.expect("apply");
    until_on_disk(&gw).await;
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let (code, body, x) = get(&c, "/fresh", &[]).await;
    assert_eq!(
        (code, body.as_str(), x.as_str()),
        (StatusCode::OK, "/fresh v1", "HIT")
    );
    assert_eq!(o.hits("/fresh"), 1);
    // Tags survive the restart, and a purge reaches the disk.
    assert_eq!(gw.purge_cache("t", &filter(None, None, &[], &["home"])), 1);
    assert_eq!(get(&c, "/tagged", &[]).await.2, "MISS");
    assert_eq!(o.hits("/tagged"), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An application that compresses by itself, behind a cache.
#[cfg(feature = "compression")]
mod coded_by_the_application {
    use super::*;

    const CHROME: &str = "gzip, deflate, br, zstd";
    const SAFARI: &str = "gzip, deflate, br";

    /// The coding a client got, and whether from the cache.
    async fn coded(c: &HttpClient, path: &str, accept: &str) -> (String, String) {
        let sent = [("accept-encoding", accept)];
        let sent = if accept.is_empty() { &[][..] } else { &sent };
        let (code, _, h) = c.send_bytes("h.test", path, sent).await;
        assert_eq!(code, StatusCode::OK);
        let of = |name| h.get(name).map_or("", |v| v.to_str().expect("text"));
        let coding = of("content-encoding").to_owned();
        let taken = coding.is_empty() || accept.split(',').any(|c| c.trim() == coding);
        assert!(taken, "{accept:?} was sent {coding}");
        (coding, of("x-cache").to_owned())
    }

    fn got(coding: &str, from: &str) -> (String, String) {
        (coding.to_owned(), from.to_owned())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nobody_gets_a_coding_they_do_not_take() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({})).await;
        for (accept, first) in [(CHROME, "zstd"), (SAFARI, "br"), ("gzip", "gzip"), ("", "")] {
            assert_eq!(coded(&c, "/coded", accept).await, got(first, "MISS"));
        }
        assert_eq!(o.hits("/coded"), 4);
        // Others with the same choice share what is there.
        for (accept, first) in [
            ("br, zstd, gzip", "zstd"),
            ("br,gzip;q=0.5", "br"),
            ("gzip, compress", "gzip"),
            ("identity", ""),
        ] {
            assert_eq!(coded(&c, "/coded", accept).await, got(first, "HIT"));
        }
        assert_eq!(o.hits("/coded"), 4);
        // One that takes something else, then one that does not.
        assert_eq!(coded(&c, "/coded", "deflate").await, got("", "HIT"));
        gw_purge(&_gw);
        assert_eq!(coded(&c, "/coded", "deflate").await, got("deflate", "MISS"));
        assert_eq!(coded(&c, "/coded", "").await.0, "");
        assert_eq!(coded(&c, "/coded", "").await.0, "");
    }

    /// One list after another, in between the visits of everybody else.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_client_with_many_lists_pushes_nobody_out() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({})).await;
        let mut missed = 0;
        for _ in 0..20 {
            for (accept, coding) in [(CHROME, "zstd"), (SAFARI, "br"), ("gzip", "gzip"), ("", "")] {
                let (got, from) = coded(&c, "/coded", accept).await;
                assert_eq!(got, coding);
                missed += usize::from(from != "HIT");
            }
            for accept in ["br", "zstd", "br, zstd", "gzip, zstd", "deflate", "x, gzip"] {
                coded(&c, "/coded", accept).await;
            }
        }
        assert!(missed <= 4, "{missed} of 80");
        assert!(o.hits("/coded") <= 8, "{}", o.hits("/coded"));
    }

    fn gw_purge(gw: &Gateway) {
        gw.purge_cache("t", &filter(None, None, &[], &["coded"]));
    }

    /// The gateway fetches the next one with the choice of those who will
    /// get it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refresh_asks_for_the_same_codings() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({})).await;
        for (accept, coding) in [(SAFARI, "br"), ("gzip", "gzip"), ("", "")] {
            assert_eq!(coded(&c, "/coded-short", accept).await, got(coding, "MISS"));
        }
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        // (One refresh of a page at a time.)
        for (n, (accept, coding)) in [(SAFARI, "br"), ("gzip", "gzip"), ("", "")]
            .into_iter()
            .enumerate()
        {
            let from = coded(&c, "/coded-short", accept).await;
            assert_eq!(from, got(coding, "STALE"));
            let done = || o.hits("/coded-short") == 4 + n;
            assert!(eventually(Duration::from_secs(5), done).await, "{accept}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            let from = coded(&c, "/coded-short", accept).await;
            assert_eq!(from, got(coding, "HIT"));
        }
        let asked = o.asked_codings.lock().expect("lock").clone();
        assert_eq!(asked[..3], asked[3..]);
    }

    /// The gateway fetches purged pages without a visitor: with the codings
    /// of those who had them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_page_fetched_after_a_purge_is_for_those_who_had_it() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({"soft_purge": true})).await;
        for (accept, coding) in [(SAFARI, "br"), ("gzip", "gzip")] {
            assert_eq!(coded(&c, "/coded", accept).await, got(coding, "MISS"));
        }
        let purge = [("x-purge", "coded")];
        c.send_bytes("h.test", "/nostore", &purge).await;
        assert!(eventually(Duration::from_secs(5), || o.hits("/coded") > 2).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        for (accept, coding) in [(SAFARI, "br"), ("gzip", "gzip"), ("", ""), (CHROME, "zstd")] {
            assert_eq!(coded(&c, "/coded", accept).await.0, coding);
        }
    }

    /// What an earlier process left on the disk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_disk_tier_goes_by_the_client_too() {
        let (addr, o) = origin().await;
        let dir = std::env::temp_dir().join(format!("ployrix-gw-coded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut doc = cfg(addr, json!({}));
        doc["cache"]["disk"] = json!({"path": dir, "max_bytes": 16 * 1024 * 1024});
        let started = async |doc: &serde_json::Value| {
            let gw = Gateway::new(None);
            gw.apply(config(doc.clone())).await.expect("apply");
            let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
            (gw, c)
        };
        let on_disk = async |gw: &Gateway| {
            for _ in 0..250 {
                let cache = gw.status().await.cache.expect("cache");
                if cache.disk_bytes.unwrap_or(0) > 0 {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("nothing on the disk");
        };
        let (gw, c) = started(&doc).await;
        assert_eq!(coded(&c, "/coded", "deflate").await, got("deflate", "MISS"));
        on_disk(&gw).await;
        gw.drain(Duration::from_secs(1)).await;

        // Another process: the same list, and one that only looks the same.
        let (gw, c) = started(&doc).await;
        on_disk(&gw).await;
        assert_eq!(coded(&c, "/coded", "").await, got("", "MISS"));
        assert_eq!(o.hits("/coded"), 2);
        gw.drain(Duration::from_secs(1)).await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ignored_query_parameters_share_an_entry_and_reach_the_upstream() {
    let (addr, o) = origin().await;
    let (_gw, c) = start(addr, json!({"ignore_query": ["utm_*", "fbclid"]})).await;
    // A request that has parameters left out is answered, never stored.
    assert_eq!(get(&c, "/fresh?id=1&utm_source=a", &[]).await.2, "MISS");
    assert_eq!(get(&c, "/fresh?id=1", &[]).await.2, "MISS");
    assert_eq!(
        get(&c, "/fresh?utm_medium=b&id=1&fbclid=z", &[]).await.2,
        "HIT"
    );
    assert_eq!(get(&c, "/fresh?id=1&utm_source=a", &[]).await.2, "HIT");
    assert_eq!(get(&c, "/fresh?id=2", &[]).await.2, "MISS");
    assert_eq!(get(&c, "/fresh?id=2&utm_source=a", &[]).await.2, "HIT");
    assert_eq!(get(&c, "/fresh", &[]).await.2, "MISS");
    assert_eq!(
        get(&c, "/fresh?utm_source=a", &[]).await.2,
        "HIT",
        "no '?' once all are dropped"
    );
    assert_eq!(o.hits("/fresh"), 4);
    // The upstream got the query as sent.
    assert_eq!(
        o.queries.lock().expect("lock").as_slice(),
        ["id=1&utm_source=a", "id=1", "id=2"]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mobile_and_desktop_entries_stay_apart() {
    let (addr, o) = origin().await;
    let (_gw, c) = start(addr, json!({"vary_device": true})).await;
    let mobile = [(
        "user-agent",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile/15E148",
    )];
    let desktop = [(
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0",
    )];
    let (_, m1, x) = get(&c, "/fresh", &mobile).await;
    assert_eq!(x, "MISS");
    let (_, d1, x) = get(&c, "/fresh", &desktop).await;
    assert_eq!(x, "MISS");
    assert_ne!(m1, d1, "two fetches");
    assert_eq!(
        get(&c, "/fresh", &mobile).await,
        (StatusCode::OK, m1, "HIT".into())
    );
    assert_eq!(
        get(&c, "/fresh", &desktop).await,
        (StatusCode::OK, d1, "HIT".into())
    );
    assert_eq!(
        get(&c, "/fresh", &[]).await.2,
        "HIT",
        "no User-Agent is desktop"
    );
    assert_eq!(o.hits("/fresh"), 2);
    let (_, _, h) = c
        .send("h.test", Method::GET, "/fresh", Bytes::new(), &mobile)
        .await;
    assert!(!h.contains_key("vary"), "the response keeps its headers");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_alias_tag_header_names_tags_and_is_not_sent() {
    let (addr, _) = origin().await;
    let (gw, c) = start(addr, json!({})).await;
    for expect in ["MISS", "HIT"] {
        let (_, _, h) = c
            .send("h.test", Method::GET, "/aliased", Bytes::new(), &[])
            .await;
        assert_eq!(h["x-cache"], expect);
        assert!(!h.contains_key("x-ployrix-cache-tags"), "{expect}");
        assert!(!h.contains_key("x-cache-tags"), "{expect}");
    }
    assert_eq!(
        gw.purge_cache("t", &filter(None, None, &[], &["alias-tag"])),
        1
    );
    assert_eq!(get(&c, "/aliased", &[]).await.2, "MISS");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purging_by_url_and_the_counters_per_host() {
    let (addr, o) = origin().await;
    let (gw, c) = start(addr, json!({})).await;
    for p in ["/fresh?a=1", "/fresh?a=2", "/fresh", "/swr"] {
        assert_eq!(get(&c, p, &[]).await.2, "MISS", "{p}");
    }
    assert_eq!(get(&c, "/fresh?a=1", &[]).await.2, "HIT");
    get(&c, "/fresh", &[("cookie", "sid=1")]).await;
    // One exact URL.
    assert_eq!(
        gw.purge_cache("t", &filter(Some("h.test"), None, &["/fresh?a=1"], &[])),
        1
    );
    assert_eq!(get(&c, "/fresh?a=2", &[]).await.2, "HIT");
    assert_eq!(get(&c, "/fresh?a=1", &[]).await.2, "MISS");
    // A path and all its query variants, and only that path.
    assert_eq!(
        gw.purge_cache("t", &filter(Some("h.test"), None, &["/fresh"], &[])),
        3
    );
    assert_eq!(get(&c, "/swr", &[]).await.2, "HIT");
    assert_eq!(get(&c, "/fresh?a=2", &[]).await.2, "MISS");
    assert_eq!(o.hits("/swr"), 1);

    let hosts = gw.status().await.cache.expect("cache").hosts;
    assert_eq!(hosts.len(), 1);
    let h = &hosts[0];
    assert_eq!((h.tenant.as_str(), h.host.as_str()), ("t", "h.test"));
    assert_eq!(
        (h.hit, h.miss, h.bypass, h.stale, h.revalidated),
        (3, 6, 1, 0, 0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admin_api_lists_the_cached_paths_of_a_tenants_host() {
    use ployrix_gateway::admin::{self, AdminToken};
    let (addr, o) = origin().await;
    let (gw, c) = start(addr, json!({"preset": "woocommerce", "private": true})).await;
    for p in ["/fresh?token=secret", "/fresh?x=2", "/swr"] {
        assert_eq!(get(&c, p, &[]).await.2, "MISS", "{p}");
    }
    // A logged-in visitor's page goes to the private tier.
    o.private_mode.store(true, Ordering::SeqCst);
    let (code, _, x) = get(
        &c,
        "/alice-only",
        &[("cookie", "wordpress_logged_in_u=alice")],
    )
    .await;
    assert_eq!((code, x.as_str()), (StatusCode::OK, "MISS"));
    assert_eq!(
        get(
            &c,
            "/alice-only",
            &[("cookie", "wordpress_logged_in_u=alice")]
        )
        .await
        .2,
        "HIT-PRIVATE"
    );

    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let admin_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("token")),
    ));
    let a = HttpClient::new(admin_addr);
    let auth = format!("Bearer {secret}");
    let auth = [("authorization", auth.as_str())];
    let list = |q: &'static str| {
        let a = a.clone();
        let auth = auth.to_vec();
        async move {
            let (code, body, _) = a.send("admin", Method::GET, q, Bytes::new(), &auth).await;
            (code, body)
        }
    };

    let (code, _, _) = a.get("admin", "/cache/paths?tenant=t&host=h.test").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, body) = list("/cache/paths?tenant=t&host=H.test").await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("json");
    let mut paths: Vec<&str> = v["paths"]
        .as_array()
        .expect("paths")
        .iter()
        .filter_map(|p| p.as_str())
        .collect();
    // Newest first, one entry per path, no query, no private page.
    assert_eq!(paths.first(), Some(&"/swr"), "{body}");
    paths.sort_unstable();
    assert_eq!(paths, ["/fresh", "/swr"], "{body}");
    assert!(
        !body.contains("secret") && !body.contains("alice"),
        "{body}"
    );

    let (_, body) = list("/cache/paths?tenant=t&host=h.test&prefix=/f&limit=1").await;
    assert_eq!(body, "{\"paths\":[\"/fresh\"]}");
    let (_, body) = list("/cache/paths?tenant=t&host=h.test&prefix=%2Fs").await;
    assert_eq!(body, "{\"paths\":[\"/swr\"]}");
    // Another tenant or host sees nothing of it.
    for q in [
        "/cache/paths?tenant=other&host=h.test",
        "/cache/paths?tenant=t&host=other.test",
    ] {
        assert_eq!(
            list(q).await,
            (StatusCode::OK, "{\"paths\":[]}".into()),
            "{q}"
        );
    }
    for bad in [
        "/cache/paths?host=h.test",
        "/cache/paths?tenant=t",
        "/cache/paths?tenant=t&host=h.test&prefix=x",
        "/cache/paths?tenant=t&host=h.test&limit=0",
        "/cache/paths?tenant=t&host=h.test&limit=101",
        "/cache/paths?tenant=t&host=h.test&limit=x",
        "/cache/paths?tenant=t&host=h.test&other=1",
        "/cache/paths?tenant=t&tenant=u&host=h.test",
        "/cache/paths?tenant=t&host=h.test&prefix=%FF",
    ] {
        assert_eq!(list(bad).await.0, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    let (code, _, _) = a
        .send(
            "admin",
            Method::POST,
            "/cache/paths?tenant=t&host=h.test",
            Bytes::new(),
            &auth,
        )
        .await;
    assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_admin_api_purges_by_url_and_reports_the_counters() {
    use ployrix_gateway::admin::{self, AdminToken};
    let (addr, _) = origin().await;
    let (gw, c) = start(addr, json!({})).await;
    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let admin_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("token")),
    ));
    let a = HttpClient::new(admin_addr);
    let auth = format!("Bearer {secret}");
    let auth = [("authorization", auth.as_str())];
    get(&c, "/fresh?x=1", &[]).await;
    get(&c, "/fresh?x=1", &[]).await;

    let (code, _, _) = a.get("admin", "/cache/stats").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, body, _) = a
        .send(
            "admin",
            Method::GET,
            "/cache/stats?tenant=t&host=H.test",
            Bytes::new(),
            &auth,
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(
        v["hosts"],
        json!([{"tenant": "t", "host": "h.test", "hit": 1, "private_hit": 0, "stale": 0, "revalidated": 0, "miss": 1, "bypass": 0, "warmed": 0}])
    );
    let (_, body, _) = a
        .send(
            "admin",
            Method::GET,
            "/cache/stats?tenant=nobody",
            Bytes::new(),
            &auth,
        )
        .await;
    assert_eq!(body, "{\"hosts\":[]}");
    for bad in [
        "/cache/stats?x=1",
        "/cache/stats?host=a&host=b",
        "/cache/stats?tenant=",
    ] {
        let (code, _, _) = a.send("admin", Method::GET, bad, Bytes::new(), &auth).await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }

    let purge = |body: serde_json::Value| {
        let a = a.clone();
        let auth = auth.map(|(k, v)| (k, v.to_owned()));
        async move {
            let hdr: Vec<(&str, &str)> = auth.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let (code, body, _) = a
                .send(
                    "admin",
                    Method::POST,
                    "/cache/purge",
                    Bytes::from(body.to_string()),
                    &hdr,
                )
                .await;
            (code, body)
        }
    };
    for bad in [
        json!({"tenant": "t", "urls": ["/fresh"]}),
        json!({"tenant": "t", "host": "h.test", "urls": ["fresh"]}),
        json!({"tenant": "t", "host": "h.test", "urls": ["/a b"]}),
        json!({"tenant": "t", "host": "h.test", "urls": ["/a\u{1}"]}),
        json!({"tenant": "t", "host": "h.test", "urls": [format!("/{}", "a".repeat(2048))]}),
        json!({"tenant": "t", "host": "h.test", "urls": vec!["/a"; 257]}),
    ] {
        let (code, body) = purge(bad.clone()).await;
        assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY, "{bad} {body}");
    }
    let (code, body) = purge(json!({"tenant": "t", "host": "h.test", "urls": ["/fresh"]})).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "{\"purged\":1}"));
    assert_eq!(get(&c, "/fresh?x=1", &[]).await.2, "MISS");
}

mod no_leak {
    use super::*;

    const WP_COOKIES: [&str; 11] = [
        "wordpress_logged_in_x=1",
        "wordpress_sec_x=1",
        "wp-postpass_x=1",
        "comment_author_x=1",
        "woocommerce_items_in_cart=1",
        "wp_woocommerce_session_x=1",
        "woocommerce_cart_hash=1",
        // The names PHP reads as `wordpress_logged_in_x`.
        "wordpress%5Flogged_in_x=1",
        "wordpress.logged_in_x=1",
        "wordpress%2Elogged_in_x=1",
        "wordpress+logged_in_x=1",
    ];

    async fn shop() -> (Arc<Origin>, Arc<Gateway>, HttpClient) {
        let (addr, o) = origin().await;
        o.cacheable.store(true, Ordering::SeqCst);
        let (gw, c) = start(addr, json!({"preset": "woocommerce"})).await;
        (o, gw, c)
    }

    /// Bodies carry a per-request counter: seeing another request's body is
    /// seeing its secret.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn set_cookie_private_and_no_store_responses_are_never_shared() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({})).await;
        for p in ["/cookie", "/private", "/nostore"] {
            let (_, a, xa) = get(&c, p, &[]).await;
            let (_, b, xb) = get(&c, p, &[]).await;
            assert_eq!((xa.as_str(), xb.as_str()), ("MISS", "MISS"), "{p}");
            assert_ne!(a, b, "{p}: another visitor's response");
            assert_eq!(o.hits(p), 2, "{p}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn requests_with_a_session_cookie_neither_read_nor_fill() {
        let (o, _gw, c) = shop().await;
        for (i, cookie) in WP_COOKIES.iter().enumerate() {
            let p = format!("/page{i}");
            let (_, own, x) = get(&c, &p, &[("cookie", cookie)]).await;
            assert_eq!(x, "BYPASS", "{cookie}");
            // It did not fill: the next visitor fetches and fills.
            let (_, other, x) = get(&c, &p, &[]).await;
            assert_eq!(x, "MISS", "{cookie}");
            assert_ne!(own, other, "{cookie}");
            assert_eq!(
                get(&c, &p, &[]).await,
                (StatusCode::OK, other.clone(), "HIT".into())
            );
            // It does not read what is stored either.
            let (_, again, x) = get(&c, &p, &[("cookie", cookie)]).await;
            assert_eq!(x, "BYPASS", "{cookie}");
            assert_ne!(again, other, "{cookie}");
            assert_eq!(o.hits(&p), 3, "{cookie}");
        }
        // Cookies the preset does not know do not bypass.
        let (_, a, _) = get(&c, "/plain", &[("cookie", "_ga=1; theme=dark")]).await;
        assert_eq!(
            get(&c, "/plain", &[("cookie", "_ga=2")]).await,
            (StatusCode::OK, a, "HIT".into())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bypassed_paths_methods_and_credentials_are_never_cached() {
        let (o, _gw, c) = shop().await;
        for p in [
            "/wp-admin/",
            "/wp-admin//",
            "/wp-login.php",
            "/wp-json/",
            "/cart/",
            "/checkout/",
            "/my-account/",
            "/?s=shoes",
        ] {
            let (_, a, xa) = get(&c, p, &[]).await;
            let (_, b, xb) = get(&c, p, &[]).await;
            assert_eq!((xa.as_str(), xb.as_str()), ("BYPASS", "BYPASS"), "{p}");
            assert_ne!(a, b, "{p}");
        }
        assert_eq!(o.hits("/wp-admin/"), 2);
        // An encoded spelling of a bypassed path is refused before any
        // cache or origin sees it.
        assert_eq!(get(&c, "/%77p-admin", &[]).await.0, StatusCode::BAD_REQUEST);
        assert_eq!(o.hits("/%77p-admin"), 0);
        // POST, and Authorization, whatever is stored for the URL.
        let (_, stored, _) = get(&c, "/doc", &[]).await;
        for _ in 0..2 {
            let (code, body, h) = c
                .send(
                    "h.test",
                    Method::POST,
                    "/doc",
                    Bytes::from_static(b"x"),
                    &[],
                )
                .await;
            assert_eq!(code, StatusCode::OK);
            assert_ne!(body, stored, "a POST is not answered from the cache");
            assert_eq!(h["x-cache"], "BYPASS");
            let (_, body, x) = get(&c, "/doc", &[("authorization", "Bearer t")]).await;
            assert_eq!(x, "BYPASS");
            assert_ne!(body, stored, "credentials are not answered from the cache");
        }
        assert_eq!(
            get(&c, "/doc", &[]).await.1,
            stored,
            "and filled nothing over it"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ignoring_query_parameters_never_merges_other_parameters() {
        let (addr, o) = origin().await;
        o.cacheable.store(true, Ordering::SeqCst);
        let (_gw, c) = start(addr, json!({"preset": "wordpress"})).await;
        let mut bodies = std::collections::HashSet::new();
        for q in [
            "/p?id=1&utm_source=a",
            "/p?id=2&utm_source=a",
            "/p?id=1&other=1&utm_source=a",
            "/p?id=1&gclid=1&_ga=2&other=2",
            "/p?other=1&id=1",
            "/p?ID=1",
            "/p",
        ] {
            let (_, b, x) = get(&c, q, &[]).await;
            assert_eq!(x, "MISS", "{q}");
            assert!(bodies.insert(b), "{q}: a response meant for another query");
        }
        // The same parameters, whatever the tracking ones, are one entry.
        assert_eq!(
            get(&c, "/p?utm_campaign=x&other=1&id=1&fbclid=1", &[])
                .await
                .2,
            "HIT"
        );
        // A bypass query name is judged on the request as sent.
        assert_eq!(get(&c, "/p?s=x&utm_source=a", &[]).await.2, "BYPASS");
        assert_eq!(o.hits("/p"), 8);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn desktop_and_mobile_entries_never_cross() {
        let (addr, o) = origin().await;
        o.cacheable.store(true, Ordering::SeqCst);
        let (_gw, c) = start(addr, json!({"vary_device": true})).await;
        let ua = |v| [("user-agent", v)];
        let phone = "Mozilla/5.0 (Linux; Android 14) Mobile";
        let pc = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
        let (_, m, _) = get(&c, "/home", &ua(phone)).await;
        let (_, d, x) = get(&c, "/home", &ua(pc)).await;
        assert_eq!(x, "MISS");
        assert_ne!(m, d);
        for _ in 0..3 {
            assert_eq!(get(&c, "/home", &ua(phone)).await.1, m);
            assert_eq!(get(&c, "/home", &ua(pc)).await.1, d);
        }
        assert_eq!(o.hits("/home"), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn purges_by_url_tag_and_all_make_the_next_request_a_miss() {
        let (addr, o) = origin().await;
        let (gw, c) = start(addr, json!({})).await;
        let miss_after = |purge: ployrix_gateway::cache::PurgeFilter| {
            let (gw, c) = (gw.clone(), c.clone());
            async move {
                for p in ["/tagged", "/fresh?x=1"] {
                    get(&c, p, &[]).await;
                    assert_eq!(get(&c, p, &[]).await.2, "HIT", "{p}");
                }
                assert!(gw.purge_cache("t", &purge) >= 1);
            }
        };
        miss_after(filter(Some("h.test"), None, &["/fresh"], &[])).await;
        assert_eq!(get(&c, "/fresh?x=1", &[]).await.2, "MISS");
        assert_eq!(get(&c, "/tagged", &[]).await.2, "HIT", "only the URL went");
        miss_after(filter(None, None, &[], &["home"])).await;
        assert_eq!(get(&c, "/tagged", &[]).await.2, "MISS");
        assert_eq!(get(&c, "/fresh?x=1", &[]).await.2, "HIT");
        miss_after(filter(None, None, &[], &[])).await;
        assert_eq!(get(&c, "/tagged", &[]).await.2, "MISS");
        assert_eq!(get(&c, "/fresh?x=1", &[]).await.2, "MISS");
        assert_eq!(o.hits("/fresh"), 3);
    }

    /// A fill that began before the purge is served but not stored, for
    /// each kind of purge.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fill_racing_a_purge_is_dropped() {
        for (n, purge) in [
            filter(Some("h.test"), None, &["/slow"], &[]),
            filter(Some("h.test"), None, &["/slow?x=1"], &[]),
            filter(None, None, &[], &[]),
            filter(Some("h.test"), Some("/sl"), &[], &[]),
        ]
        .into_iter()
        .enumerate()
        {
            let (addr, o) = origin().await;
            let (gw, c) = start(addr, json!({})).await;
            let slow = {
                let c = c.clone();
                tokio::spawn(async move { get(&c, "/slow?x=1", &[]).await })
            };
            tokio::time::sleep(Duration::from_millis(150)).await;
            gw.purge_cache("t", &purge);
            let (code, body, x) = slow.await.expect("task");
            assert_eq!(
                (code, body.as_str(), x.as_str()),
                (StatusCode::OK, "/slow v1", "MISS"),
                "{n}"
            );
            assert_eq!(get(&c, "/slow?x=1", &[]).await.2, "MISS", "{n}: not stored");
            assert_eq!(o.hits("/slow"), 2, "{n}");
        }
    }
}

#[cfg(feature = "compression")]
mod compression {
    use super::*;
    use std::io::Read;

    async fn start_compressing(addr: SocketAddr) -> (Arc<Gateway>, HttpClient) {
        let mut doc = cfg(addr, json!({}));
        for r in doc["routes"].as_array_mut().expect("routes") {
            r["middlewares"]["compress"] = json!(true);
        }
        let gw = Gateway::new(None);
        gw.apply(config(doc)).await.expect("apply");
        let a = gw.listener_addr("web").await.expect("addr");
        (gw, HttpClient::new(a))
    }

    async fn memory(gw: &Gateway) -> u64 {
        gw.status().await.cache.expect("cache").memory_bytes
    }

    fn gunzip(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(b)
            .read_to_end(&mut out)
            .expect("gzip");
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_identity_body_is_stored_and_encoded_per_client() {
        let (addr, o) = origin().await;
        let (gw, c) = start_compressing(addr).await;
        let gz = [("accept-encoding", "gzip")];
        // The client that causes the fill gets its response compressed.
        let (code, body, h) = c.send_bytes("h.test", "/big", &gz).await;
        assert_eq!(
            (code, h["x-cache"].to_str().unwrap_or("")),
            (StatusCode::OK, "MISS")
        );
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(gunzip(&body), big());
        assert!(
            !o.saw_encoding.load(Ordering::SeqCst),
            "the upstream is asked for identity"
        );
        // Identity clients get the stored body, from the one entry.
        let (_, body, h) = c.send_bytes("h.test", "/big", &[]).await;
        assert_eq!(h["x-cache"], "HIT");
        assert!(!h.contains_key("content-encoding"));
        assert_eq!(body, big());
        assert!(
            h["vary"]
                .to_str()
                .expect("vary")
                .contains("accept-encoding")
        );
        let before = memory(&gw).await;
        // Encoded once, counted, and served as a hit.
        let (_, body, h) = c.send_bytes("h.test", "/big", &gz).await;
        assert_eq!(h["x-cache"], "HIT");
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(h["content-length"], body.len().to_string().as_str());
        assert_eq!(h["etag"], "W/\"b1\"");
        assert!(!h.contains_key("accept-ranges"));
        assert_eq!(gunzip(&body), big());
        let after = memory(&gw).await;
        assert_eq!(after, before + body.len() as u64);
        let (_, again, _) = c.send_bytes("h.test", "/big", &gz).await;
        assert_eq!(again, body);
        assert_eq!(memory(&gw).await, after, "memoized");
        assert_eq!(o.hits("/big"), 1);
        // Conditional requests keep working for the strong and the weak form.
        for inm in ["\"b1\"", "W/\"b1\""] {
            let (code, _, _) = c
                .send(
                    "h.test",
                    Method::GET,
                    "/big",
                    Bytes::new(),
                    &[("accept-encoding", "gzip"), ("if-none-match", inm)],
                )
                .await;
            assert_eq!(code, StatusCode::NOT_MODIFIED, "{inm}");
        }
        // Everything goes with the purge.
        gw.purge_cache("t", &filter(None, None, &[], &[]));
        assert_eq!(memory(&gw).await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_upstream_that_encodes_anyway_is_passed_on_not_stored() {
        let (addr, o) = origin().await;
        let (_gw, c) = start_compressing(addr).await;
        for _ in 0..2 {
            let (_, body, h) = c
                .send_bytes("h.test", "/gz", &[("accept-encoding", "gzip")])
                .await;
            assert_eq!(h["x-cache"], "MISS");
            assert_eq!(h["content-encoding"], "gzip");
            assert_eq!(body, b"not really gzip");
        }
        assert_eq!(o.hits("/gz"), 2);
    }

    #[cfg(feature = "zstd")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zstd_clients_get_their_own_encoding_of_the_same_entry() {
        let (addr, o) = origin().await;
        let (_gw, c) = start_compressing(addr).await;
        let (_, plain, _) = c.send_bytes("h.test", "/big", &[]).await;
        assert_eq!(plain, big());
        for expect in ["HIT", "HIT"] {
            let (_, body, h) = c
                .send_bytes("h.test", "/big", &[("accept-encoding", "gzip, zstd")])
                .await;
            assert_eq!(h["x-cache"], expect);
            assert_eq!(h["content-encoding"], "zstd");
            assert_eq!(zstd::decode_all(&body[..]).expect("zstd"), big());
        }
        let (_, body, h) = c
            .send_bytes("h.test", "/big", &[("accept-encoding", "gzip")])
            .await;
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(gunzip(&body), big());
        assert_eq!(o.hits("/big"), 1);
    }
}

mod upstream_purge {
    use super::*;

    /// Route `a` (tenant t) answers `h.test` and `o.test`, `b` (tenant t)
    /// `b.test`, `c` (tenant t2) `c.test`; `n.test` has no cache.
    async fn setup() -> (Arc<Origin>, Arc<Gateway>, HttpClient) {
        let (addr, o) = origin().await;
        let cache = json!({});
        let route = |id: &str, tenant: &str, up: &str, host: &str, caching: bool| {
            let mut r = json!({"id": id, "tenant": tenant, "listeners": ["web"],
                "hosts": [host], "action": {"type": "forward", "upstream": up}});
            if caching {
                r["middlewares"] = json!({"cache": cache.clone()});
            }
            r
        };
        let mut a = route("a", "t", "u", "h.test", true);
        a["hosts"] = json!(["h.test", "o.test"]);
        let doc = json!({
            "version": 1,
            "cache": {"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024},
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [
                {"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]},
                {"id": "u2", "tenant": "t2", "targets": [{"address": addr.to_string()}]}
            ],
            "routes": [
                a,
                route("b", "t", "u", "b.test", true),
                route("c", "t2", "u2", "c.test", true),
                route("d", "t", "u", "n.test", false),
            ]
        });
        let gw = Gateway::new(None);
        gw.apply(config(doc)).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        (o, gw, c)
    }

    async fn at(c: &HttpClient, host: &str, path: &str) -> String {
        let (code, _, h) = c.send(host, Method::GET, path, Bytes::new(), &[]).await;
        assert_eq!(code, StatusCode::OK);
        h.get("x-cache")
            .map_or("-".into(), |v| v.to_str().unwrap_or("").to_owned())
    }

    /// Fills the entries (each a MISS, then a HIT).
    async fn seed(c: &HttpClient, paths: &[&str]) {
        for host in ["h.test", "o.test", "b.test", "c.test"] {
            for p in paths {
                assert_eq!(at(c, host, p).await, "MISS", "{host}{p}");
                assert_eq!(at(c, host, p).await, "HIT", "{host}{p}");
            }
        }
    }

    /// A POST (or any request) whose answer asks for a purge.
    async fn purging(
        c: &HttpClient,
        method: Method,
        host: &str,
        path: &str,
        what: &str,
    ) -> http::HeaderMap {
        let (code, _, h) = c
            .send(host, method, path, Bytes::new(), &[("x-purge", what)])
            .await;
        assert_eq!(code, StatusCode::OK);
        assert!(
            !h.contains_key("x-ployrix-cache-purge"),
            "never sent on: {what}"
        );
        h
    }

    async fn state(c: &HttpClient, path: &str) -> [String; 4] {
        [
            at(c, "h.test", path).await,
            at(c, "o.test", path).await,
            at(c, "b.test", path).await,
            at(c, "c.test", path).await,
        ]
    }

    /// A route purging in a loop does not make another route's fills fail.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn purging_in_a_loop_does_not_drop_another_routes_fills() {
        let (_o, _gw, c) = setup().await;
        let slow = {
            let c = c.clone();
            tokio::spawn(async move { at(&c, "b.test", "/slow").await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..30 {
            c.send(
                "h.test",
                Method::GET,
                "/x",
                Bytes::new(),
                &[("x-purge", "*")],
            )
            .await;
        }
        assert_eq!(slow.await.expect("task"), "MISS");
        assert_eq!(at(&c, "b.test", "/slow").await, "HIT", "the fill was kept");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tag_purges_this_route_and_host_only() {
        let (_o, _gw, c) = setup().await;
        seed(&c, &["/tagged", "/fresh"]).await;
        purging(&c, Method::POST, "h.test", "/save", "post-1").await;
        // Same route and host: gone. Same route, other host; another
        // route; another tenant: untouched.
        assert_eq!(state(&c, "/tagged").await, ["MISS", "HIT", "HIT", "HIT"]);
        assert_eq!(
            state(&c, "/fresh").await,
            ["HIT", "HIT", "HIT", "HIT"],
            "untagged"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn everything_means_this_routes_host() {
        let (_o, _gw, c) = setup().await;
        seed(&c, &["/tagged", "/fresh"]).await;
        purging(&c, Method::POST, "o.test", "/save", "*").await;
        for p in ["/tagged", "/fresh"] {
            assert_eq!(state(&c, p).await, ["HIT", "MISS", "HIT", "HIT"], "{p}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn urls_purge_a_path_with_its_variants_or_one_exact_query() {
        let (_o, _gw, c) = setup().await;
        seed(&c, &["/fresh?q=1", "/fresh?q=2", "/fresh", "/swr"]).await;
        purging(&c, Method::POST, "h.test", "/save", "/fresh?q=1").await;
        assert_eq!(state(&c, "/fresh?q=1").await, ["MISS", "HIT", "HIT", "HIT"]);
        assert_eq!(state(&c, "/fresh?q=2").await, ["HIT", "HIT", "HIT", "HIT"]);
        purging(
            &c,
            Method::POST,
            "h.test",
            "/save",
            "/fresh, nothing-matches",
        )
        .await;
        for p in ["/fresh?q=2", "/fresh"] {
            assert_eq!(state(&c, p).await, ["MISS", "HIT", "HIT", "HIT"], "{p}");
        }
        assert_eq!(state(&c, "/swr").await, ["HIT", "HIT", "HIT", "HIT"]);
        // Urls and tags together.
        purging(&c, Method::POST, "h.test", "/save", "/swr,home").await;
        assert_eq!(state(&c, "/swr").await, ["MISS", "HIT", "HIT", "HIT"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_header_is_removed_on_every_response_cached_or_not() {
        let (o, _gw, c) = setup().await;
        let _ = o;
        // A miss, a hit's refill, a bypass (cookie), a POST.
        purging(&c, Method::GET, "h.test", "/fresh", "none").await;
        let (_, _, h) = c
            .send(
                "h.test",
                Method::GET,
                "/fresh",
                Bytes::new(),
                &[("x-purge", "none"), ("cookie", "sid=1")],
            )
            .await;
        assert_eq!(h["x-cache"], "BYPASS");
        assert!(!h.contains_key("x-ployrix-cache-purge"));
        purging(&c, Method::POST, "h.test", "/save", "none").await;
        // A route without a cache purges nothing, and the header is the
        // gateway's all the same: it does not reach the client.
        let (_, _, h) = c
            .send(
                "n.test",
                Method::GET,
                "/fresh",
                Bytes::new(),
                &[("x-purge", "none")],
            )
            .await;
        assert!(!h.contains_key("x-ployrix-cache-purge"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn headers_over_the_bounds_purge_the_whole_route_host() {
        for what in ["OVERSIZE", "MANY"] {
            let (_o, _gw, c) = setup().await;
            seed(&c, &["/fresh", "/swr"]).await;
            purging(&c, Method::POST, "h.test", "/save", what).await;
            for p in ["/fresh", "/swr"] {
                assert_eq!(
                    state(&c, p).await,
                    ["MISS", "HIT", "HIT", "HIT"],
                    "{what} {p}"
                );
            }
        }
    }

    fn purge_count(gw: &Gateway, source: &str) -> u64 {
        let text = gw.metrics().encode();
        text.lines()
            .find(|l| {
                l.starts_with("gateway_cache_purges_total")
                    && l.contains(&format!("kind=\"{source}\""))
            })
            .and_then(|l| l.rsplit(' ').next()?.parse().ok())
            .unwrap_or(0)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_burst_runs_a_few_scans_at_once_and_merges_the_rest() {
        let (_o, gw, c) = setup().await;
        seed(&c, &["/tagged"]).await;
        for i in 0..50 {
            // The last purge is the one that names the stored tag.
            let what = if i == 49 {
                "post-1".to_owned()
            } else {
                format!("other-{i}")
            };
            purging(&c, Method::POST, "h.test", "/save", &what).await;
        }
        let now = purge_count(&gw, "upstream");
        assert!(now <= 12, "{now} scans ran at once");
        assert!(now >= 1);
        assert_eq!(
            at(&c, "h.test", "/tagged").await,
            "HIT",
            "waiting to be purged"
        );
        let mut gone = false;
        for _ in 0..60 {
            if at(&c, "h.test", "/tagged").await == "MISS" {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(gone, "the merged purge ran within a second or so");
        assert!(purge_count(&gw, "deferred") >= 1);
        // Only the route's host.
        assert_eq!(state(&c, "/tagged").await[1..], ["HIT", "HIT", "HIT"]);
    }
}

/// The private tier: logged-in visitors' pages, one entry set per visitor.
mod private_tier {
    use super::*;

    const ALICE: &str = "wordpress_logged_in_u=alice-secret";
    const BOB: &str = "wordpress_logged_in_u=bob-secret";

    async fn shop(private: bool) -> (Arc<Origin>, Arc<Gateway>, HttpClient) {
        let (addr, o) = origin().await;
        o.private_mode.store(true, Ordering::SeqCst);
        let (gw, c) = start(addr, json!({"preset": "woocommerce", "private": private})).await;
        (o, gw, c)
    }

    async fn page(c: &HttpClient, path: &str, cookie: &str) -> (String, String) {
        let h: Vec<(&str, &str)> = if cookie.is_empty() {
            vec![]
        } else {
            vec![("cookie", cookie)]
        };
        let (code, body, x) = get(c, path, &h).await;
        assert_eq!(code, StatusCode::OK, "{path}");
        (body, x)
    }

    async fn private_hits(gw: &Gateway) -> u64 {
        gw.status()
            .await
            .cache
            .expect("cache")
            .hosts
            .iter()
            .map(|h| h.private_hit)
            .sum()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_visitors_never_see_each_others_page() {
        let (o, gw, c) = shop(true).await;
        let (a1, x) = page(&c, "/priv", ALICE).await;
        assert_eq!(x, "MISS");
        assert!(a1.contains("alice-secret"));
        assert_eq!(
            page(&c, "/priv", ALICE).await,
            (a1.clone(), "HIT-PRIVATE".into())
        );
        // Another visitor, though the same path.
        let (b1, x) = page(&c, "/priv", BOB).await;
        assert_eq!(x, "MISS");
        assert!(b1.contains("bob-secret") && !b1.contains("alice-secret"));
        assert_eq!(
            page(&c, "/priv", BOB).await,
            (b1.clone(), "HIT-PRIVATE".into())
        );
        assert_eq!(page(&c, "/priv", ALICE).await.0, a1);
        // One character of one cookie value apart: another visitor.
        let near = "wordpress_logged_in_u=alice-secreT";
        let (n1, x) = page(&c, "/priv", near).await;
        assert_eq!(x, "MISS");
        assert!(!n1.contains("alice-secret;") && n1.contains("alice-secreT"));
        // An extra cookie (a cart, say): another visitor.
        let extra = format!("{ALICE}; woocommerce_items_in_cart=1");
        let (e1, x) = page(&c, "/priv", &extra).await;
        assert_eq!(x, "MISS");
        assert_ne!(e1, a1);
        // The same cookies in another order: the same visitor.
        let swapped = format!("woocommerce_items_in_cart=1; {ALICE}");
        assert_eq!(
            page(&c, "/priv", &swapped).await,
            (e1, "HIT-PRIVATE".into())
        );
        // A cookie that is not on the bypass list (analytics, consent) is not
        // part of who the visitor is.
        let with_noise = format!("_ga=GA1.2.3; {ALICE}; theme=dark");
        assert_eq!(
            page(&c, "/priv", &with_noise).await,
            (a1.clone(), "HIT-PRIVATE".into())
        );
        // Someone without cookies never reads a private page, nor fills one.
        let (anon, x) = page(&c, "/priv", "").await;
        assert_eq!(x, "MISS");
        assert!(!anon.contains("secret"));
        assert_eq!(page(&c, "/priv", "").await.1, "MISS");
        assert_eq!(page(&c, "/priv", ALICE).await.0, a1);
        // Fetches of the origin: two visitors, near, extra, anon twice.
        assert_eq!(o.hits("/priv"), 6);
        assert_eq!(private_hits(&gw).await, 6);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_a_page_that_asks_for_it_is_stored() {
        let (o, _gw, c) = shop(true).await;
        for p in ["/nohdr", "/setcookie"] {
            let (a, xa) = page(&c, p, ALICE).await;
            let (b, xb) = page(&c, p, ALICE).await;
            assert_eq!((xa.as_str(), xb.as_str()), ("MISS", "MISS"), "{p}");
            assert_ne!(a, b, "{p}");
            assert_eq!(o.hits(p), 2, "{p}");
        }
        // With the tier off, the same page is not stored: it bypasses.
        let (o, _gw, c) = shop(false).await;
        let (_, h) = {
            let (code, _, h) = c
                .send(
                    "h.test",
                    Method::GET,
                    "/priv",
                    Bytes::new(),
                    &[("cookie", ALICE)],
                )
                .await;
            (code, h)
        };
        assert_eq!(h["x-cache"], "BYPASS");
        assert!(!h.contains_key("x-ployrix-cache-control"), "never sent on");
        assert_eq!(page(&c, "/priv", ALICE).await.1, "BYPASS");
        assert_eq!(o.hits("/priv"), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_internal_header_never_reaches_a_client() {
        let (_o, _gw, c) = shop(true).await;
        for cookie in [ALICE, ALICE, ""] {
            let h: Vec<(&str, &str)> = if cookie.is_empty() {
                vec![]
            } else {
                vec![("cookie", cookie)]
            };
            let (_, _, hd) = c
                .send("h.test", Method::GET, "/priv", Bytes::new(), &h)
                .await;
            assert!(!hd.contains_key("x-ployrix-cache-control"));
            // The page's own cache headers go on unchanged.
            assert_eq!(hd["cache-control"], "no-store, max-age=0");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bypassed_paths_and_query_are_never_private() {
        let (o, _gw, c) = shop(true).await;
        for p in [
            "/wp-admin/",
            "/wp-admin//",
            "/wp-login.php",
            "/wp-json/",
            "/cart/",
            "/checkout/",
            "/my-account/",
            "/?s=shoes",
            "/page?add-to-cart=1",
            "/page?%61dd-to-cart=1",
            "/page?wc-api=wc_gateway",
        ] {
            let (a, xa) = page(&c, p, ALICE).await;
            let (b, xb) = page(&c, p, ALICE).await;
            assert_eq!((xa.as_str(), xb.as_str()), ("BYPASS", "BYPASS"), "{p}");
            assert_ne!(a, b, "{p}");
        }
        assert_eq!(o.hits("/cart/"), 2);
        let (code, _, _) = get(&c, "/%77p-admin", &[("cookie", ALICE)]).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        // POST and credentials, whatever is stored for the visitor.
        let (stored, _) = page(&c, "/doc", ALICE).await;
        assert_eq!(page(&c, "/doc", ALICE).await.1, "HIT-PRIVATE");
        let (_, body, h) = c
            .send(
                "h.test",
                Method::POST,
                "/doc",
                Bytes::from_static(b"x"),
                &[("cookie", ALICE)],
            )
            .await;
        assert_eq!(h["x-cache"], "BYPASS");
        assert_ne!(body, stored);
        let (_, body, x) = get(
            &c,
            "/doc",
            &[("cookie", ALICE), ("authorization", "Bearer t")],
        )
        .await;
        assert_eq!(x, "BYPASS");
        assert_ne!(body, stored);
        let (_, body, x) = get(&c, "/doc", &[("cookie", ALICE), ("range", "bytes=0-3")]).await;
        assert_eq!(x, "BYPASS");
        assert_ne!(body, stored);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_private_purge_item_removes_only_the_requesters_pages() {
        let (o, _gw, c) = shop(true).await;
        for p in ["/one", "/two"] {
            page(&c, p, ALICE).await;
        }
        page(&c, "/one", BOB).await;
        page(&c, "/shared", "").await;
        for (p, who) in [
            ("/one", ALICE),
            ("/two", ALICE),
            ("/one", BOB),
            ("/shared", ""),
        ] {
            assert!(page(&c, p, who).await.1.starts_with("HIT"), "{p}");
        }
        // Without cookies the item has no one to purge.
        c.send(
            "h.test",
            Method::GET,
            "/wp-login.php",
            Bytes::new(),
            &[("x-purge", "private")],
        )
        .await;
        assert_eq!(page(&c, "/one", ALICE).await.1, "HIT-PRIVATE");
        // Alice logs out (a bypassed path): her pages go, Bob's stay.
        let (_, _, h) = c
            .send(
                "h.test",
                Method::GET,
                "/wp-login.php?action=logout",
                Bytes::new(),
                &[("cookie", ALICE), ("x-purge", "private")],
            )
            .await;
        assert_eq!(h["x-cache"], "BYPASS");
        assert!(!h.contains_key("x-ployrix-cache-purge"));
        assert_eq!(page(&c, "/one", BOB).await.1, "HIT-PRIVATE");
        assert_eq!(page(&c, "/shared", "").await.1, "HIT");
        assert_eq!(page(&c, "/one", ALICE).await.1, "MISS");
        assert_eq!(page(&c, "/two", ALICE).await.1, "MISS");
        assert_eq!(o.hits("/one"), 3);
        // The item on a cached page's own response works the same way.
        assert_eq!(page(&c, "/two", ALICE).await.1, "HIT-PRIVATE");
        let (_, _, h) = c
            .send(
                "h.test",
                Method::GET,
                "/three",
                Bytes::new(),
                &[("cookie", BOB), ("x-purge", "private")],
            )
            .await;
        assert!(!h.contains_key("x-ployrix-cache-purge"));
        assert_eq!(page(&c, "/one", BOB).await.1, "MISS");
        assert_eq!(page(&c, "/two", ALICE).await.1, "HIT-PRIVATE");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn url_tag_and_everything_purges_remove_private_pages_too() {
        let (_o, gw, c) = shop(true).await;
        let fill = || async {
            for who in [ALICE, BOB] {
                for p in ["/tagged", "/plain"] {
                    page(&c, p, who).await;
                    assert_eq!(page(&c, p, who).await.1, "HIT-PRIVATE", "{p}");
                }
            }
        };
        fill().await;
        assert!(gw.purge_cache("t", &filter(None, None, &[], &["post-9"])) >= 2);
        for who in [ALICE, BOB] {
            assert_eq!(page(&c, "/tagged", who).await.1, "MISS");
            assert_eq!(page(&c, "/plain", who).await.1, "HIT-PRIVATE");
        }
        assert!(gw.purge_cache("t", &filter(Some("h.test"), None, &["/plain"], &[])) >= 2);
        for who in [ALICE, BOB] {
            assert_eq!(page(&c, "/plain", who).await.1, "MISS");
            assert_eq!(page(&c, "/tagged", who).await.1, "HIT-PRIVATE");
        }
        fill().await;
        assert!(gw.purge_cache("t", &filter(None, None, &[], &[])) >= 4);
        for who in [ALICE, BOB] {
            for p in ["/tagged", "/plain"] {
                assert_eq!(page(&c, p, who).await.1, "MISS", "{p}");
            }
        }
        // An upstream's `*` (this route and host) too.
        fill().await;
        c.send(
            "h.test",
            Method::GET,
            "/wp-json/x",
            Bytes::new(),
            &[("x-purge", "*")],
        )
        .await;
        assert_eq!(page(&c, "/plain", ALICE).await.1, "MISS");
        assert_eq!(page(&c, "/plain", BOB).await.1, "MISS");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_private_fill_racing_a_purge_is_dropped() {
        for purge in [
            filter(None, None, &[], &[]),
            filter(Some("h.test"), None, &["/slow"], &[]),
            filter(None, None, &[], &["post-9"]),
        ] {
            let (o, gw, c) = shop(true).await;
            let slow = {
                let c = c.clone();
                tokio::spawn(async move { page(&c, "/slow-tagged", ALICE).await })
            };
            tokio::time::sleep(Duration::from_millis(150)).await;
            gw.purge_cache("t", &purge);
            assert_eq!(slow.await.expect("task").1, "MISS");
            assert_eq!(page(&c, "/slow-tagged", ALICE).await.1, "MISS");
            assert_eq!(o.hits("/slow-tagged"), 2);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn head_and_conditional_requests_behave() {
        let (o, _gw, c) = shop(true).await;
        // A HEAD fills nothing.
        let (_, _, h) = c
            .send(
                "h.test",
                Method::HEAD,
                "/etag",
                Bytes::new(),
                &[("cookie", ALICE)],
            )
            .await;
        assert_eq!(h["x-cache"], "MISS");
        assert_eq!(page(&c, "/etag", ALICE).await.1, "MISS");
        // It is answered from the entry, without a body.
        let (code, body, h) = c
            .send(
                "h.test",
                Method::HEAD,
                "/etag",
                Bytes::new(),
                &[("cookie", ALICE)],
            )
            .await;
        assert_eq!(
            (code, body.as_str(), h["x-cache"].to_str().expect("str")),
            (StatusCode::OK, "", "HIT-PRIVATE")
        );
        // The visitor's own validator gets a 304; another visitor's request
        // with it fetches.
        let (code, body, h) = c
            .send(
                "h.test",
                Method::GET,
                "/etag",
                Bytes::new(),
                &[("cookie", ALICE), ("if-none-match", "\"p1\"")],
            )
            .await;
        assert_eq!(
            (code, body.as_str(), h["x-cache"].to_str().expect("str")),
            (StatusCode::NOT_MODIFIED, "", "HIT-PRIVATE")
        );
        let before = o.hits("/etag");
        let (_, body, h) = c
            .send(
                "h.test",
                Method::GET,
                "/etag",
                Bytes::new(),
                &[("cookie", BOB)],
            )
            .await;
        assert_eq!(h["x-cache"], "MISS");
        assert!(body.contains("bob-secret"));
        assert_eq!(o.hits("/etag"), before + 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_visitor_holds_at_most_32_pages() {
        let (_o, _gw, c) = shop(true).await;
        for i in 0..40 {
            assert_eq!(page(&c, &format!("/p{i}"), ALICE).await.1, "MISS");
        }
        // The newest 32 are held; checking them does not evict any.
        for i in 8..40 {
            assert_eq!(
                page(&c, &format!("/p{i}"), ALICE).await.1,
                "HIT-PRIVATE",
                "{i}"
            );
        }
        assert_eq!(page(&c, "/p0", ALICE).await.1, "MISS", "the oldest went");
        // Another visitor's pages are not crowded out by Alice's.
        assert_eq!(page(&c, "/p39", BOB).await.1, "MISS");
        assert_eq!(page(&c, "/p39", BOB).await.1, "HIT-PRIVATE");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn private_pages_hold_at_most_a_quarter_of_the_cache() {
        let (addr, _o) = origin().await;
        _o.private_mode.store(true, Ordering::SeqCst);
        let mut doc = cfg(addr, json!({"preset": "woocommerce", "private": true}));
        doc["cache"]["memory_bytes"] = json!(1024 * 1024);
        doc["cache"]["max_object_bytes"] = json!(64 * 1024);
        let gw = Gateway::new(None);
        gw.apply(config(doc)).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        // About 6.6 KB each, in a 16 KB private share of a 64 KB shard.
        for p in ["/big1", "/big2", "/big3"] {
            assert_eq!(page(&c, p, ALICE).await.1, "MISS");
        }
        assert_eq!(page(&c, "/big3", ALICE).await.1, "HIT-PRIVATE");
        assert_eq!(page(&c, "/big2", ALICE).await.1, "HIT-PRIVATE");
        assert_eq!(page(&c, "/big1", ALICE).await.1, "MISS", "the oldest went");
        assert!(gw.status().await.cache.expect("cache").memory_bytes <= 256 * 1024);
        // A page over the private share is never stored.
        assert_eq!(page(&c, "/huge", ALICE).await.1, "MISS");
        assert_eq!(page(&c, "/huge", ALICE).await.1, "MISS");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_disk_tier_never_receives_a_private_page() {
        let (addr, o) = origin().await;
        o.private_mode.store(true, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ployrix-gw-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut doc = cfg(addr, json!({"preset": "woocommerce", "private": true}));
        doc["cache"]["disk"] = json!({"path": dir, "max_bytes": 16 * 1024 * 1024});
        let gw = Gateway::new(None);
        gw.apply(config(doc)).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        for p in ["/a", "/b", "/c"] {
            page(&c, p, ALICE).await;
            assert_eq!(page(&c, p, ALICE).await.1, "HIT-PRIVATE");
        }
        // A shared page reaches the disk (the writes are asynchronous).
        page(&c, "/shared", "").await;
        for _ in 0..100 {
            let on_disk = gw
                .status()
                .await
                .cache
                .and_then(|c| c.disk_bytes)
                .unwrap_or(0);
            if on_disk > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        fn files(d: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    files(&p, out);
                } else {
                    out.push(p);
                }
            }
        }
        let mut all = Vec::new();
        files(&dir, &mut all);
        assert!(!all.is_empty(), "the shared page is on disk");
        for f in all {
            let bytes = std::fs::read(&f).expect("read");
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains("alice-secret"), "{f:?} holds a private page");
        }
        // After the purge, nothing of it comes back from the disk either.
        gw.purge_cache("t", &filter(None, None, &[], &[]));
        assert_eq!(page(&c, "/a", ALICE).await.1, "MISS");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Findings of a security review of the page cache.
mod review {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_with_ignored_parameters_never_fills_the_entry() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({"preset": "wordpress"})).await;
        // The poisoned request is answered, from the upstream, and stores nothing.
        let (_, body, x) = get(&c, "/landing?utm_x=EVIL", &[]).await;
        assert_eq!(
            (body.as_str(), x.as_str()),
            ("landing q=utm_x=EVIL", "MISS")
        );
        let (_, body, x) = get(&c, "/landing", &[]).await;
        assert_eq!((body.as_str(), x.as_str()), ("landing q=", "MISS"));
        // Another poisoned request is answered from the clean entry.
        let (_, body, x) = get(&c, "/landing?utm_x=EVIL2", &[]).await;
        assert_eq!((body.as_str(), x.as_str()), ("landing q=", "HIT"));
        assert_eq!(o.hits("/landing"), 2);
        // Without a clean entry, several poisoned requests all go to the
        // upstream (none leads a fill, none is coalesced).
        let (_, _, x) = get(&c, "/landing?x=1&utm_x=A", &[]).await;
        let (_, _, y) = get(&c, "/landing?x=1&utm_x=B", &[]).await;
        assert_eq!((x.as_str(), y.as_str()), ("MISS", "MISS"));
        assert_eq!(get(&c, "/landing?x=1", &[]).await.2, "MISS");
        assert_eq!(get(&c, "/landing?x=1&utm_x=C", &[]).await.2, "HIT");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_request_with_ignored_parameters_neither_refreshes_nor_revalidates() {
        let (addr, o) = origin().await;
        let (_gw, c) = start(addr, json!({"preset": "wordpress"})).await;
        // Stale-while-revalidate: served, but no background refresh from it.
        get(&c, "/swr", &[]).await;
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert_eq!(get(&c, "/swr?utm_x=EVIL", &[]).await.2, "STALE");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(o.hits("/swr"), 1, "no refresh with the poisoned request");
        // Revalidation: a poisoned request goes to the upstream as it is, with
        // no validators of the entry, and does not renew it.
        get(&c, "/revalidate", &[]).await;
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let before = o.conditionals.lock().expect("lock").len();
        let (_, _, x) = get(&c, "/revalidate?utm_x=EVIL", &[]).await;
        assert_eq!(x, "MISS");
        assert_eq!(o.conditionals.lock().expect("lock").len(), before);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_purge_during_a_background_refresh_is_not_undone() {
        let (addr, _o) = origin().await;
        let (gw, c) = start(addr, json!({})).await;
        assert_eq!(get(&c, "/swrslow", &[]).await.2, "MISS");
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        assert_eq!(get(&c, "/swrslow", &[]).await.2, "STALE");
        tokio::time::sleep(Duration::from_millis(150)).await;
        gw.purge_cache("t", &filter(None, None, &[], &[]));
        // The refresh ends after the purge.
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(
            get(&c, "/swrslow", &[]).await.2,
            "MISS",
            "the refresh stored nothing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_purge_during_a_revalidation_is_not_undone() {
        let (addr, _o) = origin().await;
        let (gw, c) = start(addr, json!({})).await;
        assert_eq!(get(&c, "/revslow", &[]).await.2, "MISS");
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let slow = {
            let c = c.clone();
            tokio::spawn(async move { get(&c, "/revslow", &[]).await })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;
        gw.purge_cache("t", &filter(None, None, &[], &[]));
        slow.await.expect("task");
        assert_eq!(
            get(&c, "/revslow", &[]).await.2,
            "MISS",
            "the 304 renewed nothing"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_response_asking_for_the_private_tier_is_not_shared_without_a_bypass_cookie() {
        let (addr, o) = origin().await;
        o.private_mode.store(true, Ordering::SeqCst);
        let (_gw, c) = start(addr, json!({"preset": "woocommerce", "private": true})).await;
        for h in [vec![], vec![("cookie", "theme=dark")]] {
            let a = get(&c, "/sharedhdr", &h).await;
            let b = get(&c, "/sharedhdr", &h).await;
            assert_eq!((a.2.as_str(), b.2.as_str()), ("MISS", "MISS"), "{h:?}");
            assert_ne!(a.1, b.1);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_private_page_is_refetched_not_revalidated_when_its_time_is_up() {
        let (addr, o) = origin().await;
        o.private_mode.store(true, Ordering::SeqCst);
        let (_gw, c) = start(addr, json!({"preset": "woocommerce", "private": true})).await;
        let me = [("cookie", "wordpress_logged_in_u=me")];
        assert_eq!(get(&c, "/short-etag", &me).await.2, "MISS");
        assert_eq!(get(&c, "/short-etag", &me).await.2, "HIT-PRIVATE");
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(get(&c, "/short-etag", &me).await.2, "MISS");
        assert!(
            o.conditionals.lock().expect("lock").is_empty(),
            "no validator of the old page was sent"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn silk_and_lowercase_mobile_follow_wordpress() {
        let (addr, _o) = origin().await;
        let (_gw, c) = start(addr, json!({"vary_device": true})).await;
        let ua = |v: &'static str| [("user-agent", v)];
        // Silk/ is mobile for WordPress, lowercase "mobile" is not.
        let silk = "Mozilla/5.0 (Linux; U; Android 4.0.3) Silk/3.68";
        assert_eq!(get(&c, "/fresh", &ua(silk)).await.2, "MISS");
        assert_eq!(get(&c, "/fresh", &ua(silk)).await.2, "HIT");
        assert_eq!(get(&c, "/fresh", &ua("something mobile")).await.2, "MISS");
        assert_eq!(get(&c, "/fresh", &ua("Mozilla/5.0 (X11)")).await.2, "HIT");
        assert_eq!(get(&c, "/fresh", &ua(silk)).await.2, "HIT");
    }
}

/// Polls `f` for a few seconds.
async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// One route (tenant `t`, host `h.test`) with the given cache rule over a
/// cacheable upstream.
async fn single(policy: serde_json::Value) -> (Arc<Origin>, Arc<Gateway>, HttpClient) {
    let (addr, o) = origin().await;
    let (gw, c) = boot(addr, &o, policy).await;
    (o, gw, c)
}

async fn boot(
    addr: SocketAddr,
    o: &Origin,
    policy: serde_json::Value,
) -> (Arc<Gateway>, HttpClient) {
    o.cacheable.store(true, Ordering::SeqCst);
    let gw = Gateway::new(None);
    // The tests do not wait for the random delay of a warm-up's start.
    gw.cache().set_warm_jitter(Duration::ZERO);
    gw.apply(config(single_doc(addr, policy)))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    (gw, c)
}

fn single_doc(addr: SocketAddr, policy: serde_json::Value) -> serde_json::Value {
    json!({
        "version": 1,
        "cache": {"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
            "middlewares": {"cache": policy},
            "action": {"type": "forward", "upstream": "u"}}]
    })
}

/// (body, X-Cache) of a visitor's GET.
async fn page(c: &HttpClient, path: &str) -> (String, String) {
    let (code, body, x) = get(c, path, &[]).await;
    assert_eq!(code, StatusCode::OK, "{path}");
    (body, x)
}

/// A request whose answer asks the gateway to purge `what`.
async fn upstream_purges(c: &HttpClient, what: &str) {
    let (code, _, _) = c
        .send(
            "h.test",
            Method::POST,
            "/save",
            Bytes::new(),
            &[("x-purge", what)],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
}

mod soft_purge {
    use super::*;

    /// The refresh a soft purge starts is slow (`/slow`): the visitor
    /// comes during it, gets the old page at once, causes no fetch of
    /// their own, and then gets the new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_soft_url_purge_serves_stale_once_then_fresh() {
        let (o, _gw, c) = single(json!({"soft_purge": true})).await;
        assert_eq!(page(&c, "/slow").await, ("/slow v1".into(), "MISS".into()));
        assert_eq!(page(&c, "/slow").await.1, "HIT");
        upstream_purges(&c, "/slow").await;
        assert_eq!(
            page(&c, "/slow").await,
            ("/slow v1".into(), "STALE".into()),
            "the old page at once"
        );
        until("the refresh", || o.hits("/slow") == 2).await;
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(page(&c, "/slow").await, ("/slow v2".into(), "HIT".into()));
        assert_eq!(o.hits("/slow"), 2, "the visitor caused no fetch");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_soft_tag_purge_serves_stale_once_then_fresh() {
        let (o, _gw, c) = single(json!({"soft_purge": true})).await;
        assert_eq!(page(&c, "/slowtag").await.1, "MISS");
        assert_eq!(page(&c, "/slowtag").await.1, "HIT");
        upstream_purges(&c, "post-2").await;
        assert_eq!(
            page(&c, "/slowtag").await,
            ("/slowtag v1".into(), "STALE".into())
        );
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(
            page(&c, "/slowtag").await,
            ("/slowtag v2".into(), "HIT".into())
        );
        assert_eq!(o.hits("/slowtag"), 2);
    }

    /// Without a visitor, the gateway fetches the new page itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_gateway_refreshes_purged_pages_without_a_visitor() {
        let (o, gw, c) = single(json!({"soft_purge": true})).await;
        for p in ["/tagged", "/fresh"] {
            page(&c, p).await;
        }
        upstream_purges(&c, "post-1").await;
        until("the refresh", || o.hits("/tagged") == 2).await;
        assert_eq!(o.hits("/fresh"), 1, "other pages are left alone");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            page(&c, "/tagged").await,
            ("/tagged v2".into(), "HIT".into())
        );
        let s = gw.cache_stats(Some("t"), Some("h.test"));
        assert_eq!(s[0].stale, 0, "no visitor saw the old page");
        assert_eq!(o.hits("/tagged"), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn everything_user_tags_routes_and_admin_purges_are_hard() {
        let (o, gw, c) = single(json!({"soft_purge": true})).await;
        for p in ["/fresh", "/usertag", "/tagged"] {
            page(&c, p).await;
        }
        // `*`.
        upstream_purges(&c, "*").await;
        assert_eq!(page(&c, "/fresh").await.1, "MISS");
        // `user-<id>`.
        page(&c, "/usertag").await;
        upstream_purges(&c, "user-7").await;
        assert_eq!(page(&c, "/usertag").await.1, "MISS");
        // The admin purge (urls and tags too) removes, unless it asks.
        page(&c, "/tagged").await;
        gw.purge_cache("t", &filter(Some("h.test"), None, &["/tagged"], &[]));
        assert_eq!(page(&c, "/tagged").await.1, "MISS");
        page(&c, "/fresh").await;
        gw.purge_cache("t", &filter(Some("h.test"), None, &[], &["post-1"]));
        assert_eq!(page(&c, "/tagged").await.1, "MISS");
        // Nothing was refreshed behind the visitors' backs: only the
        // visitors' own misses reached the upstream.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(o.hits("/usertag"), 3, "seed, then one miss per purge");
        assert_eq!(o.hits("/tagged"), 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_preset_turns_it_on_and_an_explicit_false_wins() {
        let (o, _gw, c) = single(json!({"preset": "wordpress"})).await;
        page(&c, "/slow").await;
        upstream_purges(&c, "/slow").await;
        assert_eq!(page(&c, "/slow").await.1, "STALE");
        until("refresh", || o.hits("/slow") == 2).await;
        let (o, _gw, c) = single(json!({"preset": "wordpress", "soft_purge": false})).await;
        page(&c, "/slow").await;
        upstream_purges(&c, "/slow").await;
        assert_eq!(page(&c, "/slow").await.1, "MISS");
        assert_eq!(o.hits("/slow"), 2);
        let (_o, _gw, c) = single(json!({})).await;
        page(&c, "/slow").await;
        upstream_purges(&c, "/slow").await;
        assert_eq!(page(&c, "/slow").await.1, "MISS", "off without a preset");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_fill_begun_before_a_soft_purge_is_not_stored() {
        let (o, gw, c) = single(json!({"soft_purge": true})).await;
        let slow = {
            let c = c.clone();
            tokio::spawn(async move { page(&c, "/slow").await })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/slow"], &[]));
        assert_eq!(slow.await.expect("task").1, "MISS");
        assert_eq!(page(&c, "/slow").await.1, "MISS", "that fill was dropped");
        assert_eq!(o.hits("/slow"), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn refreshes_are_two_at_a_time_and_sixty_four_per_purge() {
        let (o, gw, c) = single(json!({"soft_purge": true})).await;
        for i in 1..=6 {
            page(&c, &format!("/conc{i}")).await;
        }
        o.max_inflight.store(0, Ordering::SeqCst);
        let n = gw.purge_cache_soft("t", &filter(Some("h.test"), Some("/conc"), &[], &[]));
        assert_eq!(n, 6);
        until("all six", || {
            (1..=6).all(|i| o.hits(&format!("/conc{i}")) == 2)
        })
        .await;
        assert_eq!(o.max_inflight.load(Ordering::SeqCst), 2);

        for i in 0..80 {
            page(&c, &format!("/p{i}")).await;
        }
        let n = gw.purge_cache_soft("t", &filter(Some("h.test"), Some("/p"), &[], &[]));
        assert_eq!(n, 80);
        let refreshed = || (0..80).filter(|i| o.hits(&format!("/p{i}")) == 2).count();
        until("64 refreshed", || refreshed() == 64).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(refreshed(), 64, "no more than 64 for one purge");
        // The other 16 are served stale, and renewed by their visitors.
        let mut stale = 0;
        for i in 0..80 {
            if page(&c, &format!("/p{i}")).await.1 == "STALE" {
                stale += 1;
            }
        }
        assert_eq!(stale, 16);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_admin_api_purges_softly_when_asked_and_only_urls_and_tags() {
        use ployrix_gateway::admin::{self, AdminToken};
        let (_o, gw, c) = single(json!({"soft_purge": true})).await;
        let secret = "s".repeat(40);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let admin_addr = l.local_addr().expect("addr");
        tokio::spawn(admin::serve(
            l,
            gw.clone(),
            Some(AdminToken::new(&secret).expect("token")),
        ));
        let a = HttpClient::new(admin_addr);
        let auth = format!("Bearer {secret}");
        let post = |body: serde_json::Value| {
            let (a, auth) = (a.clone(), auth.clone());
            async move {
                let (code, body, _) = a
                    .send(
                        "admin",
                        Method::POST,
                        "/cache/purge",
                        Bytes::from(body.to_string()),
                        &[("authorization", auth.as_str())],
                    )
                    .await;
                (code, body)
            }
        };
        page(&c, "/slow").await;
        let (code, body) =
            post(json!({"tenant": "t", "host": "h.test", "urls": ["/slow"], "soft": true})).await;
        assert_eq!(
            (code, body.as_str()),
            (StatusCode::OK, "{\"purged\":1,\"soft\":true}")
        );
        assert_eq!(page(&c, "/slow").await.1, "STALE");
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert_eq!(page(&c, "/slow").await.1, "HIT");
        // Without urls or tags the purge removes, soft or not.
        let (code, body) = post(json!({"tenant": "t", "host": "h.test", "soft": true})).await;
        assert_eq!((code, body.as_str()), (StatusCode::OK, "{\"purged\":1}"));
        assert_eq!(page(&c, "/slow").await.1, "MISS");
        // Not asked: it removes.
        let (_, body) = post(json!({"tenant": "t", "host": "h.test", "urls": ["/slow"]})).await;
        assert_eq!(body, "{\"purged\":1}");
        assert_eq!(page(&c, "/slow").await.1, "MISS");
    }
}

mod warm {
    use super::*;

    fn fetched(o: &Origin, paths: &[&str]) -> bool {
        paths.iter().all(|p| o.hits(p) >= 1)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn listed_paths_are_fetched_after_start_and_not_again_by_a_reload() {
        let policy = json!({"warm": {"paths": ["/a", "/b", "/c?x=1"]}});
        let (addr, o) = origin().await;
        let (gw, c) = boot(addr, &o, policy.clone()).await;
        until("warm-up", || fetched(&o, &["/a", "/b", "/c"])).await;
        until("counted", || {
            gw.cache_stats(Some("t"), Some("h.test"))
                .first()
                .is_some_and(|s| s.warmed == 3)
        })
        .await;
        for p in ["/a", "/b", "/c?x=1"] {
            assert_eq!(page(&c, p).await.1, "HIT", "{p}");
        }
        let s = &gw.cache_stats(Some("t"), Some("h.test"))[0];
        assert_eq!(
            (s.miss, s.hit, s.warmed),
            (0, 3, 3),
            "warm-up is not a visitor"
        );
        // Anonymous, for the route's host, and no encoding asked for.
        assert!(!o.saw_credentials.load(Ordering::SeqCst));
        assert!(!o.saw_encoding.load(Ordering::SeqCst));
        assert_eq!(
            o.hosts
                .lock()
                .expect("lock")
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            ["h.test"]
        );
        // The same rule again: nothing is fetched again.
        gw.apply(config(single_doc(addr, policy)))
            .await
            .expect("reload");
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        assert_eq!((o.hits("/a"), o.hits("/b"), o.hits("/c")), (1, 1, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_sitemap_index_is_followed_one_level_on_the_routes_host_only() {
        let (o, _gw, _c) = single(json!({"warm": {"sitemap": "/idx.xml"}})).await;
        until("pages", || fetched(&o, &["/s1", "/s2", "/s3"])).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(o.hits("/x"), 0, "a URL of another host is not used");
        assert_eq!(o.hits("/sm3.xml"), 0, "nor a sitemap of another host");
        assert_eq!(o.hits("/sm1.xml"), 1);
        assert_eq!(o.hits("/sm2.xml"), 1);
        let q = o.queries.lock().expect("lock").clone();
        assert_eq!(q, ["x=1"], "the query of a URL is kept");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn max_urls_bounds_a_run() {
        let (o, _gw, _c) =
            single(json!({"warm": {"sitemap": "/sm.xml", "max_urls": 3, "concurrency": 1}})).await;
        until("pages", || {
            ["/m1", "/m2", "/m3"].iter().all(|p| o.hits(p) == 1)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(o.hits("/m4") + o.hits("/m5"), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_oversized_sitemap_is_refused() {
        let (o, _gw, _c) = single(json!({"warm": {"sitemap": "/huge.xml", "paths": ["/p"]}})).await;
        until("the listed path", || fetched(&o, &["/p"])).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(o.hits("/huge.xml"), 1, "it was asked for");
        assert_eq!(o.hits("/huge-page"), 0, "and not read");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn entities_are_not_expanded() {
        let (o, _gw, _c) = single(json!({"warm": {"sitemap": "/ent.xml"}})).await;
        until("the plain URL", || fetched(&o, &["/ok"])).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(o.hits("/boom"), 0);
        assert_eq!(o.hits("/a"), 0);
    }

    /// What a warm-up fetches is the anonymous page: a request with a
    /// cookie does not get it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn warmed_pages_are_the_shared_ones() {
        let (o, _gw, c) = single(json!({"warm": {"paths": ["/a"]}})).await;
        until("warm-up", || fetched(&o, &["/a"])).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (code, body, x) = get(&c, "/a", &[("cookie", "session=abc")]).await;
        assert_eq!((code, x.as_str()), (StatusCode::OK, "BYPASS"));
        assert_eq!(body, "/a v2", "the upstream answered this visitor itself");
        assert_eq!(page(&c, "/a").await, ("/a v1".into(), "HIT".into()));
        assert!(
            o.saw_credentials.load(Ordering::SeqCst),
            "only the visitor's request had one"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_purge_of_everything_warms_again_once_after_a_pause() {
        let (o, gw, _c) = single(json!({"warm": {"paths": ["/a"]}})).await;
        until("warm-up", || o.hits("/a") == 1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Three purges of everything in a row: one warm-up, later.
        for _ in 0..3 {
            upstream_purges(&_c, "*").await;
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(o.hits("/a"), 1, "not at once");
        until("warm-up again", || o.hits("/a") == 2).await;
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        assert_eq!(o.hits("/a"), 2, "once");
        // The admin purge of a tenant does too.
        gw.purge_cache("t", &filter(None, None, &[], &[]));
        until("after the admin purge", || o.hits("/a") == 3).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reload_that_changes_the_rule_cancels_the_run() {
        let slow: Vec<String> = (0..8).map(|i| format!("/slow?i={i}")).collect();
        let policy = json!({"warm": {"paths": slow, "concurrency": 1}});
        let (addr, o) = origin().await;
        let (gw, _c) = boot(addr, &o, policy).await;
        until("running", || o.hits("/slow") >= 1).await;
        gw.apply(config(single_doc(addr, json!({"warm": {"paths": []}}))))
            .await
            .expect("reload");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let n = o.hits("/slow");
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert_eq!(o.hits("/slow"), n, "the run stopped");
        assert!(n < 8);
    }
}

/// The review of soft purge, refresh and warm-up: what the gateway's own
/// requests may cause, what a refresh does with a page that is gone, and
/// what they look like to an application.
mod own_requests {
    use super::*;

    fn headers_of(o: &Origin, path: &str) -> Vec<std::collections::BTreeMap<String, String>> {
        o.own_requests
            .lock()
            .expect("lock")
            .iter()
            .filter(|h| h["path"] == path)
            .cloned()
            .collect()
    }

    /// An upstream that asks for a purge in every response (`*`, or the
    /// page's own URL) cannot make the gateway fetch in a loop: what the
    /// gateway's own requests are answered with about purging is ignored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_upstream_that_always_purges_cannot_start_a_loop() {
        for every in ["*", "SELF"] {
            let (addr, o) = origin().await;
            *o.purge_every.lock().expect("lock") = Some(every.to_owned());
            let policy = json!({"soft_purge": true, "warm": {"paths": ["/a", "/b"]}});
            let (_gw, _c) = boot(addr, &o, policy).await;
            until("warm-up", || o.hits("/a") >= 1 && o.hits("/b") >= 1).await;
            // Longer than the pause before a re-warm.
            tokio::time::sleep(Duration::from_millis(4_500)).await;
            assert_eq!(
                (o.hits("/a"), o.hits("/b")),
                (1, 1),
                "purge `{every}` in the warm-up's own responses"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refresh_that_is_told_to_purge_does_not_loop_either() {
        let (addr, o) = origin().await;
        let (gw, c) = boot(addr, &o, json!({"soft_purge": true})).await;
        page(&c, "/b").await;
        *o.purge_every.lock().expect("lock") = Some("SELF".to_owned());
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/b"], &[]));
        until("the refresh", || o.hits("/b") == 2).await;
        tokio::time::sleep(Duration::from_millis(3_500)).await;
        assert_eq!(o.hits("/b"), 2, "one refresh, no more");
        assert_eq!(page(&c, "/b").await.1, "HIT");
    }

    /// A page that is gone is gone: the refresh a soft purge started was
    /// answered 404, so the visitor does not get the old page.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_unpublished_page_is_not_served_after_a_soft_purge() {
        let (o, gw, c) = single(json!({"soft_purge": true})).await;
        assert_eq!(page(&c, "/vanish").await.1, "MISS");
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/vanish"], &[]));
        until("the refresh", || o.hits("/vanish") == 2).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (code, body, x) = get(&c, "/vanish", &[]).await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{body} {x}");
        assert_ne!(x, "STALE");
        assert_ne!(x, "HIT");
    }

    /// A refresh answered 304 that was not asked "has it changed?" is not
    /// an answer about the stored page: it is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refresh_answered_not_modified_without_a_question_drops_the_page() {
        let (o, gw, c) = single(json!({"soft_purge": true})).await;
        assert_eq!(page(&c, "/odd304").await.1, "MISS");
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/odd304"], &[]));
        until("the refresh", || o.hits("/odd304") == 2).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_, _, x) = get(&c, "/odd304", &[]).await;
        assert_eq!(x, "MISS", "not kept as if renewed");
    }

    /// After its window a purged page is not a fallback for an error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_purged_page_past_its_window_is_not_served_on_a_server_error() {
        let (addr, o) = origin().await;
        let (gw, c) = boot(addr, &o, json!({"soft_purge": true})).await;
        gw.cache().set_soft_window(Duration::from_millis(300));
        assert_eq!(page(&c, "/flaky").await.1, "MISS");
        o.failing.store(true, Ordering::SeqCst);
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/flaky"], &[]));
        // The refresh finds the upstream down: a transient failure keeps
        // the page, for the window.
        until("the refresh", || o.hits("/flaky") == 2).await;
        assert_eq!(
            page(&c, "/flaky").await,
            ("/flaky v1".into(), "STALE".into())
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (code, _, x) = get(&c, "/flaky", &[]).await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
        assert_ne!(x, "STALE", "the outdated page is not served");
    }

    /// What an application sees of the gateway's requests.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_gateways_requests_name_themselves_and_never_come_from_loopback() {
        let mut doc = single_doc(
            "127.0.0.1:1".parse().expect("addr"),
            json!({"soft_purge": true, "warm": {"paths": ["/a"]}}),
        );
        let (addr, o) = origin().await;
        doc["upstreams"][0]["targets"][0]["address"] = addr.to_string().into();
        doc["routes"][0]["middlewares"]["request_headers"] = json!({"x-injected": "yes"});
        o.cacheable.store(true, Ordering::SeqCst);
        let gw = Gateway::new(None);
        gw.cache().set_warm_jitter(Duration::ZERO);
        gw.apply(config(doc)).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        until("warm-up", || o.hits("/a") == 1).await;
        // A refresh too.
        page(&c, "/b").await;
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/b"], &[]));
        until("refresh", || o.hits("/b") == 2).await;
        for path in ["/a", "/b"] {
            let all = headers_of(&o, path);
            assert_eq!(all.len(), 1, "{path}");
            let h = &all[0];
            assert_eq!(h["user-agent"], "Ployrix-Cache-Warm/1");
            assert_eq!(h["x-ployrix-cache-warm"], "1");
            assert_eq!(h["host"], "h.test");
            assert_eq!(h["x-injected"], "yes", "the route's header rules apply");
            assert!(!h.contains_key("cookie") && !h.contains_key("authorization"));
            assert_eq!(h["x-forwarded-for"], "192.0.2.1");
            for (k, v) in h {
                assert!(
                    !v.contains("127.0.0.1") && !v.contains("::1"),
                    "{k}: {v} points at loopback"
                );
            }
        }
        // A visitor cannot pass as the gateway.
        let (_, _, _) = get(&c, "/c", &[("x-ployrix-cache-warm", "1")]).await;
        assert!(headers_of(&o, "/c").is_empty(), "the header is dropped");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refresh_of_a_device_class_keeps_its_marker_and_names_itself() {
        let (o, gw, c) = single(json!({"soft_purge": true, "vary_device": true})).await;
        let phone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile";
        let (code, _, x) = get(&c, "/dev", &[("user-agent", phone)]).await;
        assert_eq!((code, x.as_str()), (StatusCode::OK, "MISS"));
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/dev"], &[]));
        until("refresh", || o.hits("/dev") == 2).await;
        let h = &headers_of(&o, "/dev")[0];
        let ua = &h["user-agent"];
        assert!(ua.to_ascii_lowercase().contains("mobile"), "{ua}");
        assert!(ua.ends_with("Ployrix-Cache-Warm/1"), "{ua}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_, _, x) = get(&c, "/dev", &[("user-agent", phone)]).await;
        assert_eq!(x, "HIT", "the phone's page was renewed");
    }

    /// A route that checks visitors before the cache (basic auth) is not
    /// warmed: the gateway's requests would not pass that check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_route_with_basic_auth_is_not_warmed() {
        let (addr, o) = origin().await;
        let mut doc = single_doc(addr, json!({"warm": {"paths": ["/a"]}}));
        let hash = bcrypt::hash("right", 4).expect("hash");
        doc["routes"][0]["middlewares"]["basic_auth"] = json!([{"username": "ops", "hash": hash}]);
        o.cacheable.store(true, Ordering::SeqCst);
        let gw = Gateway::new(None);
        gw.cache().set_warm_jitter(Duration::ZERO);
        gw.apply(config(doc)).await.expect("apply");
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert_eq!(o.hits("/a"), 0);
    }

    /// A sitemap cannot make the gateway ask for a path a visitor could
    /// not (traversal, encoded separators, `//`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unsafe_paths_from_a_sitemap_are_not_fetched() {
        let (o, _gw, _c) = single(json!({"warm": {"sitemap": "/unsafe.xml"}})).await;
        until("the safe page", || o.hits("/safe") == 1).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let seen: Vec<String> = o.hits.lock().expect("lock").keys().cloned().collect();
        for p in &seen {
            assert!(
                !p.contains("..") && !p.contains('%') && !p.contains("//"),
                "{p}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_sitemap_that_mentions_an_index_is_not_one() {
        let (o, _gw, _c) = single(json!({"warm": {"sitemap": "/decoy.xml"}})).await;
        until("its page", || o.hits("/d1") == 1).await;
    }

    /// Hosts per route and pages per run are bounded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_run_is_bounded_in_hosts_and_in_pages() {
        let (addr, o) = origin().await;
        let hosts: Vec<String> = (0..10).map(|i| format!("h{i}.test")).collect();
        let mut doc = single_doc(
            addr,
            json!({"warm": {"paths": ["/p1", "/p2", "/p3", "/p4", "/p5"], "max_urls": 12}}),
        );
        doc["routes"][0]["hosts"] = json!(hosts);
        o.cacheable.store(true, Ordering::SeqCst);
        let gw = Gateway::new(None);
        gw.cache().set_warm_jitter(Duration::ZERO);
        gw.apply(config(doc)).await.expect("apply");
        until("some pages", || o.hits("/p1") >= 1).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        let total: usize = (1..=5).map(|i| o.hits(&format!("/p{i}"))).sum();
        assert_eq!(total, 12, "max_urls bounds the pages of all hosts together");
        assert!(o.hosts.lock().expect("lock").len() <= 8);
    }

    /// A document of `n` routes (tenant `t`, hosts `r<i>.test`), each with
    /// the given cache rule, over one upstream.
    fn many_routes(addr: SocketAddr, n: usize, policy: &serde_json::Value) -> serde_json::Value {
        let routes: Vec<_> = (0..n)
            .map(|i| {
                json!({"id": format!("r{i}"), "tenant": "t", "listeners": ["web"],
                    "hosts": [format!("r{i}.test")],
                    "middlewares": {"cache": policy},
                    "action": {"type": "forward", "upstream": "u"}})
            })
            .collect();
        let mut doc = single_doc(addr, json!({}));
        doc["routes"] = json!(routes);
        doc
    }

    async fn gateway(doc: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
        let gw = Gateway::new(None);
        gw.cache().set_warm_jitter(Duration::ZERO);
        gw.apply(config(doc)).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        (gw, c)
    }

    /// Three routes warming many slow pages at once (8 each: 24 wanted):
    /// the gateway never has more than 16 of its own requests in flight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn warm_requests_in_flight_are_limited_across_routes() {
        let (addr, o) = origin().await;
        o.cacheable.store(true, Ordering::SeqCst);
        let paths: Vec<String> = (0..30).map(|i| format!("/conc{i}")).collect();
        let policy = json!({"warm": {"paths": paths, "concurrency": 8}});
        let (_gw, _c) = gateway(many_routes(addr, 3, &policy)).await;
        until("all pages", || {
            (0..30).all(|i| o.hits(&format!("/conc{i}")) >= 3)
        })
        .await;
        let most = o.max_inflight.load(Ordering::SeqCst);
        assert!(most <= 16, "{most} in flight");
        assert!(most > 8, "routes warmed at the same time: {most}");
    }

    /// Ten routes with refreshes under way (2 each: 20 wanted): at most 16.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn refresh_requests_in_flight_are_limited_across_routes() {
        let (addr, o) = origin().await;
        o.cacheable.store(true, Ordering::SeqCst);
        let policy = json!({"soft_purge": true});
        let (gw, c) = gateway(many_routes(addr, 10, &policy)).await;
        for r in 0..10 {
            for i in 0..4 {
                let (code, _, _) = c
                    .send(
                        &format!("r{r}.test"),
                        Method::GET,
                        &format!("/conc{i}"),
                        Bytes::new(),
                        &[],
                    )
                    .await;
                assert_eq!(code, StatusCode::OK);
            }
        }
        o.max_inflight.store(0, Ordering::SeqCst);
        let n = gw.purge_cache_soft("t", &filter(None, Some("/conc"), &[], &[]));
        assert_eq!(n, 40);
        until("all refreshed", || {
            (0..4).all(|i| o.hits(&format!("/conc{i}")) >= 20)
        })
        .await;
        let most = o.max_inflight.load(Ordering::SeqCst);
        assert!(most <= 16, "{most} in flight");
        assert!(most > 10, "routes refreshed at the same time: {most}");
    }

    /// A refresh whose upstream never answers is aborted at the timeout
    /// and gives its slot back: a later refresh on the route goes ahead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refresh_that_hangs_is_aborted_and_frees_its_slot() {
        let (addr, o) = origin().await;
        let (gw, c) = boot(addr, &o, json!({"soft_purge": true})).await;
        gw.cache().set_refresh_timeout(Duration::from_millis(500));
        for p in ["/hang1", "/hang2", "/ok1"] {
            page(&c, p).await;
        }
        // Two hanging refreshes take both of the route's slots.
        gw.purge_cache_soft(
            "t",
            &filter(Some("h.test"), None, &["/hang1", "/hang2"], &[]),
        );
        until("both hang", || {
            o.hits("/hang1") == 2 && o.hits("/hang2") == 2
        })
        .await;
        gw.purge_cache_soft("t", &filter(Some("h.test"), None, &["/ok1"], &[]));
        until("the later refresh", || o.hits("/ok1") == 2).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(page(&c, "/ok1").await, ("/ok1 v2".into(), "HIT".into()));
    }
}

/// The scheme the upstream is told is part of the key: a page rendered for
/// a cleartext request (http:// links, `Location: http://…`) is never
/// served to an https visitor of the same route and host, and the other
/// way round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_and_https_do_not_share_a_cache_entry() {
    // An origin that renders the scheme it is told into the page.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let fetched = Arc::new(AtomicUsize::new(0));
    let f = fetched.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let f = f.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |r: Request<Incoming>| {
                    f.fetch_add(1, Ordering::SeqCst);
                    let proto = r
                        .headers()
                        .get("x-forwarded-proto")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_owned();
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("cache-control", "public, max-age=600")
                                .header("location", format!("{proto}://h.test/next"))
                                .body(Full::new(Bytes::from(format!("{proto}://h.test/"))))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let dir = TempDir::new("cache-scheme");
    let cert = self_signed(dir.path(), "h", &["h.test"]);
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "cache": {"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024},
        "listeners": [
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
            {"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}
        ],
        "certificates": [{"name": "h", "hosts": ["h.test"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web", "websecure"], "hosts": ["h.test"],
                    "middlewares": {"cache": {"default_ttl_seconds": 600}},
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let plain = HttpClient::new(gw.listener_addr("web").await.expect("web"));
    let secure_addr = gw.listener_addr("websecure").await.expect("websecure");
    let tls = tls_connector(&[&cert]);

    // A cleartext request fills the cache with the http page.
    let (_, body, x) = get(&plain, "/", &[]).await;
    assert_eq!((body.as_str(), x.as_str()), ("http://h.test/", "MISS"));
    let (_, body, x) = get(&plain, "/", &[]).await;
    assert_eq!((body.as_str(), x.as_str()), ("http://h.test/", "HIT"));

    // An https visitor of the same route, host and path gets its own page.
    let (mut send, _) = tls_conn(secure_addr, &tls, "h.test").await;
    let (_, body) = tls_get(&mut send, "h.test", "/").await;
    assert_eq!(
        body, "https://h.test/",
        "the http page answered an https visitor"
    );
    assert_eq!(
        fetched.load(Ordering::SeqCst),
        2,
        "https is a miss of its own"
    );
    // ... which is then cached apart, and neither answers the other.
    let (_, body) = tls_get(&mut send, "h.test", "/").await;
    assert_eq!(body, "https://h.test/");
    let (_, body, x) = get(&plain, "/", &[]).await;
    assert_eq!((body.as_str(), x.as_str()), ("http://h.test/", "HIT"));
    assert_eq!(fetched.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_spelled_otherwise_never_fills_the_plain_hosts_entry() {
    // An origin that renders the Host it is told (canonical redirects,
    // absolute links): `h.test:1337` must not poison `h.test`.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let fetched = Arc::new(AtomicUsize::new(0));
    let f = fetched.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let f = f.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |r: Request<Incoming>| {
                    f.fetch_add(1, Ordering::SeqCst);
                    let host = r
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_owned();
                    async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("cache-control", "public, max-age=600")
                                .body(Full::new(Bytes::from(format!("http://{host}/"))))
                                .expect("resp"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "cache": {"memory_bytes": 16 * 1024 * 1024, "max_object_bytes": 1024 * 1024},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "middlewares": {"cache": {"default_ttl_seconds": 600}},
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("web"));
    let fetch = |host: &'static str| {
        let c = &c;
        async move {
            let (code, body, h) = c.send(host, Method::GET, "/", Bytes::new(), &[]).await;
            assert_eq!(code, StatusCode::OK, "{host}");
            let x = h
                .get("x-cache")
                .map_or("-".into(), |v| v.to_str().unwrap_or("").to_owned());
            (body, x)
        }
    };
    for odd in ["h.test:1337", "H.TEST.", "h.test:1337"] {
        let (body, _) = fetch(odd).await;
        assert_eq!(body, format!("http://{odd}/"));
    }
    let (body, x) = fetch("h.test").await;
    assert_eq!(
        body, "http://h.test/",
        "another spelling answered the plain host"
    );
    assert_eq!(x, "MISS");
    let (body, x) = fetch("h.test").await;
    assert_eq!((body.as_str(), x.as_str()), ("http://h.test/", "HIT"));
    // The host with a port is cached apart (one fetch); a spelling in
    // other letter case or with a trailing dot is not cached at all.
    assert_eq!(fetched.load(Ordering::SeqCst), 3);
    let (_, x) = fetch("h.test:1337").await;
    assert_eq!(x, "HIT");
    // Spellings a client can vary without end get no entries: each is
    // answered by the origin, as sent, and stored nowhere.
    for odd in [
        "H.TEST.",
        "h.TEST",
        "h.test.",
        "h.test:01337",
        "H.test:1337",
    ] {
        for _ in 0..2 {
            let before = fetched.load(Ordering::SeqCst);
            let (body, x) = fetch(odd).await;
            assert_eq!(body, format!("http://{odd}/"));
            assert_eq!(x, "BYPASS", "{odd}");
            assert_eq!(fetched.load(Ordering::SeqCst), before + 1, "{odd}");
        }
    }
    let removed = gw.purge_cache("t", &filter(Some("h.test"), None, &[], &[]));
    assert_eq!(
        removed, 2,
        "the purge by host removes every stored spelling"
    );
}
