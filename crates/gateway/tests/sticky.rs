//! `sticky` through the real proxy: who stays where, and that a visitor's
//! cookie reaches nobody else.

mod common;

use common::*;
use http::{HeaderMap, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Answers with its name, a status from the path (`/503`) and a
/// `Cache-Control` when the path asks for one (`/public`, `/plain`).
async fn target(name: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    while let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&got[..i]).into_owned();
                        got.drain(..i + 4);
                        let code = if head.starts_with("GET /503") {
                            503
                        } else {
                            200
                        };
                        let cc = if head.starts_with("GET /public") {
                            "Cache-Control: public, max-age=60\r\n"
                        } else {
                            ""
                        };
                        let a = format!(
                            "HTTP/1.1 {code} X\r\n{cc}Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{name}",
                            name.len()
                        );
                        if s.write_all(a.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

fn document(targets: &[SocketAddr], sticky: Value, mw: Value) -> Value {
    let targets: Vec<Value> = targets
        .iter()
        .map(|a| json!({"address": a.to_string()}))
        .collect();
    json!({
        "version": 1,
        "cache": {},
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        // (Plain turns: the default one looks at how the targets answer.)
        "upstreams": [{"id": "u", "tenant": "t", "balancing": "strict_round_robin",
                       "targets": targets, "sticky": sticky}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "middlewares": mw, "action": {"type": "forward", "upstream": "u"}}]
    })
}

async fn start(doc: Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.set_http1_flat(true);
    gw.apply(config(doc)).await.expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, HttpClient::new(addr))
}

fn set_cookie(h: &HeaderMap) -> Option<String> {
    let all: Vec<_> = h.get_all("set-cookie").iter().collect();
    assert!(all.len() <= 1, "{all:?}");
    all.first().map(|v| v.to_str().expect("text").to_owned())
}

fn pair(cookie: &str) -> String {
    cookie.split(';').next().expect("pair").to_owned()
}

async fn get(c: &HttpClient, path: &str, cookie: &str) -> (StatusCode, String, Option<String>) {
    let headers = [("cookie", cookie)];
    let headers = if cookie.is_empty() {
        &[][..]
    } else {
        &headers[..]
    };
    let (code, body, h) = c
        .send(
            "h.test",
            http::Method::GET,
            path,
            bytes::Bytes::new(),
            headers,
        )
        .await;
    (code, body, set_cookie(&h))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_visitor_stays_and_a_new_one_is_balanced() {
    let t = [
        target("one").await,
        target("two").await,
        target("three").await,
    ];
    let (_gw, c) = start(document(&t, json!({}), json!({}))).await;
    let mut first = BTreeSet::new();
    for _ in 0..3 {
        let (_, home, cookie) = get(&c, "/", "").await;
        first.insert(home.clone());
        let cookie = cookie.expect("a cookie");
        assert!(cookie.starts_with("gw_"), "{cookie}");
        assert!(
            cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax"),
            "{cookie}"
        );
        assert!(!cookie.contains("127.0.0.1"), "{cookie}");
        let mine = format!("a=b; {}; c=\"d\"", pair(&cookie));
        for _ in 0..8 {
            assert_eq!(
                get(&c, "/", &mine).await,
                (StatusCode::OK, home.clone(), None)
            );
        }
    }
    assert_eq!(first.len(), 3, "new visitors go round: {first:?}");
    // One that names no target counts as none.
    let mut seen = BTreeSet::new();
    let (_, _, cookie) = get(&c, "/", "").await;
    let name = pair(&cookie.expect("cookie"))
        .split_once('=')
        .expect("=")
        .0
        .to_owned();
    for bad in ["", "0123456789abcdef", "127.0.0.1", "0123456789ABCDEF0"] {
        let (code, home, cookie) = get(&c, "/", &format!("{name}={bad}")).await;
        assert_eq!(code, StatusCode::OK);
        assert!(cookie.is_some());
        seen.insert(home);
    }
    assert_eq!(seen.len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_that_is_gone_or_down_gives_its_visitors_away() {
    let gone = {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        l.local_addr().expect("addr")
    };
    let (one, two) = (target("one").await, target("two").await);
    let sticky = json!({"cookie": "node", "max_age_seconds": 60});
    let (gw, c) = start(document(&[one, two], sticky.clone(), json!({}))).await;
    let mut cookies = std::collections::BTreeMap::new();
    for _ in 0..2 {
        let (_, home, cookie) = get(&c, "/", "").await;
        let cookie = cookie.expect("cookie");
        assert!(
            cookie.starts_with("node=") && cookie.ends_with("; Max-Age=60"),
            "{cookie}"
        );
        cookies.insert(home, pair(&cookie));
    }
    // An error of the target does not pin a visitor to it, nor move one.
    assert_eq!(get(&c, "/503", "").await.2, None);
    assert_eq!(get(&c, "/503", &cookies["one"]).await.1, "one");
    // The order of the targets means nothing; one that is gone does.
    gw.apply(config(document(
        &[gone, two, one],
        sticky.clone(),
        json!({}),
    )))
    .await
    .expect("apply");
    assert_eq!(get(&c, "/", &cookies["one"]).await.1, "one");
    assert_eq!(get(&c, "/", &cookies["two"]).await.1, "two");
    gw.apply(config(document(&[two], sticky.clone(), json!({}))))
        .await
        .expect("apply");
    let (_, home, cookie) = get(&c, "/", &cookies["one"]).await;
    assert_eq!(
        (home.as_str(), cookie.map(|c| pair(&c))),
        ("two", Some(cookies["two"].clone()))
    );
    // Down but still listed: the request itself moves on.
    let mut lone = document(&[gone, two], sticky, json!({}));
    lone["upstreams"][0]["passive_health"] = json!({});
    gw.apply(config(lone)).await.expect("apply");
    for _ in 0..4 {
        let (code, home, cookie) = get(&c, "/", "").await;
        assert_eq!((code, home.as_str()), (StatusCode::OK, "two"));
        assert_eq!(pair(&cookie.expect("cookie")), cookies["two"]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_cache_hands_one_visitors_cookie_to_another() {
    let t = [target("one").await, target("two").await];
    let mw = json!({"cache": {"default_ttl_seconds": 60}});
    let (_gw, c) = start(document(&t, json!({}), mw)).await;
    let (_, home, cookie) = get(&c, "/", "").await;
    assert!(cookie.is_some(), "the one who filled the cache has it");
    let mut hit = false;
    for _ in 0..50 {
        let (_, body, h) = c
            .send("h.test", http::Method::GET, "/", bytes::Bytes::new(), &[])
            .await;
        if h.get("x-cache").is_some_and(|v| v == "HIT") {
            assert_eq!((body, set_cookie(&h)), (home.clone(), None));
            hit = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(hit, "the cookie does not keep the answer out of the cache");
    // A CDN in front may keep a public answer: none on it.
    let (_gw, c) = start(document(&t, json!({}), json!({}))).await;
    assert_eq!(get(&c, "/public", "").await.2, None);
    assert!(get(&c, "/", "").await.2.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cookie_is_secure_where_the_visitor_uses_https() {
    let t = [target("one").await];
    let mut doc = document(&t, json!({}), json!({}));
    doc["listeners"][0]["trusted_proxies"] = json!(["127.0.0.1/32"]);
    let (_gw, c) = start(doc).await;
    for (proto, secure) in [("https", true), ("http", false)] {
        let (_, _, h) = c
            .send(
                "h.test",
                http::Method::GET,
                "/",
                bytes::Bytes::new(),
                &[("x-forwarded-proto", proto)],
            )
            .await;
        let cookie = set_cookie(&h).expect("cookie");
        assert_eq!(cookie.ends_with("; Secure"), secure, "{cookie}");
    }
}
