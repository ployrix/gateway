//! Brute-force protection: failed logins lead to 429 on the login paths
//! and basic auth, a good login clears the count, counts survive reloads.

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;

/// A login form: `POST` with `pwd=good` redirects, anything else shows
/// the form again (200), as WordPress does.
async fn app() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let post = req.method() == Method::POST;
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .map(|b| b.to_bytes())
                        .unwrap_or_default();
                    let r = if post && &body[..] == b"pwd=good" {
                        Response::builder()
                            .status(302)
                            .header("location", "/wp-admin/")
                    } else {
                        Response::builder().status(200)
                    };
                    Ok::<_, Infallible>(
                        r.body(Full::new(Bytes::from_static(b"form")))
                            .expect("resp"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

fn doc(addr: SocketAddr, hash: &str, note: &str) -> serde_json::Value {
    let guard =
        json!({"preset": "wordpress", "max_failures": 3, "window_seconds": 60, "ban_seconds": 60});
    json!({
        "version": 1,
        "revision": note,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]}],
        "routes": [
            {"id": "wp", "tenant": "t", "listeners": ["web"], "hosts": ["wp.test"],
             "middlewares": {"login_guard": guard},
             "action": {"type": "forward", "upstream": "u"}},
            {"id": "admin", "tenant": "t", "listeners": ["web"], "hosts": ["admin.test"],
             "middlewares": {"login_guard": {"paths": ["/never"], "max_failures": 3},
                             "basic_auth": [{"username": "ops", "hash": hash}]},
             "action": {"type": "forward", "upstream": "u"}}
        ]
    })
}

async fn login(c: &HttpClient, path: &str, pwd: &str) -> (StatusCode, http::HeaderMap) {
    let (code, _, h) = c
        .send(
            "wp.test",
            Method::POST,
            path,
            Bytes::from(format!("pwd={pwd}")),
            &[],
        )
        .await;
    (code, h)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_failed_logins_are_refused_for_a_while() {
    let addr = app().await;
    let hash = bcrypt::hash("right", 4).expect("hash");
    let gw = Gateway::new(None);
    gw.apply(config(doc(addr, &hash, "1")))
        .await
        .expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));

    // A redirect (what a good login answers, but also `postpass` and
    // Laravel's failed logins) does not clear the count.
    assert_eq!(
        login(&c, "/wp-login.php", "good").await.0,
        StatusCode::FOUND
    );
    // Other paths, GETs and XML-RPC calls are not counted.
    for _ in 0..5 {
        let (code, _, _) = c
            .send(
                "wp.test",
                Method::POST,
                "/xmlrpc.php",
                Bytes::from_static(b"x"),
                &[],
            )
            .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(c.get("wp.test", "/").await.0, StatusCode::OK);
        assert_eq!(c.get("wp.test", "/wp-login.php").await.0, StatusCode::OK);
    }
    // The third attempt in the window bans; spellings of the same file and
    // the front-controller form count alike.
    assert_eq!(login(&c, "/wp-login.php//", "bad").await.0, StatusCode::OK);
    assert_eq!(
        login(&c, "/index.php/wp-login.php", "bad").await.0,
        StatusCode::OK
    );
    let (code, h) = login(&c, "/wp-login.php", "good").await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = h["retry-after"]
        .to_str()
        .expect("ascii")
        .parse()
        .expect("seconds");
    assert!((1..=60).contains(&retry), "{retry}");
    // An encoded spelling never reaches the site (refused as ambiguous).
    assert_eq!(
        login(&c, "/%77p-login.php", "good").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        c.get("wp.test", "/xmlrpc.php").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        c.get("wp.test", "/").await.0,
        StatusCode::OK,
        "the site stays reachable"
    );

    // A reload keeps the ban.
    gw.apply(config(doc(addr, &hash, "2")))
        .await
        .expect("reload");
    assert_eq!(
        login(&c, "/wp-login.php", "good").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Basic auth: wrong passwords count, and once banned even the right
    // one is refused before any bcrypt work.
    use base64::Engine as _;
    let cred = |p: &str| {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("ops:{p}"))
        )
    };
    assert_eq!(
        c.get("admin.test", "/").await.0,
        StatusCode::UNAUTHORIZED,
        "no credentials"
    );
    let right = cred("right");
    assert_eq!(
        c.send(
            "admin.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("authorization", right.as_str())]
        )
        .await
        .0,
        StatusCode::OK
    );
    // A device with an old password guesses once, however often it asks.
    let guesses = ["old", "old", "old", "old", "wrong", "wrong again"];
    for wrong in guesses.map(cred) {
        let code = c
            .send(
                "admin.test",
                Method::GET,
                "/",
                Bytes::new(),
                &[("authorization", wrong.as_str())],
            )
            .await
            .0;
        assert_eq!(code, StatusCode::UNAUTHORIZED, "{wrong}");
    }
    assert_eq!(
        c.send(
            "admin.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("authorization", right.as_str())]
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn guard_settings_are_validated() {
    let gw = Gateway::new(None);
    let addr: SocketAddr = "127.0.0.1:9".parse().expect("addr");
    for bad in [
        json!({}),
        json!({"paths": ["no-slash"]}),
        json!({"preset": "wordpress", "max_failures": 0}),
        json!({"preset": "wordpress", "ban_seconds": 0}),
    ] {
        let mut d = doc(
            addr,
            "$2b$04$abcdefghijklmnopqrstuuJmQ1Qx4V8Qp5rVZ0fYb8m7qH6V9hW2a",
            "x",
        );
        d["routes"][0]["middlewares"]["login_guard"] = bad.clone();
        assert!(gw.apply(config(d)).await.is_err(), "{bad}");
    }
}
