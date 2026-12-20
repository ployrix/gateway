//! Security header profiles (`middlewares.security_headers` and the
//! document's default `security_headers`): each profile over HTTP and
//! HTTPS, against an upstream that sets none and one that sets its own,
//! the gateway's own answers on a route, and validation.

mod common;

use bytes::Bytes;
use common::*;
use http::{HeaderMap, Request, Response};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;

const OWN: [(&str, &str); 6] = [
    ("strict-transport-security", "max-age=5"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("permissions-policy", "camera=()"),
    ("content-security-policy", "default-src 'none'"),
];

/// `/own` answers with its own security headers, anything else with none.
async fn origin() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), service_fn(answer))
                    .await;
            });
        }
    });
    addr
}

async fn answer(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let mut b = Response::builder().header("content-type", "text/html");
    if req.uri().path() == "/own" {
        for (k, v) in OWN {
            b = b.header(k, v);
        }
    }
    Ok(b.body(Full::new(Bytes::from_static(b"ok"))).expect("resp"))
}

fn route(host: &str, up: &str, middlewares: Value) -> Value {
    json!({"id": host.split('.').next(), "tenant": "t", "listeners": ["web", "websecure"],
           "hosts": [host], "middlewares": middlewares,
           "action": {"type": "forward", "upstream": up}})
}

fn doc(up: SocketAddr, cert: &TestCert, default: Option<Value>) -> Value {
    let mut d = json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
            {"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"},
            {"name": "behind", "address": "127.0.0.1:0", "protocol": "http",
             "trusted_proxies": ["127.0.0.1/32"]}
        ],
        "certificates": [{"name": "c", "hosts": ["*.example.com"],
                          "cert_path": cert.cert_path, "key_path": cert.key_path}],
        "upstreams": [
            {"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]},
            // Nothing listens there: the gateway answers 502 itself.
            {"id": "down", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}
        ],
        "routes": [
            route("off.example.com", "u", json!({})),
            route("disabled.example.com", "u", json!({"security_headers": {"profile": "disabled"}})),
            route("standard.example.com", "u", json!({"security_headers": {"profile": "standard"}})),
            route("strict.example.com", "u", json!({"security_headers": {"profile": "strict"}})),
            route("custom.example.com", "u", json!({"security_headers": {
                "profile": "custom", "hsts_max_age_seconds": 600, "frame_options": "deny",
                "content_security_policy": "default-src 'self'",
                "cross_origin_opener_policy": "same-origin",
                "cross_origin_resource_policy": "same-site"}})),
            // The route's own response headers win, a removal included.
            route("owned.example.com", "u", json!({
                "security_headers": {"profile": "standard"},
                "response_headers": {"X-Frame-Options": "", "Referrer-Policy": "no-referrer"}})),
            route("refused.example.com", "u", json!({
                "security_headers": {"profile": "standard"}, "ip_allowlist": ["10.0.0.0/8"]})),
            route("down.example.com", "down", json!({"security_headers": {"profile": "standard"}}))
        ]
    });
    d["routes"]
        .as_array_mut()
        .expect("routes")
        .iter_mut()
        .for_each(|r| {
            r["listeners"]
                .as_array_mut()
                .expect("listeners")
                .push(json!("behind"))
        });
    if let Some(s) = default {
        d["security_headers"] = s;
    }
    d
}

struct Setup {
    _dir: TempDir,
    gw: std::sync::Arc<Gateway>,
    cert: TestCert,
}

async fn setup(default: Option<Value>) -> Setup {
    let dir = TempDir::new("sechdr");
    let cert = self_signed(dir.path(), "c", &["*.example.com"]);
    let up = origin().await;
    let gw = Gateway::new(None);
    gw.apply(config(doc(up, &cert, default)))
        .await
        .expect("apply");
    Setup {
        _dir: dir,
        gw,
        cert,
    }
}

impl Setup {
    async fn http(&self, host: &str, path: &str, headers: &[(&str, &str)]) -> HeaderMap {
        self.on("web", host, path, headers).await
    }

    async fn on(&self, listener: &str, host: &str, path: &str, h: &[(&str, &str)]) -> HeaderMap {
        let addr = self.gw.listener_addr(listener).await.expect("addr");
        HttpClient::new(addr)
            .send(host, http::Method::GET, path, Bytes::new(), h)
            .await
            .2
    }

    async fn https(&self, host: &str, path: &str) -> HeaderMap {
        let addr = self.gw.listener_addr("websecure").await.expect("addr");
        let (mut send, _) = tls_conn(addr, &tls_connector(&[&self.cert]), host).await;
        let req = Request::get(path)
            .header(http::header::HOST, host)
            .body(Empty::<Bytes>::new())
            .expect("request");
        let resp = send.send_request(req).await.expect("response");
        let (parts, body) = resp.into_parts();
        let _ = body.collect().await;
        parts.headers
    }
}

const SECURITY: [&str; 8] = [
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "content-security-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
];

fn present(h: &HeaderMap) -> Vec<(&'static str, String)> {
    SECURITY
        .iter()
        .filter_map(|n| {
            h.get(*n)
                .map(|v| (*n, v.to_str().expect("ascii").to_owned()))
        })
        .collect()
}

fn set(list: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    let mut v: Vec<_> = list.iter().map(|(n, v)| (*n, (*v).to_owned())).collect();
    v.sort_by_key(|(n, _)| SECURITY.iter().position(|s| s == n));
    v
}

const STANDARD: [(&str, &str); 3] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "SAMEORIGIN"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_profile_over_http_and_https() {
    let s = setup(None).await;
    let hsts = |v: &'static str| [("strict-transport-security", v)];
    let strict = [("permissions-policy", "browsing-topics=()")];
    let custom = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("content-security-policy", "default-src 'self'"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-site"),
    ];
    let cases: [(&str, Vec<_>, Vec<_>); 5] = [
        ("off", vec![], vec![]),
        ("disabled", vec![], vec![]),
        (
            "standard",
            set(&STANDARD),
            set(&[&STANDARD[..], &hsts("max-age=31536000")].concat()),
        ),
        (
            "strict",
            set(&[&STANDARD[..], &strict].concat()),
            set(&[
                &STANDARD[..],
                &strict,
                &hsts("max-age=63072000; includeSubDomains"),
            ]
            .concat()),
        ),
        (
            "custom",
            set(&custom),
            set(&[&custom[..], &hsts("max-age=600")].concat()),
        ),
    ];
    for (profile, http, https) in cases {
        let host = format!("{profile}.example.com");
        assert_eq!(
            present(&s.http(&host, "/", &[]).await),
            http,
            "{profile} http"
        );
        assert_eq!(
            present(&s.https(&host, "/").await),
            https,
            "{profile} https"
        );
        // The upstream's own headers are never replaced or added to.
        let own = set(&OWN);
        for (n, v) in &own {
            assert_eq!(
                s.https(&host, "/own").await[*n],
                v.as_str(),
                "{profile}: {n}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_headers_and_gateway_answers() {
    let s = setup(None).await;
    // A header the route sets or removes is the route's.
    let h = s.https("owned.example.com", "/").await;
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert!(!h.contains_key("x-frame-options"));
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["strict-transport-security"], "max-age=31536000");
    // The gateway's own refusals and error pages on the route.
    for host in ["refused.example.com", "down.example.com"] {
        let h = s.https(host, "/").await;
        assert_eq!(h["x-frame-options"], "SAMEORIGIN", "{host}");
        assert_eq!(h["strict-transport-security"], "max-age=31536000", "{host}");
        let h = s.http(host, "/", &[("accept", "text/html")]).await;
        assert_eq!(h["referrer-policy"], "strict-origin-when-cross-origin");
        assert!(!h.contains_key("strict-transport-security"), "{host}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hsts_follows_the_scheme_a_trusted_proxy_reports() {
    let s = setup(None).await;
    let host = "standard.example.com";
    let h = s
        .on("behind", host, "/", &[("x-forwarded-proto", "https")])
        .await;
    assert_eq!(h["strict-transport-security"], "max-age=31536000");
    let h = s
        .on("behind", host, "/", &[("x-forwarded-proto", "http")])
        .await;
    assert!(!h.contains_key("strict-transport-security"));
    // An untrusted client cannot ask for it.
    let h = s.http(host, "/", &[("x-forwarded-proto", "https")]).await;
    assert!(!h.contains_key("strict-transport-security"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_document_default_covers_routes_without_their_own() {
    let s = setup(Some(json!({"profile": "strict"}))).await;
    let h = s.https("off.example.com", "/").await;
    assert_eq!(
        h["strict-transport-security"],
        "max-age=63072000; includeSubDomains"
    );
    // A route's own setting beats the default, `disabled` included.
    assert!(present(&s.https("disabled.example.com", "/").await).is_empty());
    assert_eq!(
        s.https("standard.example.com", "/").await["strict-transport-security"],
        "max-age=31536000"
    );
}

#[tokio::test]
async fn invalid_settings_are_refused_with_the_field() {
    let dir = TempDir::new("sechdr-bad");
    let cert = self_signed(dir.path(), "c", &["*.example.com"]);
    let up = "127.0.0.1:9".parse().expect("addr");
    for (bad, field) in [
        (
            json!({"profile": "strict", "content_security_policy": "default-src 'self'"}),
            "need profile 'custom'",
        ),
        (
            json!({"profile": "custom", "hsts_preload": true}),
            "hsts_preload",
        ),
        (
            json!({"profile": "custom", "referrer_policy": "always"}),
            "referrer_policy",
        ),
    ] {
        let d = doc(up, &cert, Some(bad.clone()));
        let err = ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
            .expect_err("refused");
        assert!(err.to_string().contains(field), "{err}");
        // The same on a route.
        let mut d = doc(up, &cert, None);
        d["routes"][2]["middlewares"]["security_headers"] = bad;
        let err = ployrix_gateway_config::GatewayConfig::from_json(d.to_string().as_bytes())
            .expect_err("refused");
        assert!(
            err.to_string()
                .contains("routes[2].middlewares.security_headers"),
            "{err}"
        );
    }
}
