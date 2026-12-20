//! Several nodes: ACME challenges answered by the node that ordered them,
//! and issued certificates read through the admin API.

mod common;

use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ployrix_gateway::Gateway;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

const TOKEN: &str = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";

/// A node that knows one challenge; records the requests it gets
/// (host and whether they were marked as forwarded). `answer` is what it
/// returns for the token.
async fn peer(answer: &'static str) -> (SocketAddr, Arc<Mutex<Vec<(String, bool)>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let log = log.clone();
                    async move {
                        let host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-")
                            .to_owned();
                        let forwarded = req.headers().contains_key("x-ployrix-challenge-forwarded");
                        log.lock().expect("log").push((host, forwarded));
                        let resp =
                            if req.uri().path() == format!("/.well-known/acme-challenge/{TOKEN}") {
                                Response::new(Full::new(Bytes::from_static(answer.as_bytes())))
                            } else {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                r
                            };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

async fn node(peers: Vec<SocketAddr>) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "cluster": {"challenge_peers": peers}
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, addr)
}

fn challenge(token: &str) -> String {
    format!("/.well-known/acme-challenge/{token}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_challenges_are_answered_by_the_node_that_knows_them() {
    let answer =
        "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";
    let (dead, _) = {
        // A peer that is gone: its port is closed.
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("test setup");
        (l.local_addr().expect("test setup"), ())
    };
    let (good, seen) = peer(answer).await;
    let (_gw, addr) = node(vec![dead, good]).await;
    let client = HttpClient::new(addr);

    let (code, body, headers) = client.get("shop.example", &challenge(TOKEN)).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(body, answer);
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert_eq!(
        seen.lock().expect("log").clone(),
        vec![("shop.example".to_owned(), true)],
        "asked once, with the client's host, marked as forwarded"
    );

    // A forwarded request is never forwarded again.
    let (code, _, _) = client
        .send(
            "shop.example",
            http::Method::GET,
            &challenge(TOKEN),
            Bytes::new(),
            &[("x-ployrix-challenge-forwarded", "1")],
        )
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    // Values that cannot be ACME tokens are not sent anywhere.
    let before = seen.lock().expect("log").len();
    let (code, _, _) = client.get("shop.example", &challenge("a.b")).await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert_eq!(seen.lock().expect("log").len(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_for_another_token_are_refused_and_peers_do_not_loop() {
    // A peer answering something that does not start with the token.
    let (liar, _) = peer("something else entirely").await;
    // The token itself, or the token followed by anything but `.<thumbprint>`.
    let (echo, _) = peer("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0").await;
    let (prefixed, _) = peer("LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0-and-more").await;
    let (_gw, addr) = node(vec![liar, echo, prefixed]).await;
    let (code, _, _) = HttpClient::new(addr)
        .get("a.example", &challenge(TOKEN))
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);

    // Two nodes naming each other, neither knowing the token: one hop each
    // way at most, then 404 (no loop).
    let a = Gateway::new(None);
    let b = Gateway::new(None);
    let listen = |peers: Vec<SocketAddr>| {
        config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "cluster": {"challenge_peers": peers}
        }))
    };
    a.apply(listen(vec![])).await.expect("a");
    let a_addr = a.listener_addr("web").await.expect("a addr");
    b.apply(listen(vec![a_addr])).await.expect("b");
    let b_addr = b.listener_addr("web").await.expect("b addr");
    a.apply(listen(vec![b_addr])).await.expect("a peers b");
    let started = std::time::Instant::now();
    let (code, _, _) = HttpClient::new(a_addr)
        .get("a.example", &challenge(TOKEN))
        .await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

#[cfg(feature = "acme")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issued_certificates_are_exported_only_with_the_admin_token() {
    use ployrix_gateway::admin::{self, AdminToken};
    let dir = TempDir::new("cluster-acme");
    let storage = dir.path().join("acme");
    let site = storage.join("certs").join("site");
    std::fs::create_dir_all(&site).expect("test setup");
    let cert = self_signed(&site, "issued", &["a.example"]);
    std::fs::rename(&cert.cert_path, site.join("cert.pem")).expect("test setup");
    std::fs::rename(&cert.key_path, site.join("key.pem")).expect("test setup");
    std::fs::write(site.join("hosts"), "a.example\n").expect("test setup");

    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "acme": {
            // Never reached: the stored certificate is not due for renewal.
            "directory_url": "https://127.0.0.1:9/dir",
            "agree_to_terms": true,
            "storage_dir": storage,
            "certificates": [{"name": "site", "hosts": ["a.example"]}]
        }
    })))
    .await
    .expect("apply");
    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup");
    let admin_addr = l.local_addr().expect("test setup");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("test setup")),
    ));
    let admin_client = HttpClient::new(admin_addr);

    let (code, _, _) = admin_client.get("admin", "/acme/certificates/site").await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let auth = format!("Bearer {secret}");
    let (code, body, headers) = admin_client
        .send(
            "admin",
            http::Method::GET,
            "/acme/certificates/site",
            Bytes::new(),
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(headers["cache-control"], "no-store");
    let v: serde_json::Value = serde_json::from_str(&body).expect("test setup");
    assert_eq!(v["name"], "site");
    assert_eq!(v["hosts"], json!(["a.example"]));
    assert!(
        v["cert_pem"]
            .as_str()
            .expect("test setup")
            .contains("BEGIN CERTIFICATE")
    );
    assert!(
        v["key_pem"]
            .as_str()
            .expect("test setup")
            .contains("PRIVATE KEY")
    );
    assert!(v["not_after_unix"].as_u64().is_some());
    // Names outside the document are not files to read.
    for path in [
        "/acme/certificates/other",
        "/acme/certificates/..%2Fsite",
        "/acme/certificates/",
    ] {
        let (code, _, _) = admin_client
            .send(
                "admin",
                http::Method::GET,
                path,
                Bytes::new(),
                &[("authorization", auth.as_str())],
            )
            .await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{path}");
    }
}

#[cfg(feature = "acme")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traefik_certificates_are_imported_through_the_admin_api_and_served() {
    use base64::Engine;
    use ployrix_gateway::admin::{self, AdminToken};
    let dir = TempDir::new("acme-import");
    // A private CA stands in for Let's Encrypt (given as acme.ca_bundle).
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("test setup");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ployrix import test CA");
    let ca_key = rcgen::KeyPair::generate().expect("test setup");
    let ca_cert = ca_params.self_signed(&ca_key).expect("test setup");
    std::fs::write(dir.path().join("ca.pem"), ca_cert.pem()).expect("test setup");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let mut params =
        rcgen::CertificateParams::new(vec!["a.example".to_owned()]).expect("test setup");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(60);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().expect("test setup");
    let leaf = params.signed_by(&key, &issuer).expect("test setup");
    let b64 = |s: String| base64::engine::general_purpose::STANDARD.encode(s);
    let store = json!({"letsencrypt": {"Certificates": [{
        "domain": {"main": "a.example"},
        "certificate": b64(leaf.pem()),
        "key": b64(key.serialize_pem()),
        "Store": "default"
    }]}})
    .to_string();
    let app = upstream("app").await;
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [
            {"name": "web", "address": "127.0.0.1:0", "protocol": "http"},
            {"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}
        ],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["websecure"], "hosts": ["a.example"],
                    "action": {"type": "forward", "upstream": "u"}}],
        "acme": {
            // Never reached in time: the import serves the certificate first.
            "directory_url": "https://127.0.0.1:9/dir",
            "agree_to_terms": true,
            "storage_dir": dir.path().join("acme"),
            "ca_bundle": dir.path().join("ca.pem"),
            "certificates": [{"name": "site", "hosts": ["a.example"]}]
        }
    })))
    .await
    .expect("apply");
    let secret = "s".repeat(40);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test setup");
    let admin_client = HttpClient::new(l.local_addr().expect("test setup"));
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(&secret).expect("test setup")),
    ));
    let body = Bytes::from(store);
    let (code, _, _) = admin_client
        .send(
            "admin",
            http::Method::POST,
            "/acme/import",
            body.clone(),
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let auth = format!("Bearer {secret}");
    let (code, resp, headers) = admin_client
        .send(
            "admin",
            http::Method::POST,
            "/acme/import",
            body,
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{resp}");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(!resp.contains("PRIVATE"), "{resp}");
    let v: serde_json::Value = serde_json::from_str(&resp).expect("json");
    assert_eq!(v["imported"], json!(["site"]));
    // Served at once.
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let root = TestCert {
        cert_path: dir.path().join("ca.pem"),
        key_path: dir.path().join("ca.pem"),
        der: ca_cert.der().clone(),
    };
    let (mut send, presented) = tls_conn(addr, &tls_connector(&[&root]), "a.example").await;
    assert_eq!(&presented, leaf.der());
    assert_eq!(tls_get(&mut send, "a.example", "/").await.0, StatusCode::OK);
    // Not a store: refused without quoting it.
    let (code, resp, _) = admin_client
        .send(
            "admin",
            http::Method::POST,
            "/acme/import",
            Bytes::from_static(b"-----BEGIN PRIVATE KEY-----"),
            &[("authorization", auth.as_str())],
        )
        .await;
    assert_eq!(code, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!resp.contains("PRIVATE"), "{resp}");
}

/// Without the token only the probes and the metrics answer: every other
/// path, also one the API does not have (or does not have yet), asks for
/// it before saying anything else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_open_admin_paths_answer_without_the_token() {
    use ployrix_gateway::admin::{self, AdminToken, OPEN_PATHS};
    assert_eq!(OPEN_PATHS, ["/healthz", "/readyz", "/metrics"]);
    let others = [
        "/status",
        "/config",
        "/providers",
        "/modules",
        "/certificates",
        "/cache/stats",
        "/acme/certificates/site",
        "/upstreams/u",
        "/content",
        // Not routes (today): no answer tells them apart from real ones.
        "/",
        "/a-route-added-later",
        "/healthz/",
        "/metrics/x",
        "/readyz.json",
        "/statusx",
    ];
    let secret = "s".repeat(40);
    for token in [Some(AdminToken::new(&secret).expect("token")), None] {
        let with_token = token.is_some();
        let gw = Gateway::new(None);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let client = HttpClient::new(l.local_addr().expect("addr"));
        tokio::spawn(admin::serve(l, gw, token));
        for path in OPEN_PATHS {
            let (code, _, _) = client.get("admin", path).await;
            assert!(
                code == StatusCode::OK || code == StatusCode::SERVICE_UNAVAILABLE,
                "{path}: {code}"
            );
        }
        let refusal = if with_token {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        for path in others {
            for method in [http::Method::GET, http::Method::POST, http::Method::PUT] {
                let (code, _, _) = client.send("admin", method, path, Bytes::new(), &[]).await;
                assert_eq!(code, refusal, "{path}");
            }
        }
        if with_token {
            // With the token, a path the API does not have is just that.
            let auth = format!("Bearer {secret}");
            let (code, _, _) = client
                .send(
                    "admin",
                    http::Method::GET,
                    "/a-route-added-later",
                    Bytes::new(),
                    &[("authorization", auth.as_str())],
                )
                .await;
            assert_eq!(code, StatusCode::NOT_FOUND);
        }
    }
}
