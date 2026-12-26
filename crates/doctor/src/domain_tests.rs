//! Domain checks against local fixture servers: a good site, a site with
//! bad headers and content, a site with a bad certificate, and redirect
//! traps. Names resolve through a scripted resolver to loopback, allowed
//! as the gateway's own.

use crate::certs::tests::issue;
use crate::finding::{Finding, Severity};
use crate::net::tests::Scripted;
use crate::net::{Pinned, Policy};
use crate::probe::{Client, Limits, Ports};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

type Handler = Arc<dyn Fn(&http::request::Parts) -> Response<Full<Bytes>> + Send + Sync>;

fn resp(status: u16, headers: &[(&str, &str)], body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut b = Response::builder().status(StatusCode::from_u16(status).expect("status"));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(Full::new(body.into())).expect("response")
}

fn server_tls(
    chain_pem: &str,
    key_pem: &str,
    tls12_only: bool,
    h2: bool,
) -> Arc<rustls::ServerConfig> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("chain");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("key");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let mut c = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("cert");
    c.alpn_protocols = if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Arc::new(c)
}

async fn serve(tls: Option<Arc<rustls::ServerConfig>>, h: Handler, delay: Duration) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let (tls, h) = (tls.clone(), h.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let h = h.clone();
                    async move {
                        let (parts, _) = req.into_parts();
                        if parts.uri.path() == "/" && !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        Ok::<_, Infallible>(h(&parts))
                    }
                });
                let b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                match tls {
                    Some(t) => {
                        if let Ok(s) = tokio_rustls::TlsAcceptor::from(t).accept(s).await {
                            let _ = b.serve_connection(TokioIo::new(s), svc).await;
                        }
                    }
                    None => {
                        let _ = b.serve_connection(TokioIo::new(s), svc).await;
                    }
                }
            });
        }
    });
    port
}

fn client(http: u16, https: u16, ca_pem: &str) -> Client {
    let roots: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("ca");
    Client::new(
        Limits {
            connect: Duration::from_secs(2),
            step: Duration::from_secs(5),
            ..Limits::default()
        },
        Ports { http, https },
        &roots,
    )
}

fn dns(entries: &[(&str, &[&[&str]])]) -> Pinned<Scripted> {
    Pinned::new(
        Scripted::with(entries),
        Policy {
            allow_private: true,
            own_names: vec![
                "*.test".into(),
                "site.test".into(),
                "bad.test".into(),
                "tls.test".into(),
                "loop.test".into(),
                "trap.test".into(),
            ],
        },
    )
}

fn sev(out: &[Finding], id: &str) -> Severity {
    out.iter()
        .filter(|f| f.id == id)
        .map(|f| f.severity)
        .min()
        .unwrap_or_else(|| panic!("{id} not reported: {out:#?}"))
}

fn now() -> i64 {
    crate::certs::tests::now()
}

const GOOD_PAGE: &str = r#"<!doctype html><html><head>
<link rel="stylesheet" href="/a.css"><script src="/app.js" defer></script>
</head><body><img src="https://site.test/logo.png"></body></html>"#;

#[tokio::test]
async fn a_good_site_passes() {
    let cert = issue("site.test", 90);
    let https: Handler = Arc::new(|p| match p.uri.path() {
        "/" => {
            let gz = p
                .headers
                .get("accept-encoding")
                .is_some_and(|v| v.to_str().unwrap_or("").contains("gzip"));
            let mut h = vec![
                ("content-type", "text/html; charset=utf-8"),
                ("strict-transport-security", "max-age=31536000"),
                ("x-content-type-options", "nosniff"),
                ("x-frame-options", "SAMEORIGIN"),
                ("referrer-policy", "strict-origin-when-cross-origin"),
                ("cache-control", "no-cache"),
                ("etag", "\"v1\""),
                ("alt-svc", "h3=\":443\"; ma=86400"),
                (
                    "set-cookie",
                    "sid=never-shown-value; Path=/; Secure; HttpOnly; SameSite=Lax",
                ),
            ];
            if gz {
                h.push(("content-encoding", "gzip"));
            }
            resp(200, &h, GOOD_PAGE.repeat(40))
        }
        _ => resp(
            200,
            &[("cache-control", "public, max-age=31536000, immutable")],
            "x",
        ),
    });
    let http: Handler = Arc::new(|p| {
        let loc = format!("https://site.test{}", p.uri.path());
        resp(301, &[("location", loc.as_str())], "")
    });
    let hp = serve(None, http, Duration::ZERO).await;
    let sp = serve(
        Some(server_tls(&cert.chain_pem, &cert.key_pem, false, true)),
        https,
        Duration::ZERO,
    )
    .await;
    let c = client(hp, sp, &cert.ca_pem);
    let out = crate::domain::check(
        &c,
        &dns(&[("site.test", &[&["127.0.0.1"]])]),
        "site.test",
        now(),
    )
    .await;
    for f in &out {
        match f.id {
            "DNS-002" => assert_eq!(
                f.severity,
                Severity::Recommendation,
                "no AAAA in the fixture"
            ),
            _ => assert_eq!(f.severity, Severity::Passed, "{f:#?}"),
        }
    }
    for id in [
        "DNS-001", "DNS-003", "NET-001", "TLS-101", "TLS-102", "TLS-103", "TLS-104", "TLS-105",
        "TLS-106", "HTTP-001", "HTTP-002", "HTTP-003", "HTTP-004", "SEC-101", "SEC-102", "SEC-103",
        "SEC-104", "SEC-105", "SEC-106", "SEC-107", "PERF-001", "PERF-002", "PERF-003", "PERF-004",
        "PERF-005", "PERF-006",
    ] {
        sev(&out, id);
    }
    let text = serde_json::to_string(&out).expect("json");
    assert!(
        !text.contains("never-shown-value"),
        "cookie values are never reported"
    );
}

#[tokio::test]
async fn a_site_with_bad_headers_and_content_is_reported() {
    let cert = issue("bad.test", 90);
    let mut page = String::from(
        r#"<html><head><script src="/blocking.js"></script>
<link rel="stylesheet" href="/a.css"></head><body><img src="http://insecure.example.com/x.png">"#,
    );
    page.push_str(&" ".repeat(1_300_000));
    page.push_str("</body></html>");
    let page = Bytes::from(page);
    let https: Handler = Arc::new(move |p| match p.uri.path() {
        "/" => {
            let mut r = resp(
                503,
                &[
                    ("content-type", "text/html"),
                    ("set-cookie", "sid=topsecret; Path=/"),
                ],
                page.clone(),
            );
            *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            r
        }
        _ => resp(200, &[], "x"),
    });
    let http: Handler = Arc::new(|_| resp(200, &[("content-type", "text/html")], "plain"));
    let hp = serve(None, http, Duration::ZERO).await;
    let sp = serve(
        Some(server_tls(&cert.chain_pem, &cert.key_pem, true, false)),
        https,
        Duration::from_millis(1_100),
    )
    .await;
    let c = client(hp, sp, &cert.ca_pem);
    let out = crate::domain::check(
        &c,
        &dns(&[("bad.test", &[&["127.0.0.1"]])]),
        "bad.test",
        now(),
    )
    .await;
    let expect = [
        ("HTTP-001", Severity::Warning),
        ("HTTP-003", Severity::Critical),
        ("HTTP-004", Severity::Recommendation),
        ("TLS-104", Severity::Recommendation),
        ("TLS-105", Severity::Recommendation),
        ("TLS-106", Severity::Recommendation),
        ("SEC-101", Severity::Warning),
        ("SEC-102", Severity::Recommendation),
        ("SEC-103", Severity::Recommendation),
        ("SEC-104", Severity::Recommendation),
        ("SEC-105", Severity::Warning),
        ("SEC-106", Severity::Recommendation),
        ("SEC-107", Severity::Warning),
        ("PERF-001", Severity::Recommendation),
        ("PERF-002", Severity::Recommendation),
        ("PERF-003", Severity::Recommendation),
        ("PERF-004", Severity::Warning),
        ("PERF-005", Severity::Recommendation),
        ("PERF-006", Severity::Recommendation),
    ];
    for (id, s) in expect {
        assert_eq!(
            sev(&out, id),
            s,
            "{id}: {:#?}",
            out.iter().filter(|f| f.id == id).collect::<Vec<_>>()
        );
    }
    let text = serde_json::to_string(&out).expect("json");
    assert!(
        !text.contains("topsecret"),
        "cookie values are never reported"
    );
    assert!(text.contains("insecure.example.com"));
}

#[tokio::test]
async fn an_untrusted_expiring_certificate_is_critical() {
    let trusted = issue("other.test", 90);
    let cert = issue("tls.test", 3);
    let leaf_only = cert
        .chain_pem
        .split_inclusive("-----END CERTIFICATE-----\n")
        .next()
        .expect("leaf")
        .to_owned();
    let h: Handler = Arc::new(|_| resp(200, &[], "ok"));
    let hp = serve(None, h.clone(), Duration::ZERO).await;
    let sp = serve(
        Some(server_tls(&leaf_only, &cert.key_pem, false, true)),
        h,
        Duration::ZERO,
    )
    .await;
    let c = client(hp, sp, &trusted.ca_pem);
    let out = crate::domain::check(
        &c,
        &dns(&[("tls.test", &[&["127.0.0.1"]])]),
        "tls.test",
        now(),
    )
    .await;
    assert_eq!(sev(&out, "TLS-101"), Severity::Critical);
    assert_eq!(
        sev(&out, "TLS-102"),
        Severity::Critical,
        "expiry read through the inspecting handshake"
    );
    assert_eq!(sev(&out, "TLS-103"), Severity::Warning, "no intermediate");
    assert!(
        out.iter().all(|f| f.id != "SEC-101"),
        "no page checks over an untrusted connection"
    );
}

#[tokio::test]
async fn redirect_loops_and_redirects_to_forbidden_addresses() {
    let cert = issue("loop.test", 90);
    let looping: Handler = Arc::new(|p| {
        let to = if p.uri.path() == "/" { "/a" } else { "/" };
        resp(302, &[("location", to)], "")
    });
    let hp = serve(None, looping, Duration::ZERO).await;
    let sp = serve(
        Some(server_tls(&cert.chain_pem, &cert.key_pem, false, true)),
        Arc::new(|_| resp(200, &[], "ok")),
        Duration::ZERO,
    )
    .await;
    let c = client(hp, sp, &cert.ca_pem);
    let out = crate::domain::check(
        &c,
        &dns(&[("loop.test", &[&["127.0.0.1"]])]),
        "loop.test",
        now(),
    )
    .await;
    let f = out.iter().find(|f| f.id == "HTTP-002").expect("chain");
    assert_eq!(f.severity, Severity::Critical);
    assert!(f.evidence.contains("loop"), "{}", f.evidence);
    assert!(f.title.contains("from http://"), "{}", f.title);

    // Something in front ends HTTPS and asks the server by plain HTTP, which
    // sends all that comes that way to HTTPS.
    let to_https: Handler = Arc::new(|p| {
        resp(
            308,
            &[("location", &format!("https://loop.test{}", p.uri.path()))],
            "",
        )
    });
    let hp = serve(None, to_https.clone(), Duration::ZERO).await;
    let tls = server_tls(&cert.chain_pem, &cert.key_pem, false, true);
    let ends = serve(Some(tls), to_https, Duration::ZERO).await;
    let c = client(hp, ends, &cert.ca_pem);
    let names = dns(&[("loop.test", &[&["127.0.0.1"]])]);
    let out = crate::domain::check(&c, &names, "loop.test", now()).await;
    let f = out.iter().find(|f| f.id == "HTTP-002").expect("chain");
    assert_eq!(f.severity, Severity::Critical);
    assert!(f.title.contains("to itself"), "{}", f.title);

    for target in [
        "http://169.254.169.254/latest/meta-data/",
        "http://evil.example/",
    ] {
        let t = target.to_owned();
        let trap: Handler = Arc::new(move |_| resp(302, &[("location", t.as_str())], ""));
        let hp = serve(None, trap, Duration::ZERO).await;
        let c = client(hp, sp, &cert.ca_pem);
        let d = dns(&[
            ("trap.test", &[&["127.0.0.1"]]),
            ("evil.example", &[&["127.0.0.1"]]),
        ]);
        let out = crate::domain::check(&c, &d, "trap.test", now()).await;
        let f = out.iter().find(|f| f.id == "HTTP-002").expect("chain");
        assert_eq!(f.severity, Severity::Unknown, "{target}: {f:#?}");
        assert!(f.evidence.contains("not followed"), "{}", f.evidence);
    }
}

#[tokio::test]
async fn names_that_do_not_resolve_or_resolve_privately() {
    let c = client(1, 1, &issue("x.test", 1).ca_pem);
    let out = crate::domain::check(&c, &dns(&[]), "nowhere.test", now()).await;
    assert_eq!(sev(&out, "DNS-001"), Severity::Critical);
    let strict = Pinned::new(
        Scripted::with(&[("internal.example", &[&["10.0.0.7"]])]),
        Policy::default(),
    );
    let out = crate::domain::check(&c, &strict, "internal.example", now()).await;
    assert_eq!(sev(&out, "DNS-003"), Severity::Unknown);
    assert_eq!(out.len(), 1, "nothing is connected to");
}

#[tokio::test]
async fn closed_ports_and_ipv6_without_a_listener() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port();
    let c = client(closed, closed, &issue("x.test", 1).ca_pem);
    let out = crate::domain::check(
        &c,
        &dns(&[("site.test", &[&["127.0.0.1", "::1"]])]),
        "site.test",
        now(),
    )
    .await;
    assert_eq!(sev(&out, "NET-001"), Severity::Warning);
    assert_ne!(sev(&out, "NET-002"), Severity::Passed);
    assert_eq!(sev(&out, "DNS-002"), Severity::Passed);
}
