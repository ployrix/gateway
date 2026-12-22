//! TLS: certificate choice by SNI, tenant separation across TLS sessions,
//! and rotation that keeps established connections.

mod common;

use common::*;
use http::StatusCode;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::path::Path;

fn cfg(a: &Upstream, b: &Upstream, cert_a: &TestCert, cert_b: &TestCert) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "websecure", "address": "127.0.0.1:0", "protocol": "https"}],
        "certificates": [
            {"name": "cert-a", "hosts": ["a.example.com"],
             "cert_path": cert_a.cert_path, "key_path": cert_a.key_path},
            {"name": "cert-b", "hosts": ["*.b.example.com"],
             "cert_path": cert_b.cert_path, "key_path": cert_b.key_path}
        ],
        "upstreams": [
            {"id": "ua", "tenant": "org-a", "targets": [{"address": a.addr.to_string()}]},
            {"id": "ub", "tenant": "org-b", "targets": [{"address": b.addr.to_string()}]}
        ],
        "routes": [
            {"id": "ra", "tenant": "org-a", "listeners": ["websecure"], "hosts": ["a.example.com"],
             "action": {"type": "forward", "upstream": "ua"}},
            {"id": "rb", "tenant": "org-b", "listeners": ["websecure"], "hosts": ["*.b.example.com"],
             "action": {"type": "forward", "upstream": "ub"}}
        ]
    })
}

struct Setup {
    _dir: TempDir,
    a: Upstream,
    b: Upstream,
    cert_a: TestCert,
    cert_b: TestCert,
}

async fn setup() -> Setup {
    let dir = TempDir::new("tls");
    let cert_a = self_signed(dir.path(), "a", &["a.example.com"]);
    let cert_b = self_signed(dir.path(), "b", &["*.b.example.com"]);
    Setup {
        _dir: dir,
        a: upstream("a").await,
        b: upstream("b").await,
        cert_a,
        cert_b,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sni_selects_the_certificate_and_the_route() {
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let tls = tls_connector(&[&s.cert_a, &s.cert_b]);

    let (mut send, presented) = tls_conn(addr, &tls, "a.example.com").await;
    assert_eq!(presented, s.cert_a.der);
    assert_eq!(
        tls_get(&mut send, "a.example.com", "/").await,
        (StatusCode::OK, "a".into())
    );

    let (mut send, presented) = tls_conn(addr, &tls, "x.b.example.com").await;
    assert_eq!(presented, s.cert_b.der);
    assert_eq!(
        tls_get(&mut send, "x.b.example.com", "/").await,
        (StatusCode::OK, "b".into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tls_session_for_one_tenant_cannot_reach_another_tenants_host() {
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let tls = tls_connector(&[&s.cert_a, &s.cert_b]);
    let (mut send, _) = tls_conn(addr, &tls, "a.example.com").await;
    let (code, _) = tls_get(&mut send, "x.b.example.com", "/").await;
    assert_eq!(code, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(s.b.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_sni_without_default_certificate_fails_the_handshake() {
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let tls = tls_connector(&[&s.cert_a, &s.cert_b]);
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("other.example.com").expect("name");
    assert!(tls.connect(name, tcp).await.is_err());
    // The client learns of the failure from the alert; the gateway counts
    // it a moment after sending that.
    let counted = common::eventually(std::time::Duration::from_secs(5), || {
        gw.metrics()
            .encode()
            .contains("gateway_tls_handshake_failures_total{listener=\"websecure\"} 1")
    })
    .await;
    assert!(counted, "{}", gw.metrics().encode());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_that_does_not_cover_its_hosts_or_key_is_rejected() {
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");

    // Claims a host the certificate does not name.
    let mut wrong_host = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    wrong_host["certificates"][0]["hosts"] = json!(["a.example.com", "c.example.com"]);
    let err = gw
        .apply(config(wrong_host))
        .await
        .expect_err("host not in certificate");
    assert!(
        err.to_string()
            .contains("not valid for host 'c.example.com'"),
        "{err}"
    );

    // An exact certificate passed off as a wildcard.
    let mut fake_wild = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    fake_wild["certificates"][0]["hosts"] = json!(["*.example.com"]);
    assert!(gw.apply(config(fake_wild)).await.is_err());

    // Key of another certificate.
    let mut swapped = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    swapped["certificates"][0]["key_path"] = json!(s.cert_b.key_path);
    let err = gw.apply(config(swapped)).await.expect_err("key mismatch");
    assert!(err.to_string().contains("key does not match"), "{err}");

    // Missing file.
    let mut missing = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    missing["certificates"][0]["cert_path"] = json!("/nonexistent/ployrix-gateway.crt");
    assert!(gw.apply(config(missing)).await.is_err());

    assert_eq!(
        gw.status().await.generation,
        1,
        "no rejected certificate was applied"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_keeps_open_connections_and_serves_new_certificate_to_new_ones() {
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");

    let rotated = self_signed(Path::new(&s._dir.0), "a2", &["a.example.com"]);
    // rcgen gives every self-signed certificate the same subject, so each
    // client trusts exactly one of them to keep path building unambiguous.
    let tls = tls_connector(&[&s.cert_a]);
    let tls_new = tls_connector(&[&rotated]);
    let (mut old_conn, presented) = tls_conn(addr, &tls, "a.example.com").await;
    assert_eq!(presented, s.cert_a.der);
    assert_eq!(
        tls_get(&mut old_conn, "a.example.com", "/").await.0,
        StatusCode::OK
    );

    gw.apply(config(cfg(&s.a, &s.b, &rotated, &s.cert_b)))
        .await
        .expect("rotate");

    // The established session keeps working.
    for _ in 0..3 {
        assert_eq!(
            tls_get(&mut old_conn, "a.example.com", "/").await,
            (StatusCode::OK, "a".into())
        );
    }
    // New handshakes get the new certificate.
    let (mut new_conn, presented) = tls_conn(addr, &tls_new, "a.example.com").await;
    assert_eq!(presented, rotated.der);
    assert_eq!(
        tls_get(&mut new_conn, "a.example.com", "/").await.0,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_certificate_answers_unknown_names() {
    let s = setup().await;
    let gw = Gateway::new(None);
    let mut c = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    c["certificates"][0]["default"] = json!(true);
    gw.apply(config(c)).await.expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    // A client that skips verification would see cert A; ours verifies the
    // name, so the handshake for an unknown name fails on the client side,
    // proving the server answered with the default instead of aborting.
    let tls = tls_connector(&[&s.cert_a]);
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("unknown.example.com").expect("name");
    let err = tls
        .connect(name, tcp)
        .await
        .expect_err("name mismatch on the client");
    assert!(
        err.to_string()
            .to_lowercase()
            .contains("not valid for name")
            || err.to_string().contains("NotValidForName"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_clients_are_routed_by_authority() {
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let tls = tls_connector_alpn(&[&s.cert_b], &[b"h2"]);
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from("x.b.example.com").expect("name");
    let stream = tls.connect(name, tcp).await.expect("TLS");
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(conn);
    for path in ["/", "/second", "/third"] {
        let req = http::Request::get(format!("https://x.b.example.com{path}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("request");
        let resp = send.send_request(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = http_body_util::BodyExt::collect(resp.into_body())
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(&body[..], b"b");
    }
    // The same HTTP/2 connection cannot be reused for another tenant's host.
    let req = http::Request::get("https://a.example.com/")
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .expect("request");
    let resp = send.send_request(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
}

/// With `post-quantum`, a client offering X25519MLKEM768 gets it; a
/// classical client still connects, with P-384 before the smaller curves.
#[cfg(feature = "post-quantum")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hybrid_post_quantum_key_exchange_is_preferred() {
    use rustls::NamedGroup;
    let s = setup().await;
    let gw = Gateway::new(None);
    gw.apply(config(cfg(&s.a, &s.b, &s.cert_a, &s.cert_b)))
        .await
        .expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let mut store = rustls::RootCertStore::empty();
    store.add(s.cert_a.der.clone()).expect("root");
    let group = |provider: rustls::crypto::CryptoProvider| {
        let store = store.clone();
        async move {
            let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_root_certificates(store)
                .with_no_client_auth();
            let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
            let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
            let name = rustls::pki_types::ServerName::try_from("a.example.com").expect("name");
            let stream = tls.connect(name, tcp).await.expect("handshake");
            stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name())
        }
    };
    assert_eq!(
        group(rustls::crypto::aws_lc_rs::default_provider()).await,
        Some(NamedGroup::X25519MLKEM768)
    );
    #[allow(deprecated)]
    let classical = rustls::crypto::ring::default_provider();
    // Also one that prefers X25519 and sends a share for that alone: it is
    // asked again.
    let mut x25519_first = classical.clone();
    x25519_first
        .kx_groups
        .sort_by_key(|g| g.name() != NamedGroup::X25519);
    for provider in [classical, x25519_first] {
        assert_eq!(group(provider).await, Some(NamedGroup::secp384r1));
    }
}

/// Whether a handshake for `sni` succeeds with a client trusting `roots`.
async fn handshake_ok(addr: std::net::SocketAddr, roots: &[&TestCert], sni: &str) -> bool {
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned()).expect("name");
    tls_connector(roots).connect(name, tcp).await.is_ok()
}

/// Replaces `to`'s files with `from`'s the way renewal tools do (a new
/// file renamed over the old one).
fn replace_files(from: &TestCert, to: &TestCert) {
    for (src, dst) in [
        (&from.cert_path, &to.cert_path),
        (&from.key_path, &to.key_path),
    ] {
        let tmp = dst.with_extension("tmp");
        std::fs::copy(src, &tmp).expect("copy");
        std::fs::rename(&tmp, dst).expect("rename");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changed_certificate_files_are_served_to_new_connections() {
    let s = setup().await;
    let gw = Gateway::new(None);
    let mut c = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    c["certificate_watch_interval_ms"] = json!(1000);
    gw.apply(config(c)).await.expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");
    let (mut old_conn, presented) =
        tls_conn(addr, &tls_connector(&[&s.cert_a]), "a.example.com").await;
    assert_eq!(presented, s.cert_a.der);

    let renewed = self_signed(Path::new(&s._dir.0), "a-renewed", &["a.example.com"]);
    replace_files(&renewed, &s.cert_a);
    let mut served = false;
    for _ in 0..50 {
        if handshake_ok(addr, &[&renewed], "a.example.com").await {
            served = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(served, "the renewed certificate is not served");
    let (_, presented) = tls_conn(addr, &tls_connector(&[&renewed]), "a.example.com").await;
    assert_eq!(presented, renewed.der);
    // The open connection keeps its session; the document did not change.
    assert_eq!(
        tls_get(&mut old_conn, "a.example.com", "/").await,
        (StatusCode::OK, "a".into())
    );
    let st = gw.status().await;
    assert_eq!(st.generation, 1);
    assert!(st.certificate_problems.is_empty());
    assert!(
        gw.metrics()
            .encode()
            .contains("gateway_certificate_file_reloads_total{result=\"reloaded\"} 1")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broken_certificate_files_keep_the_loaded_certificate_and_are_reported() {
    let s = setup().await;
    let gw = Gateway::new(None);
    let mut c = cfg(&s.a, &s.b, &s.cert_a, &s.cert_b);
    c["certificate_watch_interval_ms"] = json!(1000);
    gw.apply(config(c)).await.expect("apply");
    let addr = gw.listener_addr("websecure").await.expect("addr");

    // A key from another renewal: the pair does not match.
    let other = self_signed(Path::new(&s._dir.0), "other", &["a.example.com"]);
    let tmp = s.cert_a.key_path.with_extension("tmp");
    std::fs::copy(&other.key_path, &tmp).expect("copy");
    std::fs::rename(&tmp, &s.cert_a.key_path).expect("rename");
    let mut reported = Vec::new();
    for _ in 0..50 {
        reported = gw.status().await.certificate_problems;
        if !reported.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(reported.len(), 1, "the refused files are not reported");
    assert_eq!(reported[0].name, "cert-a");
    assert!(
        reported[0].error.contains("key does not match"),
        "{reported:?}"
    );
    // The loaded certificate is still served.
    let (mut conn, presented) = tls_conn(addr, &tls_connector(&[&s.cert_a]), "a.example.com").await;
    assert_eq!(presented, s.cert_a.der);
    assert_eq!(
        tls_get(&mut conn, "a.example.com", "/").await.0,
        StatusCode::OK
    );
    let m = gw.metrics().encode();
    assert!(
        m.contains("gateway_certificate_file_failing{certificate=\"cert-a\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("gateway_certificate_file_reloads_total{result=\"refused\"} 1"),
        "{m}"
    );

    // Fixed files are picked up and the report goes away.
    replace_files(&other, &s.cert_a);
    let mut fixed = false;
    for _ in 0..50 {
        if handshake_ok(addr, &[&other], "a.example.com").await {
            fixed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(fixed, "the fixed pair is not served");
    assert!(gw.status().await.certificate_problems.is_empty());
    assert!(!gw.metrics().encode().contains("certificate_file_failing{"));
}

/// A certificate entry for `cert` with its key, or other files in their
/// place.
fn entry(cert: &Path, key: &Path) -> ployrix_gateway::config::Certificate {
    serde_json::from_value(json!({
        "name": "c", "hosts": ["a.example.com"],
        "cert_path": cert, "key_path": key
    }))
    .expect("certificate entry")
}

/// Loads `c` on a thread: `None` when it did not finish in time.
fn check_within(c: ployrix_gateway::config::Certificate) -> Option<Result<(), String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = ployrix_gateway::tls::check(&c, &ployrix_gateway::tls::provider())
            .map_err(|e| e.to_string());
        let _ = tx.send(r);
    });
    rx.recv_timeout(std::time::Duration::from_secs(5)).ok()
}

#[cfg(unix)]
#[test]
fn a_fifo_in_place_of_a_certificate_is_refused_without_hanging() {
    let dir = TempDir::new("tls-fifo");
    let good = self_signed(dir.path(), "good", &["a.example.com"]);
    let fifo = dir.path().join("fifo.pem");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    for c in [entry(&fifo, &good.key_path), entry(&good.cert_path, &fifo)] {
        let err = check_within(c)
            .expect("the load returned instead of waiting for a writer")
            .expect_err("a FIFO is refused");
        assert!(err.contains("not a regular file"), "{err}");
    }
    assert_eq!(
        check_within(entry(&good.cert_path, &good.key_path)),
        Some(Ok(()))
    );
}

#[test]
fn an_oversized_certificate_file_is_refused() {
    let dir = TempDir::new("tls-large");
    let good = self_signed(dir.path(), "good", &["a.example.com"]);
    let big = dir.path().join("big.pem");
    let mut bytes = std::fs::read(&good.cert_path).expect("cert");
    bytes.resize(2 * 1024 * 1024, b'\n');
    std::fs::write(&big, bytes).expect("write");
    let err = check_within(entry(&big, &good.key_path))
        .expect("finished")
        .expect_err("a 2 MiB file is refused");
    assert!(err.contains("larger than 1048576 bytes"), "{err}");
}
